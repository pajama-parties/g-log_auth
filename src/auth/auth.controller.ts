import { timingSafeEqual } from 'node:crypto';
import {
  BadRequestException,
  Body,
  Controller,
  Get,
  HttpCode,
  Inject,
  Post,
  Query,
  Req,
  Res,
  UnauthorizedException,
} from '@nestjs/common';
import { Public, TokenService } from '@nestjs/authentication';
import {
  ApiBadRequestResponse,
  ApiConflictResponse,
  ApiCreatedResponse,
  ApiForbiddenResponse,
  ApiNoContentResponse,
  ApiOkResponse,
  ApiOperation,
  ApiQuery,
  ApiResponse,
  ApiServiceUnavailableResponse,
  ApiTags,
  ApiTooManyRequestsResponse,
  ApiUnauthorizedResponse,
} from '@nestjs/swagger';
import { Throttle } from '@nestjs/throttler';
import type { Request, Response } from 'express';
import { openApiArray } from '../common/openapi.js';
import type { AuthConfig } from '../config/auth.config.js';
import type { User } from '../database/schema/entities/auth/user.entity.js';
import { meResponseSchema, type MeResponse } from '../me/me.schemas.js';
import { MeService } from '../me/me.service.js';
import { type AuthCookieScope, clearAuthCookies, clearKakaoReauth, durationMs, readCookie, setAuthCookies } from './auth-cookies.js';
import {
  ACCESS_COOKIE,
  AUTH_CONFIG,
  KAKAO_LINK_COOKIE,
  KAKAO_REAUTH_COOKIE,
  KAKAO_SIGNUP_COOKIE,
  KAKAO_SIGNUP_COOKIE_PATH,
  KAKAO_STATE_COOKIE,
  REFRESH_COOKIE,
} from './auth.constants.js';
import {
  emailCodeRequestSchema,
  emailCodeVerifySchema,
  kakaoLoginSchema,
  loginSchema,
  signupSchema,
  type EmailCodeRequestInput,
  type EmailCodeVerifyInput,
  type KakaoLoginInput,
  type LoginInput,
  type SignupInput,
} from './auth.schemas.js';
import { AuthService, EMAIL_CODE_MAX_ATTEMPTS, EMAIL_CODE_RESEND_SECONDS, EMAIL_CODE_TTL_MINUTES } from './auth.service.js';
import {
  KAKAO_LINK_TTL_MS,
  KAKAO_SIGNUP_TTL_MS,
  type KakaoSignupTicket,
  signKakaoSignupTicket,
  verifyKakaoLinkTicket,
  verifyKakaoSignupTicket,
} from './kakao-link.js';
import { KAKAO_STATE_COOKIE_PATH, issueKakaoState } from './kakao-state.js';
import { KakaoClient, type KakaoProfile } from './kakao.client.js';

/** 비밀번호 무작위 대입 방지: 같은 IP에서 1분에 SIGN_IN_RATE_LIMIT(기본 10)번까지. 요청마다 읽어서 테스트에서 바꿀 수 있음 */
const SIGN_IN_LIMIT = { default: { limit: () => Number(process.env.SIGN_IN_RATE_LIMIT ?? 10), ttl: 60_000 } };
/** 카카오 콜백 성공 후 이동할 곳 (로그인한 내 정보 JSON) */
const AFTER_LOGIN_URL = '/api/me';
/** 처음 보는 카카오: 콜백 후 이메일 확인 창을 띄울 로그인 화면 (서비스 웹) */
const KAKAO_SIGNUP_URL = '/login?kakao=signup';
const KAKAO_SIGNUP_EXPIRED = '카카오 가입 요청이 만료되었습니다. 카카오로 다시 시작해 주세요.';
const COOKIE_NOTE ='access_token(15분)·refresh_token(14일) HttpOnly 쿠키를 설정합니다.';

function sameString(a: string, b: string): boolean {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

/**
 * 인증 API. 로그인 전에도 부를 수 있어야 하므로 전부 @Public().
 * GET /auth/kakao, /auth/kakao/callback 은 /api 접두사 없음 (카카오 콘솔에 등록한 Redirect URI)
 */
@ApiTags('인증')
@Public()
@Controller('auth')
export class AuthController {
  private readonly refreshTtlMs: number;
  private readonly cookieScope: AuthCookieScope;

  constructor(
    private readonly auth: AuthService,
    private readonly tokens: TokenService,
    private readonly kakao: KakaoClient,
    private readonly me: MeService,
    @Inject(AUTH_CONFIG) private readonly config: AuthConfig,
  ) {
    this.refreshTtlMs = durationMs(config.jwt.refreshTtl);
    this.cookieScope = { secure: config.secureCookies, domain: config.cookieDomain };
  }

  @Post('signup')
  @Throttle(SIGN_IN_LIMIT)
  @ApiOperation({ summary: '이메일 가입', description: `가입 후 바로 로그인됩니다. ${COOKIE_NOTE}` })
  @ApiCreatedResponse({ description: '가입한 내 정보(한 건짜리 배열)', schema: openApiArray(meResponseSchema) })
  @ApiBadRequestResponse({ description: '이메일 형식, 비밀번호 8~64자(영문+숫자), 닉네임 1~30자' })
  @ApiConflictResponse({ description: '이미 가입된 이메일' })
  @ApiTooManyRequestsResponse({ description: '1분에 10번 초과' })
  async signup(
    @Body({ schema: signupSchema }) body: SignupInput,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ): Promise<MeResponse[]> {
    const user = await this.auth.signupWithEmail(body, req.ip);
    return this.issue(user, 'password', res);
  }

  @Post('login')
  @HttpCode(200)
  @Throttle(SIGN_IN_LIMIT)
  @ApiOperation({ summary: '이메일 로그인', description: COOKIE_NOTE })
  @ApiOkResponse({ description: '내 정보(한 건짜리 배열)', schema: openApiArray(meResponseSchema) })
  @ApiUnauthorizedResponse({ description: '이메일 또는 비밀번호가 틀림 (어느 쪽인지 알려 주지 않음)' })
  @ApiForbiddenResponse({ description: '정지된 계정' })
  @ApiTooManyRequestsResponse({ description: '1분에 10번 초과' })
  async login(
    @Body({ schema: loginSchema }) body: LoginInput,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ): Promise<MeResponse[]> {
    const user = await this.auth.loginWithEmail(body, req.ip);
    return this.issue(user, 'password', res);
  }

  @Post('kakao')
  @HttpCode(200)
  @Throttle(SIGN_IN_LIMIT)
  @ApiOperation({
    summary: '카카오 로그인',
    description: [
      `프런트가 받은 카카오 인가 코드로 로그인합니다. 이미 연결된 카카오면 로그인되고 ${COOKIE_NOTE}`,
      '처음 보는 카카오면 계정을 만들지 않고 202와 카카오 가입 쿠키(10분)를 돌려줍니다. 이어서 사용자에게 이메일을 받아 `POST /api/auth/kakao/signup/code` → `/verify`로 가입을 마치세요. 그 이메일의 계정이 이미 있으면 그 계정에 카카오가 연결됩니다.',
    ].join('\n\n'),
  })
  @ApiOkResponse({ description: '내 정보(한 건짜리 배열)', schema: openApiArray(meResponseSchema) })
  @ApiResponse({ status: 202, description: '처음 보는 카카오 → `{ "signup": "email" }`. 이메일 확인 단계로' })
  @ApiUnauthorizedResponse({ description: '인가 코드가 틀렸거나 이미 썼거나 만료됨' })
  @ApiForbiddenResponse({ description: '정지된 계정' })
  async kakaoLogin(
    @Body({ schema: kakaoLoginSchema }) body: KakaoLoginInput,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ): Promise<MeResponse[] | { signup: 'email' }> {
    const result = await this.auth.loginWithKakao(body.code, req.ip);
    if ('signup' in result) {
      this.startKakaoSignup(res, result.signup);
      res.status(202);
      return { signup: 'email' };
    }
    return this.issue(result.user, 'kakao', res);
  }

  @Post('kakao/signup/code')
  @HttpCode(204)
  @Throttle(SIGN_IN_LIMIT)
  @ApiOperation({
    summary: '카카오 가입 ① 이메일 인증 코드 받기',
    description: [
      '처음 보는 카카오로 로그인한 뒤(카카오 가입 쿠키가 있을 때) 사용자가 입력한 이메일로 6자리 코드를 보냅니다.',
      `코드는 ${EMAIL_CODE_TTL_MINUTES}분 동안 한 번만 쓸 수 있습니다. 다음 단계: \`POST /api/auth/kakao/signup/verify\`.`,
    ].join('\n\n'),
  })
  @ApiNoContentResponse({ description: '메일을 보냈습니다.' })
  @ApiBadRequestResponse({ description: '이메일 형식이 잘못됨' })
  @ApiUnauthorizedResponse({ description: '카카오 가입 쿠키가 없거나 만료됨(10분) → 카카오로 다시 시작' })
  @ApiConflictResponse({ description: '이 카카오는 이미 가입됨, 또는 그 이메일의 계정에 이미 다른 카카오가 연결됨' })
  @ApiTooManyRequestsResponse({ description: `같은 이메일로 ${EMAIL_CODE_RESEND_SECONDS}초 안에 다시 요청했거나, 같은 IP에서 1분에 10번 초과` })
  @ApiServiceUnavailableResponse({ description: '메일 발송 실패 (잠시 후 다시)' })
  async requestKakaoSignupCode(@Body({ schema: emailCodeRequestSchema }) body: EmailCodeRequestInput, @Req() req: Request): Promise<void> {
    await this.auth.requestKakaoSignupCode(this.kakaoSignupTicket(req), body.email);
  }

  @Post('kakao/signup/verify')
  @HttpCode(200)
  @Throttle(SIGN_IN_LIMIT)
  @ApiOperation({
    summary: '카카오 가입 ② 코드 인증 → 가입·연결 후 로그인',
    description: [
      '코드가 맞으면 그 이메일의 계정에 카카오를 연결하고 로그인합니다. 그 이메일로 가입한 계정이 없었으면 새 계정이 됩니다.',
      `이메일 인증을 하지 않은 비밀번호 계정이었다면 그 비밀번호와 기존 로그인은 모두 없앱니다 (남이 먼저 가입해 둔 계정일 수 있어서). ${COOKIE_NOTE}`,
    ].join('\n\n'),
  })
  @ApiOkResponse({ description: '내 정보(한 건짜리 배열)', schema: openApiArray(meResponseSchema) })
  @ApiBadRequestResponse({ description: '이메일 형식이 잘못됐거나 코드가 숫자 6자리가 아님' })
  @ApiUnauthorizedResponse({
    description: `카카오 가입 쿠키가 없거나 만료됨, 또는 코드가 틀렸거나 만료·이미 사용됨 (한 코드에 ${EMAIL_CODE_MAX_ATTEMPTS}번 틀리면 폐기)`,
  })
  @ApiForbiddenResponse({ description: '정지된 계정' })
  @ApiConflictResponse({ description: '이 카카오는 이미 가입됨, 또는 그 이메일의 계정에 이미 다른 카카오가 연결됨' })
  @ApiTooManyRequestsResponse({ description: '1분에 10번 초과' })
  async verifyKakaoSignup(
    @Body({ schema: emailCodeVerifySchema }) body: EmailCodeVerifyInput,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ): Promise<MeResponse[]> {
    const { user, revokeSessions } = await this.auth.completeKakaoSignup(this.kakaoSignupTicket(req), body, req.ip);
    // 남이 정한 비밀번호로 이미 로그인해 있던 기기가 있으면 끊음
    if (revokeSessions) await this.tokens.revokeAll(String(user.id));
    res.clearCookie(KAKAO_SIGNUP_COOKIE, { path: KAKAO_SIGNUP_COOKIE_PATH });
    clearKakaoReauth(res, this.config.secureCookies);
    return this.issue(user, 'kakao', res);
  }

  @Post('email/code')
  @HttpCode(204)
  @Throttle(SIGN_IN_LIMIT)
  @ApiOperation({
    summary: '이메일 로그인 ① 인증 코드 받기',
    description: [
      `이메일로 6자리 인증 코드를 보냅니다. 코드는 ${EMAIL_CODE_TTL_MINUTES}분 동안 한 번만 쓸 수 있고, 다시 받으면 이전 코드는 못 씁니다.`,
      '가입 안 된 이메일이면 이때 계정이 만들어지고, 코드를 인증해야 로그인됩니다. 다음 단계: `POST /api/auth/email/verify`.',
      '개발 환경에서 `SMTP_USER`가 비어 있으면 메일 대신 서버 로그에 코드가 찍힙니다.',
    ].join('\n\n'),
  })
  @ApiNoContentResponse({ description: '메일을 보냈습니다.' })
  @ApiBadRequestResponse({ description: '이메일 형식이 잘못됨' })
  @ApiTooManyRequestsResponse({ description: `같은 이메일로 ${EMAIL_CODE_RESEND_SECONDS}초 안에 다시 요청했거나, 같은 IP에서 1분에 10번 초과` })
  @ApiServiceUnavailableResponse({ description: '메일 발송 실패 (잠시 후 다시)' })
  async requestEmailCode(@Body({ schema: emailCodeRequestSchema }) body: EmailCodeRequestInput): Promise<void> {
    await this.auth.requestEmailCode(body.email);
  }

  @Post('email/verify')
  @HttpCode(200)
  @Throttle(SIGN_IN_LIMIT)
  @ApiOperation({
    summary: '이메일 로그인 ② 코드 인증 → 로그인',
    description: `메일로 받은 코드가 맞으면 이메일 인증이 완료되고 로그인됩니다 (처음이면 가입까지, 닉네임은 기본값 '식물 집사'). ${COOKIE_NOTE}`,
  })
  @ApiOkResponse({ description: '내 정보(한 건짜리 배열)', schema: openApiArray(meResponseSchema) })
  @ApiBadRequestResponse({ description: '이메일 형식이 잘못됐거나 코드가 숫자 6자리가 아님' })
  @ApiUnauthorizedResponse({
    description: `코드가 틀렸거나 만료·이미 사용됨. 한 코드에 ${EMAIL_CODE_MAX_ATTEMPTS}번 틀리면 코드가 폐기되어 다시 받아야 함`,
  })
  @ApiForbiddenResponse({ description: '정지된 계정' })
  @ApiTooManyRequestsResponse({ description: '1분에 10번 초과' })
  async verifyEmailCode(
    @Body({ schema: emailCodeVerifySchema }) body: EmailCodeVerifyInput,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ): Promise<MeResponse[]> {
    const user = await this.auth.verifyEmailCode(body, req.ip);
    return this.issue(user, 'email_code', res);
  }

  @Post('refresh')
  @HttpCode(204)
  @ApiOperation({
    summary: 'access 토큰 재발급',
    description: 'API가 401이면 한 번 호출하고 원래 요청을 다시 보냅니다. refresh_token 쿠키는 한 번 쓰면 새 것으로 바뀝니다.',
  })
  @ApiNoContentResponse({ description: '새 쿠키를 설정했습니다.' })
  @ApiUnauthorizedResponse({ description: 'refresh 토큰이 없거나 만료·폐기·재사용됨 → 다시 로그인' })
  async refresh(@Req() req: Request, @Res({ passthrough: true }) res: Response) {
    const refreshToken = readCookie(req.headers.cookie, REFRESH_COOKIE);
    if (!refreshToken) {
      clearAuthCookies(res, this.cookieScope);
      throw new UnauthorizedException('다시 로그인해 주세요.');
    }
    try {
      // 이미 쓴 토큰이 또 오면(탈취 의심) 그 로그인 전체를 끊음
      const pair = await this.tokens.refresh(refreshToken);
      setAuthCookies(res, pair, { ...this.cookieScope, refreshTtlMs: this.refreshTtlMs });
    } catch (err) {
      clearAuthCookies(res, this.cookieScope);
      throw err;
    }
  }

  @Post('logout')
  @HttpCode(204)
  @ApiOperation({
    summary: '로그아웃',
    description:
      '이 기기의 로그인만 끝냅니다. access 토큰이 만료됐어도 됩니다. 다음 카카오 로그인은 카카오 인증 없이 바로 됩니다(카카오 로그인 화면을 다시 띄우는 건 탈퇴했을 때만).',
  })
  @ApiNoContentResponse({ description: '쿠키를 지웠습니다.' })
  async logout(@Req() req: Request, @Res({ passthrough: true }) res: Response) {
    const refreshToken = readCookie(req.headers.cookie, REFRESH_COOKIE);
    if (refreshToken) await this.tokens.revoke(refreshToken);
    // 카카오 인증을 다시 거치게 하는 표시는 탈퇴할 때만 (로그아웃 뒤에는 카카오 세션이 있으면 화면 없이 바로 로그인)
    clearAuthCookies(res, this.cookieScope);
  }

  /** 브라우저로 열면 카카오 로그인 화면으로 */
  @Get('kakao')
  @ApiOperation({
    summary: '카카오 로그인 시작 (브라우저 이동용)',
    description: [
      '`/api` 접두사 없음. 브라우저 주소창이나 `<a href="/auth/kakao">`로 이동하세요 (fetch·이 페이지의 Try it out으로는 카카오 화면이 열리지 않습니다).',
      'state 쿠키(10분, 1회용)를 심고 카카오 로그인 화면으로 보냅니다. 로그인하면 카카오가 `GET /auth/kakao/callback`으로 돌려보냅니다.',
      '브라우저가 이미 카카오에 로그인돼 있고 예전에 동의했으면 카카오가 화면 없이 바로 돌려보냅니다. 단, 이 브라우저에서 탈퇴한 뒤의 첫 카카오 로그인은 카카오 로그인 화면을 다시 띄웁니다(`kakao_reauth` 쿠키 → `prompt=login`). 매번 띄우려면 서버 `.env`에 `KAKAO_FORCE_LOGIN=true` (개발 환경은 기본으로 켜짐).',
      'Redirect URI와 다른 호스트(예: `127.0.0.1`)로 열면 먼저 Redirect URI 호스트(예: `localhost`)의 `/auth/kakao`로 302 이동합니다 (state 쿠키가 콜백에 실리도록).',
    ].join('\n\n'),
  })
  @ApiQuery({ name: 'link', required: false, description: '카카오 연결 모드. `GET /api/me/kakao/link`가 붙여 보내는 티켓 (직접 만들지 마세요)' })
  @ApiResponse({ status: 302, description: '카카오 로그인 화면(kauth.kakao.com)으로 이동, 또는 Redirect URI 호스트로 먼저 이동' })
  @ApiUnauthorizedResponse({ description: '연결 티켓이 틀렸거나 만료됨(10분) → 계정 화면에서 다시 시작' })
  kakaoStart(@Query('link') link: string | undefined, @Req() req: Request, @Res() res: Response) {
    // state 쿠키는 호스트별: 127.0.0.1 에서 심으면 localhost 콜백에 실려 가지 않아 "만료" → Redirect URI 호스트로 먼저 이동
    const callback = new URL(this.config.kakao.redirectUri);
    if (req.headers.host !== callback.host) {
      const start = new URL('/auth/kakao', callback);
      if (link) start.searchParams.set('link', link);
      res.redirect(start.toString());
      return;
    }
    if (link) {
      if (!verifyKakaoLinkTicket(this.config.jwt.accessSecret, link)) {
        throw new UnauthorizedException('카카오 연결 요청이 만료되었습니다. 계정 화면에서 다시 시작해 주세요.');
      }
      // 콜백까지 들고 감 (state 쿠키와 같은 경로·수명)
      res.cookie(KAKAO_LINK_COOKIE, link, {
        httpOnly: true,
        sameSite: 'lax',
        secure: this.config.secureCookies,
        path: KAKAO_STATE_COOKIE_PATH,
        maxAge: KAKAO_LINK_TTL_MS,
      });
    } else {
      // 전에 시작하다 만 연결이 이번 로그인을 연결로 바꾸지 않게
      res.clearCookie(KAKAO_LINK_COOKIE, { path: KAKAO_STATE_COOKIE_PATH });
    }
    const state = issueKakaoState(res, this.config.secureCookies);
    // 탈퇴한 브라우저면 카카오 로그인 세션이 남아 있어도 카카오 인증을 다시 거침
    const reauth = readCookie(req.headers.cookie, KAKAO_REAUTH_COOKIE) === '1';
    res.redirect(this.kakao.authorizeUrl(state, { forceLogin: reauth }));
  }

  /**
   * 카카오가 돌려보내는 주소 (카카오 콘솔에 등록한 Redirect URI).
   * 성공하면 /api/me 로 303 → 주소창에 code·state가 남지 않아 새로고침·뒤로가기로 콜백이 다시 열리지 않음.
   */
  @Get('kakao/callback')
  @ApiOperation({
    summary: '카카오 로그인 콜백 (카카오가 호출)',
    description: [
      '`/api` 접두사 없음. 직접 부르지 마세요. 카카오 로그인 후 브라우저가 이 주소로 돌아옵니다.',
      `state를 쿠키와 비교하고, 맞으면 로그인한 뒤 ${COOKIE_NOTE} 그다음 \`${AFTER_LOGIN_URL}\`로 303 이동합니다.`,
      `처음 보는 카카오면 계정을 만들지 않고 카카오 가입 쿠키(10분)를 심은 뒤 \`${KAKAO_SIGNUP_URL}\`로 303 이동합니다. 로그인 화면이 이메일을 받아 \`POST /api/auth/kakao/signup/code\` → \`/verify\`로 가입을 마칩니다.`,
      '같은 콜백 주소가 다시 열려도(새로고침·뒤로가기) 이미 로그인돼 있으면 401 대신 내 정보로 이동합니다.',
      '카카오 연결 모드(`GET /api/me/kakao/link`로 시작)면 로그인하지 않고 그 계정에 카카오를 연결한 뒤, 연결을 시작한 호스트의 `/api/me`로 303 이동합니다.',
    ].join('\n\n'),
  })
  @ApiQuery({ name: 'code', required: false, description: '카카오 인가 코드' })
  @ApiQuery({ name: 'state', required: false, description: '`GET /auth/kakao`에서 발급한 값 (state 쿠키와 같아야 함)' })
  @ApiQuery({ name: 'error', required: false, description: '사용자가 취소하면 카카오가 붙여 보냄 (예: access_denied)' })
  @ApiResponse({
    status: 303,
    description: `로그인 성공 → \`${AFTER_LOGIN_URL}\` (이미 로그인된 상태에서 다시 열린 경우도 포함). 처음 보는 카카오 → 카카오 가입 쿠키를 심고 \`${KAKAO_SIGNUP_URL}\`(이메일 확인)`,
  })
  @ApiBadRequestResponse({ description: 'code가 없음' })
  @ApiUnauthorizedResponse({ description: '로그인 취소, state 불일치·만료(10분), 인가 코드가 틀렸거나 이미 씀 → `/auth/kakao`에서 다시 시작' })
  @ApiForbiddenResponse({ description: '정지된 계정' })
  @ApiConflictResponse({ description: '(연결 모드) 이 카카오가 이미 다른 계정에 연결됐거나, 이 계정에 이미 다른 카카오가 연결됨' })
  async kakaoCallback(
    @Query('code') code: string | undefined,
    @Query('state') state: string | undefined,
    @Query('error') error: string | undefined,
    @Req() req: Request,
    @Res() res: Response,
  ) {
    const expected = readCookie(req.headers.cookie, KAKAO_STATE_COOKIE);
    const linkTicket = readCookie(req.headers.cookie, KAKAO_LINK_COOKIE);
    res.clearCookie(KAKAO_STATE_COOKIE, { path: KAKAO_STATE_COOKIE_PATH });
    res.clearCookie(KAKAO_LINK_COOKIE, { path: KAKAO_STATE_COOKIE_PATH });
    if (error) throw new UnauthorizedException('카카오 로그인이 취소되었습니다.');
    if (!state || !expected || !sameString(state, expected)) {
      // 방금 성공한 콜백이 한 번 더 열린 경우(state 쿠키는 이미 지워짐): 이미 로그인돼 있으면 "만료" 대신 내 정보로
      if (readCookie(req.headers.cookie, ACCESS_COOKIE)) return res.redirect(303, AFTER_LOGIN_URL);
      throw new UnauthorizedException('로그인 요청이 만료되었습니다. /auth/kakao 에서 다시 시작해 주세요.');
    }
    if (!code) throw new BadRequestException('code가 없습니다.');
    if (linkTicket) {
      // 연결 모드: 로그인하지 않고, 티켓의 계정에 이 카카오를 붙인 뒤 시작한 호스트로 돌아감
      const ticket = verifyKakaoLinkTicket(this.config.jwt.accessSecret, linkTicket);
      if (!ticket) throw new UnauthorizedException('카카오 연결 요청이 만료되었습니다. 계정 화면에서 다시 시작해 주세요.');
      await this.auth.linkKakao(ticket.userId, code);
      clearKakaoReauth(res, this.config.secureCookies);
      return res.redirect(303, ticket.returnTo);
    }
    const result = await this.auth.loginWithKakao(code, req.ip);
    if ('signup' in result) {
      this.startKakaoSignup(res, result.signup);
      return res.redirect(303, KAKAO_SIGNUP_URL);
    }
    await this.setTokens(result.user, 'kakao', res);
    clearKakaoReauth(res, this.config.secureCookies);
    res.redirect(303, AFTER_LOGIN_URL);
  }

  /** 처음 보는 카카오: 이메일 확인 API에만 실리는 가입 티켓 쿠키(10분)를 심음 */
  private startKakaoSignup(res: Response, profile: KakaoProfile) {
    const ticket = signKakaoSignupTicket(this.config.jwt.accessSecret, {
      kakaoId: profile.id,
      nickname: profile.nickname,
      providerEmail: profile.email,
      exp: Date.now() + KAKAO_SIGNUP_TTL_MS,
    });
    res.cookie(KAKAO_SIGNUP_COOKIE, ticket, {
      httpOnly: true,
      sameSite: 'lax',
      secure: this.config.secureCookies,
      path: KAKAO_SIGNUP_COOKIE_PATH,
      maxAge: KAKAO_SIGNUP_TTL_MS,
    });
  }

  private kakaoSignupTicket(req: Request): KakaoSignupTicket {
    const ticket = verifyKakaoSignupTicket(this.config.jwt.accessSecret, readCookie(req.headers.cookie, KAKAO_SIGNUP_COOKIE));
    if (!ticket) throw new UnauthorizedException(KAKAO_SIGNUP_EXPIRED);
    return ticket;
  }

  /** 토큰 발급 → 쿠키 → 내 정보 응답 */
  private async issue(user: User, method: string, res: Response): Promise<MeResponse[]> {
    await this.setTokens(user, method, res);
    return [await this.me.getMe(user)];
  }

  private async setTokens(user: User, method: string, res: Response) {
    const pair = await this.tokens.issue(String(user.id), { method });
    setAuthCookies(res, pair, { ...this.cookieScope, refreshTtlMs: this.refreshTtlMs });
  }
}
