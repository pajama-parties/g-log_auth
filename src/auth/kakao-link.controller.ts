import { Controller, Delete, Get, HttpCode, Inject, Req, Res } from '@nestjs/common';
import { CurrentUser } from '@nestjs/authentication';
import {
  ApiConflictResponse,
  ApiCookieAuth,
  ApiNoContentResponse,
  ApiNotFoundResponse,
  ApiOperation,
  ApiResponse,
  ApiTags,
  ApiUnauthorizedResponse,
} from '@nestjs/swagger';
import type { Request, Response } from 'express';
import type { AuthConfig } from '../config/auth.config.js';
import type { User } from '../database/schema/entities/auth/user.entity.js';
import { ACCESS_COOKIE, AUTH_CONFIG } from './auth.constants.js';
import { AuthService } from './auth.service.js';
import { KAKAO_LINK_TTL_MS, signKakaoLinkTicket } from './kakao-link.js';

/** 연결이 끝나면 돌아갈 곳 (연결을 시작한 호스트의 내 정보) */
export const AFTER_LINK_PATH = '/api/me';

/**
 * 계정 화면의 카카오 연결·해제. 로그인 필요 (전역 가드).
 * AuthModule이 MeModule을 가져다 쓰고 있어서(순환 방지) 계정 API지만 AuthModule에 둠.
 */
@ApiTags('계정')
@ApiCookieAuth(ACCESS_COOKIE)
@ApiUnauthorizedResponse({ description: '로그인 안 됨 / access 토큰 만료 → POST /api/auth/refresh' })
@Controller('me/kakao')
export class KakaoLinkController {
  constructor(
    private readonly auth: AuthService,
    @Inject(AUTH_CONFIG) private readonly config: AuthConfig,
  ) {}

  @Get('link')
  @ApiOperation({
    summary: '카카오 연결 시작 (브라우저 이동용)',
    description: [
      '계정 화면의 "카카오 연결" 버튼. fetch가 아니라 브라우저를 `/api/me/kakao/link`로 이동시키세요 (`<a href>` 또는 `location.href`).',
      '로그인한 계정을 담은 연결 티켓(10분)을 만들어 `/auth/kakao?link=티켓`으로 보내고, 카카오 로그인이 끝나면 이 계정에 카카오가 연결된 뒤 `/api/me`로 돌아옵니다.',
      '그 카카오 계정이 이미 다른 g-log 계정에 연결돼 있거나, 이 계정에 이미 다른 카카오가 연결돼 있으면 콜백에서 409입니다.',
    ].join('\n\n'),
  })
  @ApiResponse({ status: 302, description: '`/auth/kakao?link=...`(Redirect URI 호스트)로 이동' })
  startLink(@CurrentUser() user: User, @Req() req: Request, @Res() res: Response) {
    const ticket = signKakaoLinkTicket(this.config.jwt.accessSecret, {
      userId: user.id,
      // 시작한 호스트로 돌아감 (127.0.0.1에서 시작하면 로그인 쿠키도 127.0.0.1에 있음). 서명돼 있어 중간에 바꿀 수 없음
      returnTo: `${req.protocol}://${req.headers.host}${AFTER_LINK_PATH}`,
      exp: Date.now() + KAKAO_LINK_TTL_MS,
    });
    const start = new URL('/auth/kakao', this.config.kakao.redirectUri);
    start.searchParams.set('link', ticket);
    res.redirect(start.toString());
  }

  @Delete()
  @HttpCode(204)
  @ApiOperation({
    summary: '카카오 연결 해제',
    description: [
      '이 계정에서 카카오 로그인을 뗍니다. 이후에는 이메일 코드 로그인으로 들어옵니다.',
      '이메일이 없는 계정(카카오 가입 때 이메일 제공에 동의하지 않은 계정)은 해제하면 로그인할 수 없어서 409입니다.',
      '참고: 같은 이메일의 카카오 계정으로 다시 카카오 로그인하면 "같은 이메일이면 같은 계정" 규칙으로 다시 연결됩니다.',
    ].join('\n\n'),
  })
  @ApiNoContentResponse({ description: '연결을 해제했습니다.' })
  @ApiConflictResponse({ description: '이메일이 없는 계정이라 해제할 수 없음' })
  @ApiNotFoundResponse({ description: '연결된 카카오 계정이 없음' })
  async unlink(@CurrentUser() user: User): Promise<void> {
    await this.auth.unlinkKakao(user.id);
  }
}
