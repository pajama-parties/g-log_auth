import { BadGatewayException, Inject, Injectable, Logger, UnauthorizedException } from '@nestjs/common';
import type { AuthConfig } from '../config/auth.config.js';
import { AUTH_CONFIG } from './auth.constants.js';

export interface KakaoProfile {
  /** 카카오 회원번호 */
  id: string;
  nickname: string | null;
  /** 동의항목에 이메일이 없으면 null */
  email: string | null;
  profileImageUrl: string | null;
}

interface KakaoTokenResponse {
  access_token: string;
  refresh_token?: string;
  expires_in: number;
}

interface KakaoUserResponse {
  id: number;
  kakao_account?: {
    email?: string;
    is_email_verified?: boolean;
    profile?: { nickname?: string; profile_image_url?: string };
  };
}

const TIMEOUT_MS = 5000;

/** 카카오 REST API: 인가 코드 → 토큰 → 사용자 정보 */
@Injectable()
export class KakaoClient {
  private readonly logger = new Logger(KakaoClient.name);

  constructor(@Inject(AUTH_CONFIG) private readonly config: AuthConfig) {}

  /**
   * 카카오 로그인 화면 주소 (GET /auth/kakao 에서 사용).
   * forceLogin: 이번 요청만 prompt=login (로그아웃·탈퇴한 브라우저). KAKAO_FORCE_LOGIN이 켜져 있으면 항상
   */
  authorizeUrl(state: string, opts: { forceLogin?: boolean } = {}): string {
    const url = new URL('https://kauth.kakao.com/oauth/authorize');
    const params = new URLSearchParams({
      response_type: 'code',
      client_id: this.config.kakao.clientId,
      redirect_uri: this.config.kakao.redirectUri,
      state,
      // 동의하지 않았던 항목이 있으면 카카오가 추가 동의 화면을 띄움
      scope: this.config.kakao.scope,
    });
    // 카카오 로그인 세션이 남아 있어도 카카오 로그인 화면을 다시 띄움 (인증을 다시 거침)
    if (this.config.kakao.forceLogin || opts.forceLogin) params.set('prompt', 'login');
    url.search = params.toString();
    return url.toString();
  }

  /** 인가 코드로 사용자 정보까지 가져오기. 코드가 틀렸거나 만료됐으면 401 */
  async profileFromCode(code: string): Promise<KakaoProfile> {
    const token = await this.exchangeCode(code);
    return this.fetchProfile(token.access_token);
  }

  private async exchangeCode(code: string): Promise<KakaoTokenResponse> {
    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      client_id: this.config.kakao.clientId,
      redirect_uri: this.config.kakao.redirectUri,
      code,
    });
    if (this.config.kakao.clientSecret) body.set('client_secret', this.config.kakao.clientSecret);

    const res = await this.request('https://kauth.kakao.com/oauth/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded;charset=utf-8' },
      body,
    });
    if (res.ok) return (await res.json()) as KakaoTokenResponse;

    const error = (await res.json().catch(() => ({}))) as { error?: string; error_code?: string; error_description?: string };
    this.logger.warn(`카카오 토큰 발급 실패 ${res.status} ${error.error_code ?? ''} ${error.error_description ?? ''}`);
    // invalid_grant: 코드가 틀렸거나, 이미 썼거나, 만료됐거나, redirect_uri가 다름 → 다시 로그인
    if (res.status === 400 || res.status === 401) throw new UnauthorizedException('카카오 인가 코드가 유효하지 않습니다.');
    throw new BadGatewayException('카카오 로그인 서버 응답 오류');
  }

  private async fetchProfile(accessToken: string): Promise<KakaoProfile> {
    const res = await this.request('https://kapi.kakao.com/v2/user/me', {
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    if (!res.ok) {
      this.logger.warn(`카카오 사용자 정보 조회 실패 ${res.status}`);
      throw new BadGatewayException('카카오 사용자 정보를 가져오지 못했습니다.');
    }
    const user = (await res.json()) as KakaoUserResponse;
    const account = user.kakao_account ?? {};
    if (!account.profile?.nickname) {
      this.logger.warn('카카오가 닉네임을 주지 않음 → 기본 닉네임으로 가입. 카카오 콘솔 > 동의항목에서 "닉네임"을 켰는지 확인하세요.');
    }
    return {
      id: String(user.id),
      nickname: account.profile?.nickname ?? null,
      // 인증되지 않은 이메일은 쓰지 않음
      email: account.email && account.is_email_verified ? account.email : null,
      profileImageUrl: account.profile?.profile_image_url ?? null,
    };
  }

  /**
   * 카카오 쪽 앱 연결 끊기 (Admin 키로 회원번호 지정). 끊으면 카카오가 이 앱에 대한 동의를 잊으므로,
   * 다음 카카오 로그인 때 동의 화면부터 다시 거침.
   * 탈퇴·연결 해제는 우리 DB 기준으로 이미 끝난 뒤에 부르므로 실패해도 예외를 던지지 않고 로그만 남김.
   * @returns 카카오 연결이 끊긴 상태가 됐으면 true (이미 끊겨 있던 경우 포함)
   */
  async unlink(kakaoUserId: string): Promise<boolean> {
    const adminKey = this.config.kakao.adminKey;
    if (!adminKey) {
      this.logger.warn(`KAKAO_ADMIN_KEY가 없어 카카오 앱 연결을 끊지 못함 (회원번호 ${kakaoUserId}). 다시 로그인하면 동의 화면 없이 가입됩니다.`);
      return false;
    }
    let res: Response;
    try {
      res = await this.request('https://kapi.kakao.com/v1/user/unlink', {
        method: 'POST',
        headers: {
          Authorization: `KakaoAK ${adminKey}`,
          'Content-Type': 'application/x-www-form-urlencoded;charset=utf-8',
        },
        body: new URLSearchParams({ target_id_type: 'user_id', target_id: kakaoUserId }),
      });
    } catch {
      return false; // request()가 이미 로그를 남김
    }
    if (res.ok) return true;

    const error = (await res.json().catch(() => ({}))) as { code?: number; msg?: string };
    // -101: 이 앱에 연결된 사용자가 아님 (카카오 계정 설정에서 사용자가 직접 끊었거나 이미 끊김)
    if (error.code === -101) return true;
    this.logger.warn(`카카오 앱 연결 끊기 실패 ${res.status} ${error.code ?? ''} ${error.msg ?? ''} (회원번호 ${kakaoUserId})`);
    return false;
  }

  private async request(url: string, init: RequestInit): Promise<Response> {
    try {
      return await fetch(url, { ...init, signal: AbortSignal.timeout(TIMEOUT_MS) });
    } catch (err) {
      this.logger.error(`카카오 요청 실패: ${url}`, err instanceof Error ? err.stack : String(err));
      throw new BadGatewayException('카카오 서버에 연결하지 못했습니다.');
    }
  }
}
