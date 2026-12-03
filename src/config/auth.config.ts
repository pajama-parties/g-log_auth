import type { Duration } from '@nestjs/authentication';
import type { EnvGetter } from './database.config.js';

export interface AuthConfig {
  kakao: {
    clientId: string;
    /** 카카오 콘솔에서 Client Secret을 "사용함"으로 했을 때만 */
    clientSecret?: string;
    redirectUri: string;
    /** 카카오 JavaScript SDK 키 (브라우저 로그인 버튼용). 없으면 SDK 로그인 버튼 비활성 */
    javascriptKey?: string;
    /**
     * true면 인가 요청에 prompt=login을 붙여 카카오 세션·이전 동의가 있어도 매번 카카오 로그인 화면을 띄움.
     * KAKAO_FORCE_LOGIN=true/false로 정하고, 없으면 개발 환경에서만 true
     */
    forceLogin: boolean;
    /** 로그인할 때 요청할 동의항목 (쉼표 구분). 카카오 콘솔 > 동의항목에서 켜 둔 항목만 넣을 수 있음. account_email은 항상 포함 */
    scope: string;
    /**
     * 카카오 Admin 키 (내 애플리케이션 > 앱 키 > Admin 키). 탈퇴·카카오 연결 해제 때 카카오 쪽 앱 연결도 끊는 데 씀.
     * 없으면 우리 DB에서만 지우고 카카오 연결은 남음 (다시 로그인하면 동의 화면 없이 바로 가입됨)
     */
    adminKey?: string;
  };
  jwt: {
    /** HS256 키. 32바이트 이상 (짧으면 앱이 시작되지 않음) */
    accessSecret: string;
    accessTtl: Duration;
    refreshTtl: Duration;
  };
  /** 운영(HTTPS)에서만 쿠키에 Secure */
  secureCookies: boolean;
  /**
   * 로그인 쿠키(access_token, refresh_token)를 심을 도메인 (COOKIE_DOMAIN, 예: parjama-parties.online).
   * 정하면 서비스·어드민·센서 실시간 보기가 한 번의 로그인을 함께 쓴다. 비우면 요청한 호스트에만 심음 (로컬 개발)
   */
  cookieDomain?: string;
}

/** COOKIE_DOMAIN: 앞의 점은 떼고, 점이 하나 이상 있는 도메인만 허용 */
export function parseCookieDomain(value: string | undefined): string | undefined {
  const domain = value?.trim().toLowerCase().replace(/^\./, '');
  if (!domain) return undefined;
  if (!/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(domain)) {
    throw new Error(`환경 변수 COOKIE_DOMAIN="${value}" 형식이 잘못되었습니다. 예: parjama-parties.online`);
  }
  return domain;
}

/** 기본 동의항목: 닉네임(가입 이름) + 카카오계정 이메일 */
export const DEFAULT_KAKAO_SCOPE = 'profile_nickname,account_email';
/** 카카오 로그인은 이메일이 있어야 가입·로그인되므로 KAKAO_SCOPE에 빠져 있어도 항상 요청 */
export const REQUIRED_KAKAO_SCOPE = 'account_email';

function kakaoScope(raw: string | undefined): string {
  const items = (raw || DEFAULT_KAKAO_SCOPE).split(',').map((s) => s.trim()).filter(Boolean);
  if (!items.includes(REQUIRED_KAKAO_SCOPE)) items.push(REQUIRED_KAKAO_SCOPE);
  return items.join(',');
}

/** '15m', '14d' 형식만 허용 (쿠키 maxAge 계산과 같은 형식) */
function duration(get: EnvGetter, key: string, fallback: string): Duration {
  const value = get(key) || fallback;
  if (!/^\d+[smhd]$/.test(value)) {
    throw new Error(`환경 변수 ${key}="${value}" 형식이 잘못되었습니다. 예: 15m, 14d (단위 s/m/h/d)`);
  }
  return value as Duration;
}

/** true/false 환경 변수. 비어 있으면 기본값 */
function flag(get: EnvGetter, key: string, fallback: boolean): boolean {
  const value = get(key)?.trim().toLowerCase();
  if (!value) return fallback;
  if (value === 'true') return true;
  if (value === 'false') return false;
  throw new Error(`환경 변수 ${key}="${value}" 는 true 또는 false 여야 합니다.`);
}

function required(get: EnvGetter, key: string): string {
  const value = get(key);
  if (value === undefined || value === '') {
    throw new Error(`환경 변수 ${key} 가 비어 있습니다. backend/.env 를 확인하세요 (.env.example 참고).`);
  }
  return value;
}

export function authConfig(get: EnvGetter): AuthConfig {
  const production = get('NODE_ENV') === 'production';
  return {
    kakao: {
      clientId: required(get, 'KAKAO_CLIENT_ID'),
      clientSecret: get('KAKAO_CLIENT_SECRET') || undefined,
      redirectUri: required(get, 'KAKAO_REDIRECT_URI'),
      javascriptKey: get('KAKAO_JAVASCRIPT_KEY') || undefined,
      forceLogin: flag(get, 'KAKAO_FORCE_LOGIN', !production),
      scope: kakaoScope(get('KAKAO_SCOPE')),
      adminKey: get('KAKAO_ADMIN_KEY')?.trim() || undefined,
    },
    jwt: {
      accessSecret: required(get, 'JWT_ACCESS_SECRET'),
      accessTtl: duration(get, 'JWT_ACCESS_EXPIRES_IN', '15m'),
      refreshTtl: duration(get, 'JWT_REFRESH_EXPIRES_IN', '14d'),
    },
    secureCookies: production,
    cookieDomain: parseCookieDomain(get('COOKIE_DOMAIN')),
  };
}
