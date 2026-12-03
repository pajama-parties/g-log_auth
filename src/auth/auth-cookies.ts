import type { CookieOptions, Response } from 'express';
import type { TokenPair } from '@nestjs/authentication';
import {
  ACCESS_COOKIE,
  KAKAO_REAUTH_COOKIE,
  LEGACY_REFRESH_COOKIE_PATH,
  REFRESH_COOKIE,
  REFRESH_COOKIE_PATH,
} from './auth.constants.js';
import { KAKAO_STATE_COOKIE_PATH } from './kakao-state.js';

const UNIT_MS = { s: 1000, m: 60_000, h: 3_600_000, d: 86_400_000 } as const;

/** '15m', '14d' 같은 기간 → 밀리초 */
export function durationMs(value: string | number): number {
  if (typeof value === 'number') return value;
  const match = /^(\d+)\s*([smhd])$/.exec(value.trim());
  if (!match) throw new Error(`기간 형식이 잘못되었습니다: "${value}" (예: 15m, 14d)`);
  return Number(match[1]) * UNIT_MS[match[2] as keyof typeof UNIT_MS];
}

/** 요청의 Cookie 헤더에서 값 하나 읽기 */
export function readCookie(header: string | undefined, name: string): string | undefined {
  if (!header) return undefined;
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    if (part.slice(0, eq).trim() === name) {
      try {
        return decodeURIComponent(part.slice(eq + 1).trim());
      } catch {
        return undefined;
      }
    }
  }
  return undefined;
}

function base(secure: boolean): CookieOptions {
  // HttpOnly: JS에서 못 읽음(XSS로 토큰 탈취 방지). SameSite=Lax: 다른 사이트에서 보낸 POST에는 쿠키가 안 실림(CSRF 방지)
  return { httpOnly: true, sameSite: 'lax', secure };
}

/**
 * 로그인 쿠키를 심는 범위.
 * domain이 있으면 그 도메인과 모든 하위 도메인(서비스·어드민·센서 실시간 보기)이 같은 쿠키를 받는다 (통합 로그인).
 * 없으면 요청한 호스트에만 심는다.
 */
export interface AuthCookieScope {
  secure: boolean;
  domain?: string;
}

export function setAuthCookies(res: Response, tokens: TokenPair, opts: AuthCookieScope & { refreshTtlMs: number }) {
  // 새 쿠키와 이름이 같은 다른 범위의 쿠키(예전 /api/auth 경로, 도메인을 쓰기 전 이 호스트에만 심긴 쿠키)를 먼저 지운다.
  // 남아 있으면 같은 이름이 두 개 실려서 이미 쓴 토큰이 먼저 읽힐 수 있다.
  // 지우는 줄을 새 쿠키보다 앞에 둔다: 서비스 WEB(PHP)이 Set-Cookie를 순서대로 읽고 마지막 값을 쓰기 때문
  clearLegacyRefresh(res, opts.secure);
  if (opts.domain) clearHostCookies(res, opts.secure);
  const domain = opts.domain ? { domain: opts.domain } : {};
  res.cookie(ACCESS_COOKIE, tokens.accessToken, { ...base(opts.secure), ...domain, path: '/', maxAge: tokens.expiresIn * 1000 });
  res.cookie(REFRESH_COOKIE, tokens.refreshToken, {
    ...base(opts.secure),
    ...domain,
    path: REFRESH_COOKIE_PATH,
    maxAge: opts.refreshTtlMs,
  });
}

/** 로그아웃: 도메인 쿠키와 이 호스트에만 심긴 쿠키, 예전 경로의 refresh 쿠키를 모두 지운다 (어느 주소에서 로그아웃해도 모든 주소가 로그아웃됨) */
export function clearAuthCookies(res: Response, scope: AuthCookieScope) {
  clearHostCookies(res, scope.secure);
  if (scope.domain) {
    res.clearCookie(ACCESS_COOKIE, { ...base(scope.secure), domain: scope.domain, path: '/' });
    res.clearCookie(REFRESH_COOKIE, { ...base(scope.secure), domain: scope.domain, path: REFRESH_COOKIE_PATH });
  }
  clearLegacyRefresh(res, scope.secure);
}

/** 이 호스트에만 심긴 로그인 쿠키 삭제 */
function clearHostCookies(res: Response, secure: boolean) {
  res.clearCookie(ACCESS_COOKIE, { ...base(secure), path: '/' });
  res.clearCookie(REFRESH_COOKIE, { ...base(secure), path: REFRESH_COOKIE_PATH });
}

/** 예전 경로(/api/auth)에 남은 refresh 쿠키 삭제 */
function clearLegacyRefresh(res: Response, secure: boolean) {
  res.clearCookie(REFRESH_COOKIE, { ...base(secure), path: LEGACY_REFRESH_COOKIE_PATH });
}

/** 다시 인증 표시 쿠키 수명. 로그아웃하고 오래 지나도 다음 카카오 로그인은 인증을 거치게 넉넉히 */
const KAKAO_REAUTH_TTL_MS = 365 * UNIT_MS.d;

/**
 * 탈퇴할 때 (로그아웃할 때는 심지 않음): 이 브라우저의 다음 카카오 로그인은 카카오 인증(로그인 화면)을 다시 거치게 표시.
 * 카카오 쪽 로그인 세션이 남아 있어도 GET /auth/kakao가 prompt=login을 붙임 (KAKAO_STATE_COOKIE_PATH 아래에서만 실려 감)
 */
export function markKakaoReauth(res: Response, secure: boolean) {
  res.cookie(KAKAO_REAUTH_COOKIE, '1', { ...base(secure), path: KAKAO_STATE_COOKIE_PATH, maxAge: KAKAO_REAUTH_TTL_MS });
}

/** 카카오 로그인(또는 연결)에 성공하면 표시를 지움 */
export function clearKakaoReauth(res: Response, secure: boolean) {
  res.clearCookie(KAKAO_REAUTH_COOKIE, { ...base(secure), path: KAKAO_STATE_COOKIE_PATH });
}
