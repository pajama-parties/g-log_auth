import { createHmac, timingSafeEqual } from 'node:crypto';

/** 카카오 계정과 같은 이메일을 쓰는 기존 계정의 상태 */
export interface EmailAccountState {
  /** 이메일 코드 인증을 마쳤는지 (email_verified) */
  emailVerified: boolean;
  /** 비밀번호로 가입했는지 */
  hasPassword: boolean;
  /** 이미 (다른) 카카오 계정이 연결돼 있는지 */
  hasKakao: boolean;
}

/**
 * 처음 보는 카카오 계정으로 로그인했을 때 어떻게 할지.
 * - link: 같은 이메일의 인증된 계정에 카카오를 붙임 (이메일 로그인과 같은 계정이 됨)
 * - claim: 코드만 요청하고 인증 안 한 빈 계정(비밀번호 없음)을 가져가서 붙임. 카카오가 이메일 소유를 확인했으므로 인증 처리
 * - new-with-email: 새 계정 + 카카오 이메일을 계정 이메일로 저장 (나중에 이메일 코드 로그인하면 같은 계정)
 * - new-without-email: 새 계정, 이메일 비움. 이메일이 없거나, 같은 이메일 계정을 안전하게 합칠 수 없을 때
 *
 * 인증 안 한 비밀번호 계정은 합치지 않음: 남이 내 이메일로 먼저 비밀번호 가입해 둔 계정일 수 있어서,
 * 합치면 그 사람이 비밀번호로 내 카카오 계정의 데이터에 들어올 수 있음.
 */
export type KakaoSignupPlan = 'link' | 'claim' | 'new-with-email' | 'new-without-email';

export function kakaoSignupPlan(kakaoEmail: string | null, byEmail: EmailAccountState | null): KakaoSignupPlan {
  if (!kakaoEmail) return 'new-without-email';
  if (!byEmail) return 'new-with-email';
  if (byEmail.hasKakao) return 'new-without-email'; // 계정 하나에 카카오는 하나만
  if (byEmail.emailVerified) return 'link';
  if (!byEmail.hasPassword) return 'claim';
  return 'new-without-email';
}

/**
 * 카카오 연결 티켓: 로그인한 사용자가 연결을 시작했다는 증명.
 * 연결은 127.0.0.1에서 시작해도 카카오 콜백은 Redirect URI 호스트(localhost)로 오므로 로그인 쿠키를 쓸 수 없음 → 서명한 값으로 넘김.
 * 형식: base64url(JSON) + '.' + base64url(HMAC-SHA256). 키는 JWT 키에서 용도별로 따로 만들어 access 토큰과 섞이지 않게 함.
 */
export interface KakaoLinkTicket {
  userId: number;
  /** 연결이 끝나면 돌아갈 주소 (시작한 호스트의 /api/me) */
  returnTo: string;
  /** 만료 시각 (ms) */
  exp: number;
}

export const KAKAO_LINK_TTL_MS = 10 * 60 * 1000;

function linkKey(jwtSecret: string): Buffer {
  return createHmac('sha256', jwtSecret).update('g-log:kakao-link').digest();
}

function signature(jwtSecret: string, payload: string): string {
  return createHmac('sha256', linkKey(jwtSecret)).update(payload).digest('base64url');
}

export function signKakaoLinkTicket(jwtSecret: string, ticket: KakaoLinkTicket): string {
  const payload = Buffer.from(JSON.stringify(ticket)).toString('base64url');
  return `${payload}.${signature(jwtSecret, payload)}`;
}

/** 서명이 틀렸거나, 형식이 이상하거나, 만료됐으면 null */
export function verifyKakaoLinkTicket(jwtSecret: string, token: string | undefined, now = Date.now()): KakaoLinkTicket | null {
  if (!token) return null;
  const [payload, sig, extra] = token.split('.');
  if (!payload || !sig || extra !== undefined) return null;
  const expected = Buffer.from(signature(jwtSecret, payload));
  const actual = Buffer.from(sig);
  if (expected.length !== actual.length || !timingSafeEqual(expected, actual)) return null;
  try {
    const t = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as Partial<KakaoLinkTicket>;
    if (!Number.isSafeInteger(t.userId) || typeof t.returnTo !== 'string' || typeof t.exp !== 'number') return null;
    if (t.exp <= now) return null;
    return { userId: t.userId as number, returnTo: t.returnTo, exp: t.exp };
  } catch {
    return null;
  }
}
