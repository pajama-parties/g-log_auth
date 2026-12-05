import { createHmac, timingSafeEqual } from 'node:crypto';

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

/** 티켓 종류별로 키를 따로 만들어, 한 종류의 티켓을 다른 종류로 쓸 수 없게 함 */
type TicketPurpose = 'kakao-link' | 'kakao-signup';

function signature(jwtSecret: string, purpose: TicketPurpose, payload: string): string {
  const key = createHmac('sha256', jwtSecret).update(`g-log:${purpose}`).digest();
  return createHmac('sha256', key).update(payload).digest('base64url');
}

function signTicket(jwtSecret: string, purpose: TicketPurpose, body: object): string {
  const payload = Buffer.from(JSON.stringify(body)).toString('base64url');
  return `${payload}.${signature(jwtSecret, purpose, payload)}`;
}

/** 서명이 맞으면 JSON 본문, 아니면 null (만료 확인은 부르는 쪽) */
function openTicket(jwtSecret: string, purpose: TicketPurpose, token: string | undefined): Record<string, unknown> | null {
  if (!token) return null;
  const [payload, sig, extra] = token.split('.');
  if (!payload || !sig || extra !== undefined) return null;
  const expected = Buffer.from(signature(jwtSecret, purpose, payload));
  const actual = Buffer.from(sig);
  if (expected.length !== actual.length || !timingSafeEqual(expected, actual)) return null;
  try {
    const body: unknown = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    return body && typeof body === 'object' ? (body as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

export function signKakaoLinkTicket(jwtSecret: string, ticket: KakaoLinkTicket): string {
  return signTicket(jwtSecret, 'kakao-link', ticket);
}

/** 서명이 틀렸거나, 형식이 이상하거나, 만료됐으면 null */
export function verifyKakaoLinkTicket(jwtSecret: string, token: string | undefined, now = Date.now()): KakaoLinkTicket | null {
  const t = openTicket(jwtSecret, 'kakao-link', token);
  if (!t || !Number.isSafeInteger(t.userId) || typeof t.returnTo !== 'string' || typeof t.exp !== 'number') return null;
  if (t.exp <= now) return null;
  return { userId: t.userId as number, returnTo: t.returnTo, exp: t.exp };
}

/**
 * 카카오 가입 티켓: 처음 보는 카카오로 로그인했을 때, 이메일을 확인하기 전까지 카카오 정보를 들고 있는 값.
 * 계정은 이메일 코드 인증이 끝난 뒤에 만들거나 같은 이메일 계정에 합침 (POST /api/auth/kakao/signup/verify).
 */
export interface KakaoSignupTicket {
  /** 카카오 회원번호 */
  kakaoId: string;
  nickname: string | null;
  /** 카카오가 알려 준 이메일 (동의했을 때만). 기록용이며 계정 이메일로 쓰지 않음 */
  providerEmail: string | null;
  /** 만료 시각 (ms) */
  exp: number;
}

export const KAKAO_SIGNUP_TTL_MS = 10 * 60 * 1000;

export function signKakaoSignupTicket(jwtSecret: string, ticket: KakaoSignupTicket): string {
  return signTicket(jwtSecret, 'kakao-signup', ticket);
}

/** 서명이 틀렸거나, 형식이 이상하거나, 만료됐으면 null */
export function verifyKakaoSignupTicket(jwtSecret: string, token: string | undefined, now = Date.now()): KakaoSignupTicket | null {
  const t = openTicket(jwtSecret, 'kakao-signup', token);
  if (!t || typeof t.kakaoId !== 'string' || !t.kakaoId || typeof t.exp !== 'number') return null;
  if (t.exp <= now) return null;
  const optional = (v: unknown) => (typeof v === 'string' ? v : null);
  return { kakaoId: t.kakaoId, nickname: optional(t.nickname), providerEmail: optional(t.providerEmail), exp: t.exp };
}
