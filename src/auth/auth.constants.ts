/** AuthConfig 주입 토큰 */
export const AUTH_CONFIG = Symbol('AUTH_CONFIG');

/** 쿠키 이름 */
export const ACCESS_COOKIE = 'access_token';
export const REFRESH_COOKIE = 'refresh_token';
/** GET /auth/kakao → 콜백 사이 CSRF 방지용 state */
export const KAKAO_STATE_COOKIE = 'kakao_state';
/** 카카오 연결 모드: GET /auth/kakao?link=티켓 → 콜백까지 연결할 계정 티켓을 들고 감 */
export const KAKAO_LINK_COOKIE = 'kakao_link';
/**
 * 탈퇴한 브라우저 표시 (로그아웃은 해당 없음). 있으면 다음 카카오 로그인에 prompt=login을 붙여 카카오 인증을 다시 거치게 함.
 * 카카오 로그인에 성공하면 지움
 */
export const KAKAO_REAUTH_COOKIE = 'kakao_reauth';

/** refresh 쿠키는 이 경로 아래 요청에만 실려 감 (/api/auth/refresh, /api/auth/logout) */
export const REFRESH_COOKIE_PATH = '/api/auth';
