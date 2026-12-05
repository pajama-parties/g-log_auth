/** AuthConfig 주입 토큰 */
export const AUTH_CONFIG = Symbol('AUTH_CONFIG');

/** 쿠키 이름 */
export const ACCESS_COOKIE = 'access_token';
export const REFRESH_COOKIE = 'refresh_token';
/** GET /auth/kakao → 콜백 사이 CSRF 방지용 state */
export const KAKAO_STATE_COOKIE = 'kakao_state';
/** 카카오 연결 모드: GET /auth/kakao?link=티켓 → 콜백까지 연결할 계정 티켓을 들고 감 */
export const KAKAO_LINK_COOKIE = 'kakao_link';
/** 처음 보는 카카오: 이메일 확인(코드 인증)이 끝날 때까지 카카오 가입 티켓을 들고 있음 */
export const KAKAO_SIGNUP_COOKIE = 'kakao_signup';
/** 카카오 가입 티켓 쿠키는 이메일 확인 API에만 실림 */
export const KAKAO_SIGNUP_COOKIE_PATH = '/api/auth/kakao/signup';
/**
 * 탈퇴한 브라우저 표시 (로그아웃은 해당 없음). 있으면 다음 카카오 로그인에 prompt=login을 붙여 카카오 인증을 다시 거치게 함.
 * 카카오 로그인에 성공하면 지움
 */
export const KAKAO_REAUTH_COOKIE = 'kakao_reauth';

/**
 * refresh 쿠키 경로. 웹(PHP)이 페이지 요청(/, /dashboard ...)에서 받은 쿠키로 대신 갱신하므로 모든 경로에 실려야 함.
 * (/api/auth 로 좁히면 PHP가 refresh 토큰을 못 받아 access 만료 15분 뒤 로그인 화면으로 튕김)
 */
export const REFRESH_COOKIE_PATH = '/';
/** 예전 refresh 쿠키 경로. 남아 있으면 /api/auth 요청에 먼저 실려 이미 쓴 토큰으로 판정되므로 발급·삭제 때 함께 지움 */
export const LEGACY_REFRESH_COOKIE_PATH = '/api/auth';
