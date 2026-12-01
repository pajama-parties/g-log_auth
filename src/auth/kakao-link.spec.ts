import { kakaoSignupPlan, signKakaoLinkTicket, verifyKakaoLinkTicket } from './kakao-link.js';

describe('kakaoSignupPlan (처음 보는 카카오 계정)', () => {
  const account = (o: Partial<{ emailVerified: boolean; hasPassword: boolean; hasKakao: boolean }> = {}) => ({
    emailVerified: false,
    hasPassword: false,
    hasKakao: false,
    ...o,
  });

  it('카카오 이메일이 없으면 이메일 없는 새 계정', () => {
    expect(kakaoSignupPlan(null, null)).toBe('new-without-email');
    expect(kakaoSignupPlan(null, account({ emailVerified: true }))).toBe('new-without-email');
  });

  it('같은 이메일 계정이 없으면 카카오 이메일로 새 계정', () => {
    expect(kakaoSignupPlan('a@example.com', null)).toBe('new-with-email');
  });

  it('같은 이메일의 인증된 계정이면 그 계정에 연결', () => {
    expect(kakaoSignupPlan('a@example.com', account({ emailVerified: true }))).toBe('link');
    expect(kakaoSignupPlan('a@example.com', account({ emailVerified: true, hasPassword: true }))).toBe('link');
  });

  it('코드만 요청한 빈 계정(미인증·비밀번호 없음)은 가져감', () => {
    expect(kakaoSignupPlan('a@example.com', account())).toBe('claim');
  });

  it('인증 안 한 비밀번호 계정이나, 이미 다른 카카오가 붙은 계정은 합치지 않음', () => {
    expect(kakaoSignupPlan('a@example.com', account({ hasPassword: true }))).toBe('new-without-email');
    expect(kakaoSignupPlan('a@example.com', account({ emailVerified: true, hasKakao: true }))).toBe('new-without-email');
  });
});

describe('카카오 연결 티켓', () => {
  const secret = 'x'.repeat(48);
  const now = 1_800_000_000_000;
  const ticket = { userId: 42, returnTo: 'http://127.0.0.1:3000/api/me', exp: now + 60_000 };

  it('서명한 값을 그대로 돌려받음', () => {
    expect(verifyKakaoLinkTicket(secret, signKakaoLinkTicket(secret, ticket), now)).toEqual(ticket);
  });

  it('만료됐거나, 다른 키로 서명했거나, 내용을 바꾸면 null', () => {
    const token = signKakaoLinkTicket(secret, ticket);
    expect(verifyKakaoLinkTicket(secret, token, ticket.exp)).toBeNull();
    expect(verifyKakaoLinkTicket('y'.repeat(48), token, now)).toBeNull();
    const [, sig] = token.split('.');
    const forged = Buffer.from(JSON.stringify({ ...ticket, userId: 1 })).toString('base64url');
    expect(verifyKakaoLinkTicket(secret, `${forged}.${sig}`, now)).toBeNull();
  });

  it('형식이 이상하면 null', () => {
    expect(verifyKakaoLinkTicket(secret, undefined, now)).toBeNull();
    expect(verifyKakaoLinkTicket(secret, 'abc', now)).toBeNull();
    expect(verifyKakaoLinkTicket(secret, 'a.b.c', now)).toBeNull();
  });
});
