import { signKakaoLinkTicket, signKakaoSignupTicket, verifyKakaoLinkTicket, verifyKakaoSignupTicket } from './kakao-link.js';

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

describe('카카오 가입 티켓', () => {
  const secret = 'x'.repeat(48);
  const now = 1_800_000_000_000;
  const ticket = { kakaoId: '12345', nickname: '김집사', providerEmail: null, exp: now + 60_000 };

  it('서명한 값을 그대로 돌려받음', () => {
    expect(verifyKakaoSignupTicket(secret, signKakaoSignupTicket(secret, ticket), now)).toEqual(ticket);
  });

  it('만료됐거나, 다른 키로 서명했거나, 내용을 바꾸면 null', () => {
    const token = signKakaoSignupTicket(secret, ticket);
    expect(verifyKakaoSignupTicket(secret, token, ticket.exp)).toBeNull();
    expect(verifyKakaoSignupTicket('y'.repeat(48), token, now)).toBeNull();
    const [, sig] = token.split('.');
    const forged = Buffer.from(JSON.stringify({ ...ticket, kakaoId: '999' })).toString('base64url');
    expect(verifyKakaoSignupTicket(secret, `${forged}.${sig}`, now)).toBeNull();
  });

  it('연결 티켓과 가입 티켓은 서로 바꿔 쓸 수 없음', () => {
    const link = signKakaoLinkTicket(secret, { userId: 1, returnTo: 'http://x/api/me', exp: now + 60_000 });
    expect(verifyKakaoSignupTicket(secret, link, now)).toBeNull();
    expect(verifyKakaoLinkTicket(secret, signKakaoSignupTicket(secret, ticket), now)).toBeNull();
  });
});
