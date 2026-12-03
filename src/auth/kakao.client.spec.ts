import { afterEach, describe, expect, it, vi } from 'vitest';
import { authConfig } from '../config/auth.config.js';
import { KakaoClient } from './kakao.client.js';

function clientFor(nodeEnv: string | undefined, extra: Record<string, string> = {}) {
  const env: Record<string, string | undefined> = {
    NODE_ENV: nodeEnv,
    KAKAO_CLIENT_ID: 'client-id',
    KAKAO_REDIRECT_URI: 'http://localhost:3000/auth/kakao/callback',
    JWT_ACCESS_SECRET: 'x'.repeat(32),
    ...extra,
  };
  return new KakaoClient(authConfig((key) => env[key]));
}

describe('KakaoClient.authorizeUrl', () => {
  it('개발 환경에서는 prompt=login을 붙여 매번 로그인 화면을 띄운다', () => {
    const url = new URL(clientFor(undefined).authorizeUrl('state-1'));
    expect(url.searchParams.get('prompt')).toBe('login');
    expect(url.searchParams.get('state')).toBe('state-1');
    expect(url.searchParams.get('client_id')).toBe('client-id');
  });

  it('KAKAO_FORCE_LOGIN=true면 운영 환경에서도 prompt=login, false면 개발 환경에서도 안 붙임', () => {
    const prodForced = clientFor('production', { KAKAO_FORCE_LOGIN: 'true' });
    expect(new URL(prodForced.authorizeUrl('s')).searchParams.get('prompt')).toBe('login');
    const devOff = clientFor(undefined, { KAKAO_FORCE_LOGIN: 'false' });
    expect(new URL(devOff.authorizeUrl('s')).searchParams.has('prompt')).toBe(false);
    expect(() => clientFor('production', { KAKAO_FORCE_LOGIN: 'yes' })).toThrow(/true 또는 false/);
  });

  it('동의항목(scope): 기본은 닉네임·이메일, KAKAO_SCOPE로 바꿀 수 있다', () => {
    expect(new URL(clientFor(undefined).authorizeUrl('s')).searchParams.get('scope')).toBe('profile_nickname,account_email');
    const custom = clientFor(undefined, { KAKAO_SCOPE: 'profile_nickname, profile_image' });
    // 이메일은 KAKAO_SCOPE에서 빠져 있어도 항상 요청
    expect(new URL(custom.authorizeUrl('s')).searchParams.get('scope')).toBe('profile_nickname,profile_image,account_email');
  });

  it('운영 환경(NODE_ENV=production)에서는 prompt를 붙이지 않는다', () => {
    const url = new URL(clientFor('production').authorizeUrl('state-1'));
    expect(url.searchParams.has('prompt')).toBe(false);
    expect(url.searchParams.get('response_type')).toBe('code');
  });
});

describe('KakaoClient.unlink', () => {
  afterEach(() => vi.unstubAllGlobals());

  function stubFetch(status: number, body: unknown) {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify(body), { status }));
    vi.stubGlobal('fetch', fetchMock);
    return fetchMock;
  }

  it('Admin 키로 회원번호를 지정해 카카오 앱 연결을 끊는다', async () => {
    const fetchMock = stubFetch(200, { id: 12345 });
    const ok = await clientFor('production', { KAKAO_ADMIN_KEY: 'admin-key' }).unlink('12345');
    expect(ok).toBe(true);
    const [url, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe('https://kapi.kakao.com/v1/user/unlink');
    expect(init.method).toBe('POST');
    expect((init.headers as Record<string, string>).Authorization).toBe('KakaoAK admin-key');
    const body = init.body as URLSearchParams;
    expect(body.get('target_id_type')).toBe('user_id');
    expect(body.get('target_id')).toBe('12345');
  });

  it('KAKAO_ADMIN_KEY가 없으면 카카오에 요청하지 않고 false', async () => {
    const fetchMock = stubFetch(200, {});
    expect(await clientFor('production').unlink('12345')).toBe(false);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('이미 끊긴 사용자(-101)면 true, 그 밖의 실패나 연결 오류는 예외 없이 false', async () => {
    const client = clientFor('production', { KAKAO_ADMIN_KEY: 'admin-key' });
    stubFetch(400, { code: -101, msg: 'not registered user' });
    expect(await client.unlink('1')).toBe(true);
    stubFetch(401, { code: -401, msg: 'invalid admin key' });
    expect(await client.unlink('1')).toBe(false);
    vi.stubGlobal('fetch', vi.fn(async () => { throw new TypeError('fetch failed'); }));
    expect(await client.unlink('1')).toBe(false);
  });
});

describe('KakaoClient.authorizeUrl forceLogin 옵션', () => {
  it('운영 환경이어도 forceLogin: true(탈퇴한 브라우저)면 이번 요청만 prompt=login', () => {
    const client = clientFor('production');
    expect(new URL(client.authorizeUrl('s', { forceLogin: true })).searchParams.get('prompt')).toBe('login');
    expect(new URL(client.authorizeUrl('s', { forceLogin: false })).searchParams.has('prompt')).toBe(false);
  });
});
