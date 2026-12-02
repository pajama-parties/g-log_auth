import { describe, expect, it } from 'vitest';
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

  it('동의항목(scope): 기본은 닉네임, KAKAO_SCOPE로 바꿀 수 있다', () => {
    expect(new URL(clientFor(undefined).authorizeUrl('s')).searchParams.get('scope')).toBe('profile_nickname');
    const withEmail = clientFor(undefined, { KAKAO_SCOPE: 'profile_nickname, account_email' });
    expect(new URL(withEmail.authorizeUrl('s')).searchParams.get('scope')).toBe('profile_nickname,account_email');
  });

  it('운영 환경(NODE_ENV=production)에서는 prompt를 붙이지 않는다', () => {
    const url = new URL(clientFor('production').authorizeUrl('state-1'));
    expect(url.searchParams.has('prompt')).toBe(false);
    expect(url.searchParams.get('response_type')).toBe('code');
  });
});
