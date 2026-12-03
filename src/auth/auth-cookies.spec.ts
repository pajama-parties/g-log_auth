import type { Response } from 'express';
import type { TokenPair } from '@nestjs/authentication';
import {
  clearAuthCookies,
  clearKakaoReauth,
  durationMs,
  markKakaoReauth,
  readCookie,
  setAuthCookies,
} from './auth-cookies.js';

describe('auth-cookies', () => {
  it('durationMs: 15m, 14d 를 밀리초로', () => {
    expect(durationMs('15m')).toBe(15 * 60 * 1000);
    expect(durationMs('14d')).toBe(14 * 24 * 60 * 60 * 1000);
    expect(() => durationMs('2w')).toThrow();
  });

  it('readCookie: 이름이 정확히 같은 쿠키만 읽음', () => {
    const header = 'x_access_token=wrong; access_token=a.b.c; refresh_token=r%2Bx';
    expect(readCookie(header, 'access_token')).toBe('a.b.c');
    expect(readCookie(header, 'refresh_token')).toBe('r+x');
    expect(readCookie(header, 'missing')).toBeUndefined();
    expect(readCookie(undefined, 'access_token')).toBeUndefined();
    expect(readCookie('access_token=%E0%A4%A', 'access_token')).toBeUndefined();
  });

  it('setAuthCookies / clearAuthCookies: refresh 쿠키는 Path=/ (웹 페이지 요청에도 실림), 예전 /api/auth 쿠키는 지움', () => {
    const res = { cookie: vi.fn(), clearCookie: vi.fn() };
    const pair = { accessToken: 'a', refreshToken: 'r', expiresIn: 900 } as TokenPair;
    setAuthCookies(res as unknown as Response, pair, { secure: false, refreshTtlMs: 1000 });
    expect(res.cookie).toHaveBeenCalledWith('refresh_token', 'r', expect.objectContaining({ httpOnly: true, path: '/', maxAge: 1000 }));
    expect(res.clearCookie).toHaveBeenCalledWith('refresh_token', expect.objectContaining({ path: '/api/auth' }));

    res.clearCookie.mockClear();
    clearAuthCookies(res as unknown as Response, false);
    const paths = res.clearCookie.mock.calls.filter(([name]) => name === 'refresh_token').map(([, opts]) => opts.path);
    expect(paths).toEqual(['/', '/api/auth']);
  });

  it('markKakaoReauth / clearKakaoReauth: /auth/kakao 경로의 HttpOnly 쿠키를 심고 지움', () => {
    const res = { cookie: vi.fn(), clearCookie: vi.fn() };
    markKakaoReauth(res as unknown as Response, true);
    expect(res.cookie).toHaveBeenCalledWith('kakao_reauth', '1', expect.objectContaining({ httpOnly: true, secure: true, path: '/auth/kakao' }));
    expect(res.cookie.mock.calls[0][2].maxAge).toBeGreaterThan(30 * 24 * 60 * 60 * 1000);

    clearKakaoReauth(res as unknown as Response, true);
    expect(res.clearCookie).toHaveBeenCalledWith('kakao_reauth', expect.objectContaining({ path: '/auth/kakao' }));
  });
});
