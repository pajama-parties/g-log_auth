import type { Response } from 'express';
import type { TokenPair } from '@nestjs/authentication';
import { parseCookieDomain } from '../config/auth.config.js';
import {
  clearAuthCookies,
  clearKakaoReauth,
  durationMs,
  markKakaoReauth,
  readCookie,
  setAuthCookies,
} from './auth-cookies.js';

describe('auth-cookies', () => {
  const tokens = { accessToken: 'a.b.c', refreshToken: 'r', expiresIn: 900 } as Parameters<typeof setAuthCookies>[1];

  it('setAuthCookies: 도메인이 없으면 이 호스트에만 심음', () => {
    const res = { cookie: vi.fn(), clearCookie: vi.fn() };
    setAuthCookies(res as unknown as Response, tokens, { secure: true, refreshTtlMs: 1000 });
    expect(res.clearCookie).not.toHaveBeenCalledWith('access_token', expect.anything());
    expect(res.cookie).toHaveBeenCalledTimes(2);
    for (const call of res.cookie.mock.calls) expect(call[2]).not.toHaveProperty('domain');
  });

  it('setAuthCookies: 도메인이 있으면 호스트 쿠키를 지우고 도메인 쿠키를 심음 (통합 로그인)', () => {
    const res = { cookie: vi.fn(), clearCookie: vi.fn() };
    const order: string[] = [];
    res.cookie.mockImplementation((name: string, value: string) => order.push(`set ${name}=${value}`));
    res.clearCookie.mockImplementation((name: string) => order.push(`clear ${name}`));
    setAuthCookies(res as unknown as Response, tokens, { secure: true, domain: 'example.com', refreshTtlMs: 1000 });
    expect(res.clearCookie).toHaveBeenCalledWith('access_token', expect.not.objectContaining({ domain: expect.anything() }));
    // 서비스 WEB(PHP)은 Set-Cookie의 마지막 값을 쓰므로 새 쿠키가 맨 뒤
    expect(order.slice(-2)).toEqual(['set access_token=a.b.c', 'set refresh_token=r']);
    expect(res.cookie).toHaveBeenCalledWith('access_token', 'a.b.c', expect.objectContaining({ domain: 'example.com', path: '/' }));
    expect(res.cookie).toHaveBeenCalledWith('refresh_token', 'r', expect.objectContaining({ domain: 'example.com', path: '/' }));
  });

  it('clearAuthCookies: 도메인이 있으면 호스트 쿠키와 도메인 쿠키를 모두 지움', () => {
    const res = { cookie: vi.fn(), clearCookie: vi.fn() };
    clearAuthCookies(res as unknown as Response, { secure: true, domain: 'example.com' });
    expect(res.clearCookie).toHaveBeenCalledTimes(5); // 호스트 2 + 도메인 2 + 예전 /api/auth 경로 1
    expect(res.clearCookie).toHaveBeenCalledWith('access_token', expect.objectContaining({ domain: 'example.com' }));
    expect(res.clearCookie).toHaveBeenCalledWith('refresh_token', expect.objectContaining({ domain: 'example.com' }));
  });

  it('parseCookieDomain: 앞의 점을 떼고, 도메인 형식이 아니면 오류', () => {
    expect(parseCookieDomain(undefined)).toBeUndefined();
    expect(parseCookieDomain(' ')).toBeUndefined();
    expect(parseCookieDomain('.Parjama-Parties.online')).toBe('parjama-parties.online');
    expect(() => parseCookieDomain('localhost')).toThrow();
    expect(() => parseCookieDomain('https://example.com')).toThrow();
  });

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
    clearAuthCookies(res as unknown as Response, { secure: false });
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
