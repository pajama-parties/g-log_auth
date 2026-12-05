/**
 * 인증 e2e: 도커 PostgreSQL(npm run db:up + migration:run)이 켜져 있어야 함.
 * 카카오 서버 대신 KakaoClient를 가짜로 바꿔서, 가입·로그인·쿠키·refresh 회전·재사용 감지·로그아웃을 확인.
 * 처음 보는 카카오는 이메일 확인 단계를 거쳐 가입함 (자세한 경우는 kakao-link.e2e-spec.ts)
 */
import { randomUUID } from 'node:crypto';
import { Test } from '@nestjs/testing';
import { UnauthorizedException, type INestApplication } from '@nestjs/common';
import { InMemoryMailTransport, MailTransport } from '@nestjs/mail';
import { getDataSourceToken } from '@nestjs/typeorm';
import request from 'supertest';
import type { App } from 'supertest/types.js';
import type { DataSource } from 'typeorm';
import { AppModule } from '../src/app.module.js';
import { configureApp } from '../src/app.setup.js';
import { AUTH_CONFIG, KAKAO_REAUTH_COOKIE, KAKAO_SIGNUP_COOKIE, KAKAO_STATE_COOKIE } from '../src/auth/auth.constants.js';
import { KakaoClient, type KakaoProfile } from '../src/auth/kakao.client.js';
import type { AuthConfig } from '../src/config/auth.config.js';
import { OAuthAccount } from '../src/database/schema/entities/auth/oauth-account.entity.js';
import { User } from '../src/database/schema/entities/auth/user.entity.js';
import { UserProfile } from '../src/database/schema/entities/service/user-profile.entity.js';

/** set-cookie 헤더에서 이름=값 꺼내기. 같은 이름이 여러 줄이면 마지막 줄 (예전 경로 쿠키를 지우는 줄이 먼저 옴) */
function cookie(res: request.Response, name: string): string | undefined {
  const raw = res.headers['set-cookie'] as unknown as string[] | undefined;
  const line = raw?.findLast((c) => c.startsWith(`${name}=`));
  const value = line?.split(';')[0].slice(name.length + 1);
  return value ? value : undefined;
}

describe('인증 (e2e)', () => {
  let app: INestApplication<App>;
  let db: DataSource;
  const kakaoId = `test-${randomUUID()}`;
  let profile: KakaoProfile = { id: kakaoId, nickname: '테스트 집사', email: `${kakaoId}@example.com`, profileImageUrl: null };
  /** 카카오 앱 연결 끊기 (탈퇴 때 부름) */
  const kakaoUnlink = vi.fn(async (_kakaoUserId: string) => true);
  /** 카카오 로그인 화면 주소 (forceLogin = prompt=login 여부를 확인) */
  const kakaoAuthorizeUrl = vi.fn((_state: string, _opts?: { forceLogin?: boolean }) => 'https://kauth.kakao.com/oauth/authorize');
  const mailbox = new InMemoryMailTransport();
  /** 가입할 때 입력하는 이메일 (탈퇴하면 계정 이메일이 비므로 다시 써도 됨) */
  const signupEmail = `${kakaoId}@example.com`;

  beforeAll(async () => {
    process.env.SIGN_IN_RATE_LIMIT = '1000'; // 로그인을 여러 번 하므로 횟수 제한을 풂
    const moduleRef = await Test.createTestingModule({ imports: [AppModule] })
      .overrideProvider(KakaoClient)
      .useValue({
        profileFromCode: async (code: string) => {
          if (code !== 'good-code') throw new UnauthorizedException();
          return profile;
        },
        authorizeUrl: kakaoAuthorizeUrl,
        unlink: kakaoUnlink,
      })
      .overrideProvider(MailTransport)
      .useValue(mailbox)
      .compile();
    app = moduleRef.createNestApplication();
    configureApp(app);
    await app.init();
    db = app.get<DataSource>(getDataSourceToken());
  });

  /** 테스트가 만든 계정 (탈퇴하면 카카오 연결이 지워지므로 id로 따로 기억) */
  const createdUserIds = new Set<number>();

  afterAll(async () => {
    const link = await db.getRepository(OAuthAccount).findOne({ where: { provider: 'KAKAO', providerUserId: kakaoId } });
    if (link) createdUserIds.add(link.userId);
    for (const id of createdUserIds) {
      await db.getRepository(UserProfile).delete({ userId: id });
      // users 삭제 → oauth_accounts, refresh 토큰, login_history(SET NULL)가 FK로 정리됨
      await db.getRepository(User).delete({ id });
    }
    await app.close();
  });

  const http = () => request(app.getHttpServer());

  /** 처음 보는 카카오 → 이메일 입력 → 코드 확인으로 가입. 가입 응답(로그인 쿠키 포함)을 돌려줌 */
  async function signup() {
    const start = await http().post('/api/auth/kakao').send({ code: 'good-code' }).expect(202);
    const ticket = `${KAKAO_SIGNUP_COOKIE}=${cookie(start, KAKAO_SIGNUP_COOKIE)}`;
    await http().post('/api/auth/kakao/signup/code').set('Cookie', ticket).send({ email: signupEmail }).expect(204);
    const code = /(\d{6})/.exec(mailbox.assertSent({ to: signupEmail }).subject)![1];
    return http().post('/api/auth/kakao/signup/verify').set('Cookie', ticket).send({ email: signupEmail, code }).expect(200);
  }

  /** 이 카카오가 아직 가입 전이면 가입부터 */
  async function ensureSignedUp() {
    const link = await db.getRepository(OAuthAccount).findOne({ where: { provider: 'KAKAO', providerUserId: kakaoId } });
    if (!link) await signup();
  }

  /** 가입한 가짜 카카오로 로그인 (200) */
  async function kakaoPost() {
    await ensureSignedUp();
    return http().post('/api/auth/kakao').send({ code: 'good-code' }).expect(200);
  }

  /** 가짜 카카오로 로그인하고 access/refresh 쿠키와 user id를 돌려줌 */
  async function login() {
    const res = await kakaoPost();
    const link = await db.getRepository(OAuthAccount).findOneOrFail({ where: { provider: 'KAKAO', providerUserId: kakaoId } });
    createdUserIds.add(link.userId);
    return { userId: link.userId, access: cookie(res, 'access_token')!, refresh: cookie(res, 'refresh_token')! };
  }

  it('로그인 없이 /api/me 는 401', async () => {
    await http().get('/api/me').expect(401);
  });

  it('잘못된 인가 코드는 401, 코드 없으면 400', async () => {
    await http().post('/api/auth/kakao').send({ code: 'bad' }).expect(401);
    await http().post('/api/auth/kakao').send({}).expect(400);
  });

  it('첫 로그인: 이메일 확인 후 가입 + 쿠키 발급, 두 번째 로그인은 바로 같은 계정', async () => {
    const first = await signup();
    expect(first.body).toEqual([expect.objectContaining({ name: '테스트 집사', role: '식물 집사', potCount: 0, email: signupEmail })]);
    expect(cookie(first, 'access_token')).toBeDefined();
    expect(cookie(first, 'refresh_token')).toBeDefined();
    const setCookies = (first.headers['set-cookie'] as unknown as string[]).join('\n');
    expect(setCookies).toMatch(/access_token=[^;]+;.*HttpOnly/);
    // 웹(PHP) 페이지 요청에도 실려야 갱신 가능 → Path=/
    expect(setCookies).toMatch(/refresh_token=[^;]+;.*Path=\/;/);
    // 예전 경로(/api/auth)에 남은 refresh 쿠키는 지움
    expect(setCookies).toMatch(/refresh_token=;.*Path=\/api\/auth;.*Expires=Thu, 01 Jan 1970/);

    profile = { ...profile, nickname: '바뀐 닉네임' }; // 카카오 닉네임이 바뀌어도 우리 닉네임은 유지
    await kakaoPost();
    const links = await db.getRepository(OAuthAccount).count({ where: { provider: 'KAKAO', providerUserId: kakaoId } });
    expect(links).toBe(1);
    const me = await http().get('/api/me').set('Cookie', `access_token=${cookie(first, 'access_token')}`).expect(200);
    expect(me.body[0].name).toBe('테스트 집사');
  });

  it('닉네임 동의 없이 가입해 기본 닉네임인 계정은, 다음 로그인 때 카카오 닉네임으로 채움', async () => {
    const { userId } = await login();
    const profiles = db.getRepository(UserProfile);
    await profiles.update({ userId }, { nickname: '식물 집사' });
    const saved = profile;
    try {
      profile = { ...saved, nickname: null }; // 여전히 동의 안 함 → 그대로
      await login();
      expect((await profiles.findOneByOrFail({ userId })).nickname).toBe('식물 집사');

      profile = { ...saved, nickname: '김집사' }; // 동의함 → 채움
      await login();
      expect((await profiles.findOneByOrFail({ userId })).nickname).toBe('김집사');
    } finally {
      profile = saved;
      await profiles.update({ userId }, { nickname: '테스트 집사' });
    }
  });

  it('access 토큰: 쿠키와 Bearer 헤더 둘 다 됨', async () => {
    const login = await kakaoPost();
    const access = cookie(login, 'access_token')!;
    await http().get('/api/me').set('Cookie', `access_token=${access}`).expect(200);
    await http().get('/api/me').set('Authorization', `Bearer ${access}`).expect(200);
    await http().get('/api/me').set('Cookie', `access_token=${access}x`).expect(401);
  });

  it('refresh: 새 토큰으로 바뀌고, 쓴 토큰을 또 쓰면 그 로그인 전체가 끊김', async () => {
    const login = await kakaoPost();
    const r1 = cookie(login, 'refresh_token')!;

    const rotated = await http().post('/api/auth/refresh').set('Cookie', `refresh_token=${r1}`).expect(204);
    const r2 = cookie(rotated, 'refresh_token')!;
    const a2 = cookie(rotated, 'access_token')!;
    expect(r2).not.toBe(r1);
    await http().get('/api/me').set('Cookie', `access_token=${a2}`).expect(200);

    // r1 재사용 → 탈취로 보고 패밀리 전체 폐기 → r2도 못 씀
    await http().post('/api/auth/refresh').set('Cookie', `refresh_token=${r1}`).expect(401);
    await http().post('/api/auth/refresh').set('Cookie', `refresh_token=${r2}`).expect(401);
  });

  it('로그아웃하면 그 refresh 토큰은 더 못 씀 (다른 기기 로그인은 유지)', async () => {
    const deviceA = await kakaoPost();
    const deviceB = await kakaoPost();
    const ra = cookie(deviceA, 'refresh_token')!;
    const rb = cookie(deviceB, 'refresh_token')!;

    const out = await http().post('/api/auth/logout').set('Cookie', `refresh_token=${ra}`).expect(204);
    expect((out.headers['set-cookie'] as unknown as string[]).join('\n')).toMatch(/access_token=;/);
    // 로그아웃은 카카오 인증을 다시 거치게 하지 않음 (탈퇴할 때만)
    expect(cookie(out, KAKAO_REAUTH_COOKIE)).toBeUndefined();
    await http().post('/api/auth/refresh').set('Cookie', `refresh_token=${ra}`).expect(401);
    await http().post('/api/auth/refresh').set('Cookie', `refresh_token=${rb}`).expect(204);
  });

  it('정지된 계정은 갖고 있던 access 토큰으로도 401, 다시 로그인하면 403', async () => {
    const login = await kakaoPost();
    const access = cookie(login, 'access_token')!;
    const link = await db.getRepository(OAuthAccount).findOneOrFail({ where: { provider: 'KAKAO', providerUserId: kakaoId } });

    await db.getRepository(User).update({ id: link.userId }, { status: 'SUSPENDED' });
    try {
      await http().get('/api/me').set('Cookie', `access_token=${access}`).expect(401);
      await http().post('/api/auth/kakao').send({ code: 'good-code' }).expect(403);
    } finally {
      await db.getRepository(User).update({ id: link.userId }, { status: 'ACTIVE' });
    }
  });

  describe('계정 (/api/me)', () => {
    it('PATCH: 닉네임·카카오 동의 변경, 잘못된 값은 400', async () => {
      const { access } = await login();
      const auth = { Cookie: `access_token=${access}` };

      const res = await http().patch('/api/me').set(auth).send({ name: '  새 닉네임 ', kakaoConsent: true }).expect(200);
      expect(res.body).toEqual([expect.objectContaining({ name: '새 닉네임', kakaoConsent: true })]);

      await http().patch('/api/me').set(auth).send({ name: '   ' }).expect(400);
      await http().patch('/api/me').set(auth).send({ name: 'x'.repeat(31) }).expect(400);
      await http().patch('/api/me').set(auth).send({ kakaoConsent: 'yes' }).expect(400);
      await http().patch('/api/me').set(auth).send({ role: 'ADMIN' }).expect(400);
      await http().patch('/api/me').send({ name: '로그인 안 함' }).expect(401);

      const after = await http().get('/api/me').set(auth).expect(200);
      expect(after.body[0]).toMatchObject({ name: '새 닉네임', kakaoConsent: true });
    });

    it('DELETE: 확인 문구 없으면 400, 탈퇴 후 토큰은 전부 무효, 다시 로그인하면 새 계정', async () => {
      const { userId, access, refresh } = await login();

      await http().delete('/api/me').set('Cookie', `access_token=${access}`).send({ confirm: '네' }).expect(400);
      expect(kakaoUnlink).not.toHaveBeenCalled();
      const res = await http().delete('/api/me').set('Cookie', `access_token=${access}`).send({ confirm: '삭제' }).expect(204);
      expect((res.headers['set-cookie'] as unknown as string[]).join('\n')).toMatch(/access_token=;/);
      expect(cookie(res, KAKAO_REAUTH_COOKIE)).toBe('1');

      // 15분짜리 access 토큰이 남아 있어도 바로 막힘, refresh도 폐기됨
      await http().get('/api/me').set('Cookie', `access_token=${access}`).expect(401);
      await http().post('/api/auth/refresh').set('Cookie', `refresh_token=${refresh}`).expect(401);

      const withdrawn = await db.getRepository(User).findOne({ where: { id: userId }, withDeleted: true });
      expect(withdrawn).toMatchObject({ status: 'WITHDRAWN', email: null });
      expect(withdrawn?.deletedAt).not.toBeNull();
      const profileRow = await db.getRepository(UserProfile).findOneByOrFail({ userId });
      expect(profileRow).toMatchObject({ nickname: '탈퇴한 사용자', kakaoConsent: false });
      // 카카오 쪽 앱 연결도 끊어서, 다시 로그인하면 카카오 동의 화면부터 거침
      expect(kakaoUnlink).toHaveBeenCalledWith(kakaoId);

      // 탈퇴하면 카카오 연결도 지워져서, 다시 로그인하면 처음 보는 카카오처럼 이메일 확인부터
      const again = await login();
      expect(again.userId).not.toBe(userId);
    });
  });

  describe('개발용 /auth/dev → 카카오 콜백 state 검사', () => {
    const callbackHost = () => new URL(app.get<AuthConfig>(AUTH_CONFIG).kakao.redirectUri).host;

    it('Redirect URI와 다른 호스트(127.0.0.1)로 열면 그 호스트로 보냄 (state 쿠키가 호스트별이라)', async () => {
      const res = await http().get('/auth/dev').set('Host', 'some-other-host:3000').expect(302);
      expect(res.headers.location).toBe(new URL('/auth/dev', app.get<AuthConfig>(AUTH_CONFIG).kakao.redirectUri).toString());
      await http().get('/auth/dev').set('Host', callbackHost()).expect(200);
    });

    it('GET /auth/kakao 도 다른 호스트면 Redirect URI 호스트로 먼저 보내고, 맞는 호스트면 state 쿠키 + 카카오로', async () => {
      const other = await http().get('/auth/kakao').set('Host', '127.0.0.1:3000').expect(302);
      expect(other.headers.location).toBe(new URL('/auth/kakao', app.get<AuthConfig>(AUTH_CONFIG).kakao.redirectUri).toString());
      expect(cookie(other, KAKAO_STATE_COOKIE)).toBeUndefined();

      const same = await http().get('/auth/kakao').set('Host', callbackHost()).expect(302);
      expect(same.headers.location).toMatch(/^https:\/\/kauth\.kakao\.com\//);
      expect(cookie(same, KAKAO_STATE_COOKIE)).toBeDefined();
      expect(kakaoAuthorizeUrl).toHaveBeenLastCalledWith(expect.any(String), { forceLogin: false });
    });

    it('탈퇴한 브라우저(kakao_reauth 쿠키)면 GET /auth/kakao가 카카오 로그인 화면을 다시 띄우게 요청', async () => {
      await http().get('/auth/kakao').set('Host', callbackHost()).set('Cookie', `${KAKAO_REAUTH_COOKIE}=1`).expect(302);
      expect(kakaoAuthorizeUrl).toHaveBeenLastCalledWith(expect.any(String), { forceLogin: true });
    });

    it('버튼을 누를 때 받은 state로 콜백하면 로그인 후 /api/me 로, 쿠키 없거나 다르면 "만료" 401', async () => {
      await ensureSignedUp();
      const issued = await http().post('/api/auth/dev/state').expect(200);
      const state = issued.body.state as string;
      expect(cookie(issued, KAKAO_STATE_COOKIE)).toBe(state);
      const stateCookie = `${KAKAO_STATE_COOKIE}=${state}`;

      await http().get('/auth/kakao/callback').query({ code: 'good-code', state }).expect(401);
      await http().get('/auth/kakao/callback').query({ code: 'good-code', state: 'other' }).set('Cookie', stateCookie).expect(401);
      const ok = await http().get('/auth/kakao/callback').query({ code: 'good-code', state }).set('Cookie', stateCookie).expect(303);
      expect(ok.headers.location).toBe('/api/me');
      const access = cookie(ok, 'access_token')!;
      expect(access).toBeTruthy();
      expect(cookie(ok, KAKAO_STATE_COOKIE)).toBeUndefined(); // 한 번 쓰면 지워짐
      expect((ok.headers['set-cookie'] as unknown as string[]).join('\n')).toMatch(new RegExp(`${KAKAO_REAUTH_COOKIE}=;`)); // 로그인했으니 다시 인증 표시도 지움

      // 성공 직후 같은 콜백이 또 열림(새로고침·중복 요청): state 쿠키는 없지만 로그인돼 있으니 "만료" 대신 /api/me
      const again = await http().get('/auth/kakao/callback').query({ code: 'good-code', state }).set('Cookie', `access_token=${access}`).expect(303);
      expect(again.headers.location).toBe('/api/me');
      await http().get('/api/me').set('Cookie', `access_token=${access}`).expect(200);
      const link = await db.getRepository(OAuthAccount).findOneOrFail({ where: { provider: 'KAKAO', providerUserId: kakaoId } });
      createdUserIds.add(link.userId);
    });
  });
});
