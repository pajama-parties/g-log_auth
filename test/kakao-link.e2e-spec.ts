/**
 * 카카오 ↔ 이메일 계정 연결 e2e (도커 PostgreSQL 필요).
 * A: 처음 보는 카카오는 이메일을 입력받아 코드로 확인한 뒤 가입. 같은 이메일 계정이 있으면 그 계정에 합침
 * B: 계정 화면에서 카카오 연결(/api/me/kakao/link → /auth/kakao → 콜백)과 연결 해제(DELETE /api/me/kakao)
 */
import { randomUUID } from 'node:crypto';
import { Test } from '@nestjs/testing';
import { UnauthorizedException, type INestApplication } from '@nestjs/common';
import { PasswordHasher } from '@nestjs/authentication';
import { InMemoryMailTransport, MailTransport } from '@nestjs/mail';
import { getDataSourceToken } from '@nestjs/typeorm';
import request from 'supertest';
import type { App } from 'supertest/types.js';
import { In, type DataSource } from 'typeorm';
import { AppModule } from '../src/app.module.js';
import { configureApp } from '../src/app.setup.js';
import { AUTH_CONFIG, KAKAO_LINK_COOKIE, KAKAO_SIGNUP_COOKIE, KAKAO_STATE_COOKIE } from '../src/auth/auth.constants.js';
import { KAKAO_ALREADY_SIGNED_UP, KAKAO_EMAIL_HAS_KAKAO } from '../src/auth/auth.service.js';
import { KakaoClient, type KakaoProfile } from '../src/auth/kakao.client.js';
import type { AuthConfig } from '../src/config/auth.config.js';
import { AuthToken } from '../src/database/schema/entities/auth/auth-token.entity.js';
import { OAuthAccount } from '../src/database/schema/entities/auth/oauth-account.entity.js';
import { User } from '../src/database/schema/entities/auth/user.entity.js';
import { UserProfile } from '../src/database/schema/entities/service/user-profile.entity.js';

function cookie(res: request.Response, name: string): string | undefined {
  const raw = res.headers['set-cookie'] as unknown as string[] | undefined;
  const value = raw?.find((c) => c.startsWith(`${name}=`))?.split(';')[0].slice(name.length + 1);
  return value ? value : undefined;
}

describe('카카오 ↔ 이메일 계정 연결 (e2e)', () => {
  let app: INestApplication<App>;
  let db: DataSource;
  const mailbox = new InMemoryMailTransport();
  const tag = randomUUID().slice(0, 8);
  /** 인가 코드 → 가짜 카카오 프로필 */
  const kakaoProfiles = new Map<string, KakaoProfile>();
  const kakaoIds: string[] = [];
  /** 카카오 앱 연결 끊기 (연결 해제 때 부름) */
  const kakaoUnlink = vi.fn(async (_kakaoUserId: string) => true);
  const emails: string[] = [];

  const newEmail = (name: string) => {
    const e = `link.${tag}.${name}@example.com`;
    emails.push(e);
    return e;
  };
  /** 가짜 카카오 계정을 만들고 그 인가 코드를 돌려줌 */
  const kakaoAccount = (name: string, email: string | null): string => {
    const id = `link-${tag}-${name}`;
    kakaoIds.push(id);
    kakaoProfiles.set(`code-${name}`, { id, nickname: `카카오 ${name}`, email, profileImageUrl: null });
    return `code-${name}`;
  };

  beforeAll(async () => {
    process.env.SIGN_IN_RATE_LIMIT = '1000';
    const moduleRef = await Test.createTestingModule({ imports: [AppModule] })
      .overrideProvider(KakaoClient)
      .useValue({
        profileFromCode: async (code: string) => {
          const profile = kakaoProfiles.get(code);
          if (!profile) throw new UnauthorizedException();
          return profile;
        },
        authorizeUrl: () => 'https://kauth.kakao.com/oauth/authorize',
        unlink: kakaoUnlink,
      })
      .overrideProvider(MailTransport)
      .useValue(mailbox)
      .overrideProvider(PasswordHasher)
      .useValue(new PasswordHasher({ logN: 10 }))
      .compile();
    app = moduleRef.createNestApplication();
    configureApp(app);
    await app.init();
    db = app.get<DataSource>(getDataSourceToken());
  });

  afterAll(async () => {
    const links = await db.getRepository(OAuthAccount).find({ where: { providerUserId: In(kakaoIds) } });
    const byEmail = await db.getRepository(User).find({ where: { email: In(emails) }, withDeleted: true });
    const ids = [...new Set([...links.map((l) => l.userId), ...byEmail.map((u) => u.id), ...extraUserIds])];
    if (ids.length > 0) {
      await db.getRepository(UserProfile).delete({ userId: In(ids) });
      await db.getRepository(User).delete({ id: In(ids) }); // oauth_accounts·토큰은 FK로 정리
    }
    delete process.env.SIGN_IN_RATE_LIMIT;
    await app.close();
  });
  /** 이메일로 찾을 수 없게 된 계정 (이메일 없는 카카오 계정 등) */
  const extraUserIds = new Set<number>();

  const http = () => request(app.getHttpServer());
  const callbackHost = () => new URL(app.get<AuthConfig>(AUTH_CONFIG).kakao.redirectUri).host;

  /** 이미 가입한 카카오로 로그인 */
  async function kakaoLogin(code: string) {
    const res = await http().post('/api/auth/kakao').send({ code }).expect(200);
    const link = await db.getRepository(OAuthAccount).findOneByOrFail({ providerUserId: kakaoProfiles.get(code)!.id });
    extraUserIds.add(link.userId);
    return { userId: link.userId, access: cookie(res, 'access_token')!, refresh: cookie(res, 'refresh_token')!, me: res.body[0] };
  }

  /** 처음 보는 카카오로 로그인 → 202 + 가입 쿠키 */
  async function kakaoStart(code: string): Promise<string> {
    const res = await http().post('/api/auth/kakao').send({ code }).expect(202);
    expect(res.body).toEqual({ signup: 'email' });
    expect(cookie(res, 'access_token')).toBeUndefined();
    const raw = (res.headers['set-cookie'] as unknown as string[]).join('\n');
    expect(raw).toMatch(/kakao_signup=[^;]+;.*Path=\/api\/auth\/kakao\/signup;.*HttpOnly/);
    return `${KAKAO_SIGNUP_COOKIE}=${cookie(res, KAKAO_SIGNUP_COOKIE)}`;
  }

  /** 메일함에서 마지막 인증 코드 꺼내기 */
  const mailedCode = (email: string) => /(\d{6})/.exec(mailbox.assertSent({ to: email }).subject)![1];

  /** 처음 보는 카카오 → 이메일 입력 → 코드 확인까지 끝내고 로그인 */
  async function kakaoSignup(code: string, email: string) {
    const signup = await kakaoStart(code);
    await http().post('/api/auth/kakao/signup/code').set('Cookie', signup).send({ email }).expect(204);
    const res = await http()
      .post('/api/auth/kakao/signup/verify')
      .set('Cookie', signup)
      .send({ email, code: mailedCode(email) })
      .expect(200);
    expect((res.headers['set-cookie'] as unknown as string[]).join('\n')).toMatch(/kakao_signup=;/); // 가입 쿠키는 지움
    const link = await db.getRepository(OAuthAccount).findOneByOrFail({ providerUserId: kakaoProfiles.get(code)!.id });
    extraUserIds.add(link.userId);
    return { userId: link.userId, access: cookie(res, 'access_token')!, me: res.body[0] };
  }

  async function emailCodeLogin(email: string) {
    await http().post('/api/auth/email/code').send({ email }).expect(204);
    const res = await http().post('/api/auth/email/verify').send({ email, code: mailedCode(email) }).expect(200);
    const user = await db.getRepository(User).findOneByOrFail({ email });
    return { userId: user.id, access: cookie(res, 'access_token')!, me: res.body[0] };
  }

  describe('A. 처음 보는 카카오는 이메일 확인 후 가입', () => {
    it('처음 보는 카카오로 로그인하면 계정을 만들지 않고 202 + 가입 쿠키', async () => {
      const code = kakaoAccount('a0', null);
      await kakaoStart(code);
      expect(await db.getRepository(OAuthAccount).countBy({ providerUserId: kakaoProfiles.get(code)!.id })).toBe(0);
    });

    it('새 이메일이면 새 계정 (카카오 이메일 동의가 없어도 됨). 이후 카카오·이메일 코드 로그인 모두 같은 계정', async () => {
      const email = newEmail('a1');
      const code = kakaoAccount('a1', null);
      const signed = await kakaoSignup(code, email);
      expect(signed.me).toMatchObject({ email, name: '카카오 a1', kakaoLinked: true, emailLogin: true });
      expect(await db.getRepository(User).findOneByOrFail({ id: signed.userId })).toMatchObject({ email, emailVerified: true });

      expect((await kakaoLogin(code)).userId).toBe(signed.userId); // 다음부터는 이메일 단계 없이 로그인
      expect((await emailCodeLogin(email)).userId).toBe(signed.userId);
    });

    it('카카오가 알려 준 이메일과 상관없이, 사용자가 입력하고 확인한 이메일이 계정 이메일', async () => {
      const kakaoEmail = newEmail('a2-kakao');
      const email = newEmail('a2');
      const signed = await kakaoSignup(kakaoAccount('a2', kakaoEmail), email);
      expect(signed.me.email).toBe(email);
      expect(await db.getRepository(User).countBy({ email: kakaoEmail })).toBe(0);
      // 카카오 이메일로 따로 이메일 가입하는 것도 막지 않음
      await http().post('/api/auth/signup').send({ email: kakaoEmail, password: 'password123', name: '따로 가입' }).expect(201);
    });

    it('같은 이메일의 인증된 계정이 있으면 그 계정에 카카오를 합침 (닉네임은 사용자가 정한 그대로)', async () => {
      const email = newEmail('a3');
      const byEmail = await emailCodeLogin(email);
      await http().patch('/api/me').set('Cookie', `access_token=${byEmail.access}`).send({ name: '내가 정한 이름' }).expect(200);
      const signed = await kakaoSignup(kakaoAccount('a3', null), email);
      expect(signed.userId).toBe(byEmail.userId);
      expect(signed.me).toMatchObject({ name: '내가 정한 이름', kakaoLinked: true, emailLogin: true });
    });

    it('코드만 요청한 빈 계정(기본 닉네임)이면 그 계정을 쓰고 카카오 닉네임으로 채움', async () => {
      const email = newEmail('a4');
      await http().post('/api/auth/email/code').send({ email }).expect(204);
      const pending = await db.getRepository(User).findOneByOrFail({ email });
      // 60초 안에는 코드를 다시 받을 수 없으므로 앞서 받은 코드를 오래된 것처럼
      await db.getRepository(AuthToken).update({ userId: pending.id }, { createdAt: new Date(Date.now() - 120_000) });
      const signed = await kakaoSignup(kakaoAccount('a4', null), email);
      expect(signed.userId).toBe(pending.id);
      expect(signed.me.name).toBe('카카오 a4');
    });

    it('인증 안 한 비밀번호 계정에 합치면 그 비밀번호와 기존 로그인을 없앰 (남이 먼저 가입했을 수 있음)', async () => {
      const email = newEmail('a5');
      const squatter = await http().post('/api/auth/signup').send({ email, password: 'password123', name: '먼저 가입' }).expect(201);
      const squatterRefresh = cookie(squatter, 'refresh_token')!;
      const owner = await db.getRepository(User).findOneByOrFail({ email });

      const signed = await kakaoSignup(kakaoAccount('a5', null), email);
      expect(signed.userId).toBe(owner.id);
      expect(signed.me).toMatchObject({ kakaoLinked: true });
      await http().post('/api/auth/login').send({ email, password: 'password123' }).expect(401);
      await http().post('/api/auth/refresh').set('Cookie', `refresh_token=${squatterRefresh}`).expect(401);
      await http().get('/api/me').set('Cookie', `access_token=${signed.access}`).expect(200);
    });

    it('이메일 계정에 이미 다른 카카오가 있으면 코드 요청부터 409 (메일 안 보냄)', async () => {
      const email = newEmail('a6');
      await kakaoSignup(kakaoAccount('a6-first', null), email);
      const signup = await kakaoStart(kakaoAccount('a6-second', null));
      mailbox.clear();
      const res = await http().post('/api/auth/kakao/signup/code').set('Cookie', signup).send({ email: email.toUpperCase() }).expect(409);
      expect(res.body.message).toBe(KAKAO_EMAIL_HAS_KAKAO);
      mailbox.assertNotSent({ to: email });
    });

    it('가입 쿠키가 없거나 위조면 401, 코드가 틀리면 401이고 카카오는 연결되지 않음', async () => {
      const email = newEmail('a7');
      await http().post('/api/auth/kakao/signup/code').send({ email }).expect(401);
      await http().post('/api/auth/kakao/signup/code').set('Cookie', `${KAKAO_SIGNUP_COOKIE}=forged.ticket`).send({ email }).expect(401);

      const code = kakaoAccount('a7', null);
      const signup = await kakaoStart(code);
      await http().post('/api/auth/kakao/signup/code').set('Cookie', signup).send({ email }).expect(204);
      const wrong = mailedCode(email) === '000000' ? '111111' : '000000';
      await http().post('/api/auth/kakao/signup/verify').set('Cookie', signup).send({ email, code: wrong }).expect(401);
      await http().post('/api/auth/kakao/signup/verify').send({ email, code: mailedCode(email) }).expect(401);
      expect(await db.getRepository(OAuthAccount).countBy({ providerUserId: kakaoProfiles.get(code)!.id })).toBe(0);
    });

    it('같은 가입 쿠키로 두 번 가입하면 두 번째는 409', async () => {
      const code = kakaoAccount('a8', null);
      const signup = await kakaoStart(code);
      const email = newEmail('a8');
      await http().post('/api/auth/kakao/signup/code').set('Cookie', signup).send({ email }).expect(204);
      await http().post('/api/auth/kakao/signup/verify').set('Cookie', signup).send({ email, code: mailedCode(email) }).expect(200);
      const link = await db.getRepository(OAuthAccount).findOneByOrFail({ providerUserId: kakaoProfiles.get(code)!.id });
      extraUserIds.add(link.userId);
      const again = await http().post('/api/auth/kakao/signup/code').set('Cookie', signup).send({ email: newEmail('a8-2') }).expect(409);
      expect(again.body.message).toBe(KAKAO_ALREADY_SIGNED_UP);
    });

    it('카카오 콜백: 처음 보는 카카오면 가입 쿠키를 심고 /login?kakao=signup 으로', async () => {
      const code = kakaoAccount('a9', null);
      const start = await http().get('/auth/kakao').set('Host', callbackHost()).expect(302);
      const state = cookie(start, KAKAO_STATE_COOKIE)!;
      const res = await http()
        .get('/auth/kakao/callback')
        .set('Host', callbackHost())
        .query({ code, state })
        .set('Cookie', `${KAKAO_STATE_COOKIE}=${state}`)
        .expect(303);
      expect(res.headers.location).toBe('/login?kakao=signup');
      expect(cookie(res, KAKAO_SIGNUP_COOKIE)).toBeTruthy();
      expect(cookie(res, 'access_token')).toBeUndefined();
    });
  });

  describe('B. 계정 화면에서 연결·해제', () => {
    /** /api/me/kakao/link → /auth/kakao?link= → 카카오 → 콜백 까지 브라우저 흐름을 따라감 */
    async function linkFlow(access: string, code: string, status: number, startHost = '127.0.0.1:3000') {
      const start = await http().get('/api/me/kakao/link').set('Host', startHost).set('Cookie', `access_token=${access}`).expect(302);
      const location = new URL(start.headers.location as string);
      expect(location.host).toBe(callbackHost());
      expect(location.pathname).toBe('/auth/kakao');

      const kakao = await http().get(`/auth/kakao${location.search}`).set('Host', callbackHost()).expect(302);
      expect(kakao.headers.location).toMatch(/^https:\/\/kauth\.kakao\.com\//);
      const state = cookie(kakao, KAKAO_STATE_COOKIE)!;
      const link = cookie(kakao, KAKAO_LINK_COOKIE)!;
      expect(link).toBeTruthy();

      // 콜백 호스트(localhost)에는 로그인 쿠키가 없어도 됨: 티켓으로 계정을 앎
      return http()
        .get('/auth/kakao/callback')
        .set('Host', callbackHost())
        .query({ code, state })
        .set('Cookie', `${KAKAO_STATE_COOKIE}=${state}; ${KAKAO_LINK_COOKIE}=${link}`)
        .expect(status);
    }

    it('로그인 없이 연결을 시작하면 401, 티켓이 이상하면 /auth/kakao 에서 401', async () => {
      await http().get('/api/me/kakao/link').expect(401);
      await http().get('/auth/kakao').query({ link: 'forged.ticket' }).set('Host', callbackHost()).expect(401);
    });

    it('이메일 계정에 카카오 연결 → 시작한 호스트의 /api/me 로 돌아오고, 그 카카오로 로그인하면 같은 계정', async () => {
      const email = newEmail('b1');
      const me = await emailCodeLogin(email);
      const code = kakaoAccount('b1', null); // 이메일 동의 안 한 카카오도 직접 연결은 됨
      const done = await linkFlow(me.access, code, 303);
      expect(done.headers.location).toBe('http://127.0.0.1:3000/api/me');
      expect(cookie(done, 'access_token')).toBeUndefined(); // 연결 모드는 로그인하지 않음

      const after = await http().get('/api/me').set('Cookie', `access_token=${me.access}`).expect(200);
      expect(after.body[0]).toMatchObject({ kakaoLinked: true, emailLogin: true });
      expect((await kakaoLogin(code)).userId).toBe(me.userId);
    });

    it('이미 다른 계정에 연결된 카카오, 또는 이미 카카오가 있는 계정이면 409', async () => {
      const other = await kakaoSignup(kakaoAccount('b2-owner', null), newEmail('b2-owner'));
      const me = await emailCodeLogin(newEmail('b2'));
      await linkFlow(me.access, 'code-b2-owner', 409);

      await linkFlow(me.access, kakaoAccount('b2-mine', null), 303);
      await linkFlow(me.access, kakaoAccount('b2-second', null), 409);
      expect(other.userId).not.toBe(me.userId);
    });

    it('연결 해제: 204 → 다시 하면 404. 해제 후에도 이메일 코드 로그인은 같은 계정', async () => {
      const email = newEmail('b3');
      const me = await emailCodeLogin(email);
      await linkFlow(me.access, kakaoAccount('b3', null), 303);

      await http().delete('/api/me/kakao').set('Cookie', `access_token=${me.access}`).expect(204);
      expect(kakaoUnlink).toHaveBeenCalledWith(`link-${tag}-b3`);
      await http().delete('/api/me/kakao').set('Cookie', `access_token=${me.access}`).expect(404);
      expect(kakaoUnlink).toHaveBeenCalledTimes(1); // 연결이 없으면 카카오에 요청하지 않음
      const after = await http().get('/api/me').set('Cookie', `access_token=${me.access}`).expect(200);
      expect(after.body[0]).toMatchObject({ kakaoLinked: false, emailLogin: true });
      expect((await emailCodeLogin(email)).userId).toBe(me.userId);
      // 해제한 카카오로 로그인하면 처음 보는 카카오처럼 이메일 확인 단계로
      await kakaoStart('code-b3');
    });

    it('이메일 없는 카카오 계정(옛 데이터)은 해제하면 로그인할 방법이 없어서 409', async () => {
      const me = await kakaoSignup(kakaoAccount('b4', null), newEmail('b4'));
      await db.getRepository(User).update({ id: me.userId }, { email: null });
      await http().delete('/api/me/kakao').set('Cookie', `access_token=${me.access}`).expect(409);
    });
  });
});
