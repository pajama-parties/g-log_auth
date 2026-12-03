/**
 * 카카오 ↔ 이메일 계정 연결 e2e (도커 PostgreSQL 필요).
 * A: 같은 인증 이메일이면 카카오 로그인과 이메일 코드 로그인이 같은 계정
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
import { AUTH_CONFIG, KAKAO_LINK_COOKIE, KAKAO_STATE_COOKIE } from '../src/auth/auth.constants.js';
import { KAKAO_EMAIL_REQUIRED, KAKAO_EMAIL_TAKEN } from '../src/auth/auth.service.js';
import { KakaoClient, type KakaoProfile } from '../src/auth/kakao.client.js';
import type { AuthConfig } from '../src/config/auth.config.js';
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

  async function kakaoLogin(code: string) {
    const res = await http().post('/api/auth/kakao').send({ code }).expect(200);
    const link = await db.getRepository(OAuthAccount).findOneByOrFail({ providerUserId: kakaoProfiles.get(code)!.id });
    extraUserIds.add(link.userId);
    return { userId: link.userId, access: cookie(res, 'access_token')!, me: res.body[0] };
  }

  async function emailCodeLogin(email: string) {
    await http().post('/api/auth/email/code').send({ email }).expect(204);
    const code = /(\d{6})/.exec(mailbox.assertSent({ to: email }).subject)![1];
    const res = await http().post('/api/auth/email/verify').send({ email, code }).expect(200);
    const user = await db.getRepository(User).findOneByOrFail({ email });
    return { userId: user.id, access: cookie(res, 'access_token')!, me: res.body[0] };
  }

  describe('A. 같은 이메일이면 같은 계정', () => {
    it('이메일 코드로 가입한 사람이 같은 이메일의 카카오로 로그인하면 그 계정에 연결', async () => {
      const email = newEmail('a1');
      const byEmail = await emailCodeLogin(email);
      const byKakao = await kakaoLogin(kakaoAccount('a1', email));
      expect(byKakao.userId).toBe(byEmail.userId);
      expect(byKakao.me).toMatchObject({ email, kakaoLinked: true, emailLogin: true });
    });

    it('카카오로 가입하면 카카오 이메일이 계정 이메일. 그 이메일로 가입·코드 로그인하면 409 + 카카오 로그인 안내', async () => {
      const email = newEmail('a2');
      const byKakao = await kakaoLogin(kakaoAccount('a2', email));
      const user = await db.getRepository(User).findOneByOrFail({ id: byKakao.userId });
      expect(user).toMatchObject({ email, emailVerified: true });

      const signup = await http().post('/api/auth/signup').send({ email, password: 'password123', name: '또 가입' }).expect(409);
      expect(signup.body.message).toBe(KAKAO_EMAIL_TAKEN);
      // 대소문자만 달라도 같은 이메일
      const code = await http().post('/api/auth/email/code').send({ email: email.toUpperCase() }).expect(409);
      expect(code.body.message).toBe(KAKAO_EMAIL_TAKEN);
      mailbox.assertNotSent({ to: email }); // 메일도 보내지 않음
      await http().post('/api/auth/email/verify').send({ email, code: '123456' }).expect(409);
      expect(await db.getRepository(User).countBy({ email })).toBe(1);
    });

    it('이메일을 저장하기 전에 카카오로 가입한 계정(계정 이메일 비어 있음)의 카카오 이메일도 409, 다음 카카오 로그인 때 이메일 채움', async () => {
      const email = newEmail('a3');
      const code = kakaoAccount('a3', email);
      const byKakao = await kakaoLogin(code);
      await db.getRepository(User).update({ id: byKakao.userId }, { email: null, emailVerified: false }); // 옛 데이터처럼
      await http().post('/api/auth/email/code').send({ email }).expect(409);
      await http().post('/api/auth/signup').send({ email, password: 'password123', name: '또 가입' }).expect(409);
      expect((await kakaoLogin(code)).userId).toBe(byKakao.userId);
      expect(await db.getRepository(User).findOneByOrFail({ id: byKakao.userId })).toMatchObject({ email, emailVerified: true });
    });

    it('카카오 이메일을 받지 못하면 400 (가입하지 않음). 옛 계정도 계정 이메일이 없으면 400', async () => {
      const code = kakaoAccount('a6', null);
      const res = await http().post('/api/auth/kakao').send({ code }).expect(400);
      expect(res.body.message).toBe(KAKAO_EMAIL_REQUIRED);
      expect(await db.getRepository(OAuthAccount).countBy({ providerUserId: kakaoProfiles.get(code)!.id })).toBe(0);

      const email = newEmail('a6');
      const withEmail = kakaoAccount('a6-old', email);
      const old = await kakaoLogin(withEmail);
      await db.getRepository(User).update({ id: old.userId }, { email: null }); // 옛 데이터처럼
      kakaoProfiles.set(withEmail, { ...kakaoProfiles.get(withEmail)!, email: null }); // 이번엔 이메일 동의 안 함
      await http().post('/api/auth/kakao').send({ code: withEmail }).expect(400);
    });

    it('코드만 요청하고 인증 안 한 빈 계정은 카카오 로그인이 가져가서 인증 처리', async () => {
      const email = newEmail('a4');
      await http().post('/api/auth/email/code').send({ email }).expect(204);
      const pending = await db.getRepository(User).findOneByOrFail({ email });
      const byKakao = await kakaoLogin(kakaoAccount('a4', email));
      expect(byKakao.userId).toBe(pending.id);
      expect(await db.getRepository(User).findOneByOrFail({ id: pending.id })).toMatchObject({ emailVerified: true });
    });

    it('인증 안 한 비밀번호 계정과는 합치지 않음 (남이 내 이메일로 먼저 가입했을 수 있음)', async () => {
      const email = newEmail('a5');
      await http().post('/api/auth/signup').send({ email, password: 'password123', name: '먼저 가입' }).expect(201);
      const squatter = await db.getRepository(User).findOneByOrFail({ email });
      const byKakao = await kakaoLogin(kakaoAccount('a5', email));
      expect(byKakao.userId).not.toBe(squatter.id);
      expect(byKakao.me).toMatchObject({ kakaoLinked: true, emailLogin: false });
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
      const other = await kakaoLogin(kakaoAccount('b2-owner', newEmail('b2-owner')));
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
      // 해제한 카카오(이메일 동의 안 함)로 로그인하면 가입되지 않음
      await http().post('/api/auth/kakao').send({ code: 'code-b3' }).expect(400);
    });

    it('이메일 없는 카카오 계정(옛 데이터)은 해제하면 로그인할 방법이 없어서 409', async () => {
      const me = await kakaoLogin(kakaoAccount('b4', newEmail('b4')));
      await db.getRepository(User).update({ id: me.userId }, { email: null });
      await http().delete('/api/me/kakao').set('Cookie', `access_token=${me.access}`).expect(409);
    });
  });
});
