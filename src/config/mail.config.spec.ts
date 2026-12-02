import { LogMailTransport, MailError, SmtpTransport } from '@nestjs/mail';
import { MissingSmtpMailTransport, mailOptions } from './mail.config.js';

const optionsFor = (env: Record<string, string | undefined>) => mailOptions((key) => env[key]);

describe('mailOptions', () => {
  it('SMTP_USER가 없으면 개발 환경은 서버 로그로', () => {
    expect(optionsFor({}).transport).toBeInstanceOf(LogMailTransport);
  });

  it('운영 환경에서 SMTP_USER가 없으면 보내는 척하지 않고 실패시킴', async () => {
    const { transport } = optionsFor({ NODE_ENV: 'production' });
    expect(transport).toBeInstanceOf(MissingSmtpMailTransport);
    await expect((transport as MissingSmtpMailTransport).send()).rejects.toBeInstanceOf(MailError);
    await expect((transport as MissingSmtpMailTransport).send()).rejects.toMatchObject({ permanent: true });
  });

  it('SMTP_USER가 있으면 SMTP. SMTP_PASS가 없으면 시작하지 않음', () => {
    expect(optionsFor({ NODE_ENV: 'production', SMTP_USER: 'a@gmail.com', SMTP_PASS: 'abcd efgh ijkl mnop' }).transport).toBeInstanceOf(SmtpTransport);
    expect(() => optionsFor({ SMTP_USER: 'a@gmail.com' })).toThrow(/SMTP_PASS/);
  });
});
