import { LogMailTransport, MailError, MailTransport, SmtpTransport, type MailModuleOptions, type MailTransportResult } from '@nestjs/mail';
import type { EnvGetter } from './database.config.js';

/**
 * 운영(NODE_ENV=production)인데 SMTP_USER가 없을 때 쓰는 전송: 보내는 척하지 않고 실패시킴.
 * 전에는 LogMailTransport가 메일을 보내지 않고 서버 로그에만 남겨서, 화면은 "코드를 보냈어요"인데 메일이 오지 않았음.
 * 실패하면 AuthService가 503 "메일을 보내지 못했습니다"로 응답하고 서버 로그에 이 메시지를 남김.
 */
export class MissingSmtpMailTransport extends MailTransport {
  send(): Promise<MailTransportResult> {
    return Promise.reject(
      new MailError('SMTP 설정이 없어 메일을 보낼 수 없습니다. 서버 .env에 SMTP_USER·SMTP_PASS를 넣으세요 (.env.example 참고).', {
        permanent: true,
      }),
    );
  }
}

/**
 * 메일 발송 설정.
 * - SMTP_USER가 있으면 SMTP(기본 Gmail smtp.gmail.com:465)로 실제 발송
 * - 없으면 개발용: 메일을 보내지 않고 서버 로그에 내용(인증 코드 포함)을 출력
 * - 운영에서 없으면: 발송을 실패시킴 (인증 코드 요청이 503). 서버는 그대로 뜸 (카카오 로그인은 계속 됨)
 */
export function mailOptions(get: EnvGetter): MailModuleOptions {
  const user = get('SMTP_USER');
  if (!user) {
    const from = get('MAIL_FROM') || 'g-log <no-reply@localhost>';
    if (get('NODE_ENV') === 'production') return { transport: new MissingSmtpMailTransport(), from };
    return { transport: new LogMailTransport({ body: true }), from };
  }
  // Gmail 앱 비밀번호는 "abcd efgh ijkl mnop"처럼 공백이 섞여 보이므로 제거
  const pass = (get('SMTP_PASS') ?? '').replace(/\s+/g, '');
  if (!pass) throw new Error('환경 변수 SMTP_PASS 가 비어 있습니다. Gmail이면 앱 비밀번호를 넣으세요 (.env.example 참고).');
  return {
    transport: new SmtpTransport({
      host: get('SMTP_HOST') || 'smtp.gmail.com',
      port: Number(get('SMTP_PORT') || 465),
      auth: { user, pass },
      pool: true,
    }),
    from: get('MAIL_FROM') || `g-log <${user}>`,
    retry: 2,
  };
}
