import { z } from 'zod';
import { nickname } from '../auth/auth.schemas.js';

/** 스웨거 components.schemas.User (응답) */
export const meResponseSchema = z.object({
  name: z.string().meta({ example: '김지은' }),
  role: z.string().meta({ example: '식물 집사' }),
  admin: z.boolean().meta({ description: '관리자 계정인지 (role = ADMIN). 통합 로그인 화면이 로그인 뒤 어드민으로 보낼지 정할 때 씀' }),
  email: z.string().nullable(),
  connectedAt: z.string().nullable().meta({ description: '카카오 연결일 표시 문자열', example: '10월 30일' }),
  kakaoLinked: z.boolean().meta({ description: '카카오 계정이 연결돼 있는지 (계정 화면의 연결/연결 해제 버튼)' }),
  emailLogin: z
    .boolean()
    .meta({ description: '이메일(코드) 로그인을 쓸 수 있는지. false면 카카오 연결 해제를 막음 (해제하면 로그인할 방법이 없어서)' }),
  kakaoConsent: z.boolean().meta({ description: '카카오톡 메시지 전송 동의' }),
  potCount: z.number().int(),
  sensorOnline: z.number().int(),
  sensorTotal: z.number().int(),
  recordedDays: z.number().int(),
});
export type MeResponse = z.infer<typeof meResponseSchema>;

/** 바꾼 항목만. 그 밖의 키(role 등)가 오면 400 */
export const updateMeSchema = z.strictObject({
  name: nickname.optional(),
  kakaoConsent: z.boolean({ error: 'kakaoConsent는 true/false여야 합니다.' }).optional(),
});
export type UpdateMeInput = z.infer<typeof updateMeSchema>;

export const withdrawSchema = z.object({
  confirm: z.literal('삭제', { error: '확인 문구 "삭제"를 입력해 주세요.' }),
});
