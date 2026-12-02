import { Module } from '@nestjs/common';
import { KakaoClient } from '../auth/kakao.client.js';
import { MeController } from './me.controller.js';
import { MeService } from './me.service.js';

/** KakaoClient는 탈퇴 때 카카오 앱 연결을 끊느라 여기서 제공하고, MeModule을 가져오는 AuthModule도 같은 인스턴스를 씀 */
@Module({
  controllers: [MeController],
  providers: [MeService, KakaoClient],
  exports: [MeService, KakaoClient],
})
export class MeModule {}
