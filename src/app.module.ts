import { Module } from '@nestjs/common';
import { BlocklistModule } from './blocklist/blocklist.module';

@Module({
  imports: [BlocklistModule],
})
export class AppModule {}

