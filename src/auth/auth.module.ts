import { Module } from '@nestjs/common';
import { AuthService } from './auth.service';
import { AuthController } from './auth.controller';
import { JwtModule } from '@nestjs/jwt';
import { ConfigModule, ConfigService } from '@nestjs/config';
import { UserModule } from '../user/user.module';
import { JwtAuthGuard } from './guards/jwt-auth.guard';
import { SuperAdminGuard } from './guards/super-admin.guard';

@Module({
  imports: [
    ConfigModule,
    UserModule,
    JwtModule.registerAsync({
      inject: [ConfigService],
      useFactory: (config: ConfigService) => ({
        secret: config.getOrThrow<string>('JWT_SECRET'),
        signOptions: {
          expiresIn: parseExpiresIn(config.get<string>('JWT_EXPIRES_IN', '7d')),
          issuer: 'art-competition-saas',
          audience: 'art-competition-users',
        },
        verifyOptions: {
          issuer: 'art-competition-saas',
          audience: 'art-competition-users',
        },
      }),
    }),
  ],
  controllers: [AuthController],
  providers: [AuthService, JwtAuthGuard, SuperAdminGuard],
  exports: [JwtAuthGuard, SuperAdminGuard],
})
export class AuthModule {}

function parseExpiresIn(value: string): number {
  const match = /^(\d+)(s|m|h|d)$/.exec(value);
  if (!match) return 7 * 24 * 60 * 60;
  const amount = Number(match[1]);
  const multiplier = (
    { s: 1, m: 60, h: 3600, d: 86400 } as Record<string, number>
  )[match[2]];
  return amount * multiplier;
}
