import { ConfigService } from '@nestjs/config';
import { JwtService } from '@nestjs/jwt';
import { AuthService } from './auth.service';

describe('AuthService', () => {
  it('should be defined', () => {
    const service = new AuthService(
      {} as never,
      {} as JwtService,
      {} as ConfigService,
    );
    expect(service).toBeDefined();
  });
});
