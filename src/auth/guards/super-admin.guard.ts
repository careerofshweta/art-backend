import {
  CanActivate,
  ExecutionContext,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import { Request } from 'express';
import { AuthUser } from '../interfaces/auth-user.interface';

@Injectable()
export class SuperAdminGuard implements CanActivate {
  constructor(private readonly jwt: JwtService) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context
      .switchToHttp()
      .getRequest<Request & { user: AuthUser }>();
    const authorization = request.headers.authorization;
    const token =
      (authorization?.startsWith('Bearer ')
        ? authorization.slice(7).trim()
        : undefined) ??
      (request.cookies?.super_admin_token as string | undefined);
    if (!token)
      throw new UnauthorizedException('Super Admin authentication required');

    try {
      const payload = await this.jwt.verifyAsync<AuthUser>(token);
      if (payload.role !== 'super_admin')
        throw new UnauthorizedException('Super Admin access required');
      request.user = payload;
      return true;
    } catch (error) {
      if (error instanceof UnauthorizedException) throw error;
      throw new UnauthorizedException('Invalid or expired Super Admin session');
    }
  }
}
