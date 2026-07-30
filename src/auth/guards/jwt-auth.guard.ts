import {
  CanActivate,
  ExecutionContext,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import { Request } from 'express';
import { UserService } from '../../user/user.service';
import { AuthUser } from '../interfaces/auth-user.interface';

@Injectable()
export class JwtAuthGuard implements CanActivate {
  constructor(
    private readonly jwt: JwtService,
    private readonly users: UserService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context
      .switchToHttp()
      .getRequest<Request & { user: AuthUser }>();
    const token = extractToken(request);
    if (!token)
      throw new UnauthorizedException('Authentication token is required');

    try {
      const payload = await this.jwt.verifyAsync<AuthUser>(token);
      if (payload.role !== 'user')
        throw new UnauthorizedException('User access required');
      const user = await this.users.findByIdWithTokenVersion(payload.sub);
      if (!user?.isActive || user.tokenVersion !== payload.tokenVersion) {
        throw new UnauthorizedException('Session is no longer valid');
      }
      request.user = payload;
      return true;
    } catch (error) {
      if (error instanceof UnauthorizedException) throw error;
      throw new UnauthorizedException(
        'Invalid or expired authentication token',
      );
    }
  }
}

function extractToken(request: Request): string | undefined {
  const authorization = request.headers.authorization;
  if (authorization?.startsWith('Bearer '))
    return authorization.slice(7).trim();
  return request.cookies?.access_token as string | undefined;
}
