import {
  ConflictException,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { JwtService } from '@nestjs/jwt';
import * as bcrypt from 'bcrypt';
import { timingSafeEqual } from 'crypto';
import { mongo } from 'mongoose';
import { UserService } from '../user/user.service';
import type { UserDocument } from '../user/schemas/user.schema';
import { SignupDto } from './dto/signup.dto';
import { LoginDto } from './dto/login.dto';
import { ChangePasswordDto } from './dto/change-password.dto';

@Injectable()
export class AuthService {
  private readonly rounds = 12;

  constructor(
    private readonly users: UserService,
    private readonly jwt: JwtService,
    private readonly config: ConfigService,
  ) {}

  async signup(dto: SignupDto) {
    if (await this.users.findByEmailWithSecrets(dto.email)) {
      throw new ConflictException('An account with this email already exists');
    }
    const password = await bcrypt.hash(dto.password, this.rounds);
    let user: UserDocument;
    try {
      user = await this.users.create({
        name: dto.name.trim(),
        email: dto.email.toLowerCase(),
        password,
      });
    } catch (error) {
      if (error instanceof mongo.MongoServerError && error.code === 11000) {
        throw new ConflictException(
          'An account with this email already exists',
        );
      }
      throw error;
    }
    return this.createUserSession(
      user._id.toString(),
      user.email,
      0,
      user.toJSON(),
    );
  }

  async login(dto: LoginDto) {
    const user = await this.users.findByEmailWithSecrets(dto.email);
    if (
      !user ||
      !user.isActive ||
      !(await bcrypt.compare(dto.password, user.password))
    ) {
      throw new UnauthorizedException('Invalid email or password');
    }
    return this.createUserSession(
      user._id.toString(),
      user.email,
      user.tokenVersion,
      user.toJSON(),
    );
  }

  async superAdminLogin(dto: LoginDto) {
    const configuredEmail = this.config
      .getOrThrow<string>('SUPER_ADMIN_EMAIL')
      .toLowerCase();
    const configuredPassword = this.config.getOrThrow<string>(
      'SUPER_ADMIN_PASSWORD',
    );
    const valid =
      safeEqual(dto.email.toLowerCase(), configuredEmail) &&
      safeEqual(dto.password, configuredPassword);
    if (!valid) throw new UnauthorizedException('Invalid email or password');

    return {
      accessToken: await this.jwt.signAsync({
        sub: 'super-admin',
        email: configuredEmail,
        role: 'super_admin',
      }),
      tokenType: 'Bearer',
      expiresIn: this.config.get<string>('JWT_EXPIRES_IN', '7d'),
      user: { id: 'super-admin', email: configuredEmail, role: 'super_admin' },
    };
  }

  async changePassword(userId: string, dto: ChangePasswordDto) {
    const user = await this.users.findByIdWithTokenVersion(userId);
    const withPassword = user
      ? await this.users.findByEmailWithSecrets(user.email)
      : null;
    if (
      !withPassword ||
      !(await bcrypt.compare(dto.currentPassword, withPassword.password))
    ) {
      throw new UnauthorizedException('Current password is incorrect');
    }
    if (await bcrypt.compare(dto.newPassword, withPassword.password)) {
      throw new ConflictException(
        'New password must be different from the current password',
      );
    }
    await this.users.updatePasswordAndInvalidateTokens(
      userId,
      await bcrypt.hash(dto.newPassword, this.rounds),
    );
  }

  private async createUserSession(
    id: string,
    email: string,
    tokenVersion: number,
    user: unknown,
  ) {
    return {
      accessToken: await this.jwt.signAsync({
        sub: id,
        email,
        role: 'user',
        tokenVersion,
      }),
      tokenType: 'Bearer',
      expiresIn: this.config.get<string>('JWT_EXPIRES_IN', '7d'),
      user,
    };
  }
}

function safeEqual(input: string, expected: string) {
  const left = Buffer.from(input);
  const right = Buffer.from(expected);
  return left.length === right.length && timingSafeEqual(left, right);
}
