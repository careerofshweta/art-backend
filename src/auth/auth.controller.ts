import {
  Body,
  Controller,
  Get,
  HttpCode,
  HttpStatus,
  Patch,
  Post,
  Res,
  UseGuards,
} from '@nestjs/common';
import type { Response } from 'express';
import { AuthService } from './auth.service';
import { SignupDto } from './dto/signup.dto';
import { LoginDto } from './dto/login.dto';
import { ChangePasswordDto } from './dto/change-password.dto';
import { JwtAuthGuard } from './guards/jwt-auth.guard';
import { SuperAdminGuard } from './guards/super-admin.guard';
import { CurrentUser } from './decorators/current-user.decorator';
import type { AuthUser } from './interfaces/auth-user.interface';
import { UserService } from '../user/user.service';
import { UpdateProfileDto } from '../user/dto/update-profile.dto';

@Controller('auth')
export class AuthController {
  constructor(
    private readonly auth: AuthService,
    private readonly users: UserService,
  ) {}

  @Post('signup')
  async signup(@Body() dto: SignupDto) {
    return success('Account created successfully', await this.auth.signup(dto));
  }

  @HttpCode(HttpStatus.OK)
  @Post('login')
  async login(@Body() dto: LoginDto) {
    return success('Login successful', await this.auth.login(dto));
  }

  @UseGuards(JwtAuthGuard)
  @Get('profile')
  async profile(@CurrentUser() user: AuthUser) {
    return success(
      'Profile retrieved successfully',
      await this.users.findPublicById(user.sub),
    );
  }

  @UseGuards(JwtAuthGuard)
  @Patch('profile')
  async updateProfile(
    @CurrentUser() user: AuthUser,
    @Body() dto: UpdateProfileDto,
  ) {
    return success(
      'Profile updated successfully',
      await this.users.updateProfile(user.sub, dto),
    );
  }

  @UseGuards(JwtAuthGuard)
  @HttpCode(HttpStatus.OK)
  @Post('change-password')
  async changePassword(
    @CurrentUser() user: AuthUser,
    @Body() dto: ChangePasswordDto,
  ) {
    await this.auth.changePassword(user.sub, dto);
    return success('Password changed successfully. Please log in again');
  }

  @UseGuards(JwtAuthGuard)
  @HttpCode(HttpStatus.OK)
  @Post('logout')
  async logout(
    @CurrentUser() user: AuthUser,
    @Res({ passthrough: true }) response: Response,
  ) {
    await this.users.invalidateTokens(user.sub);
    response.clearCookie('access_token');
    return success('Logged out successfully');
  }

  @HttpCode(HttpStatus.OK)
  @Post('super-admin/login')
  async superAdminLogin(
    @Body() dto: LoginDto,
    @Res({ passthrough: true }) response: Response,
  ) {
    const session = await this.auth.superAdminLogin(dto);
    response.cookie('super_admin_token', session.accessToken, cookieOptions());
    return success('Super Admin login successful', session);
  }

  @UseGuards(SuperAdminGuard)
  @Get('super-admin/verify')
  verifySuperAdmin(@CurrentUser() user: AuthUser) {
    return success('Super Admin session is valid', {
      id: user.sub,
      email: user.email,
      role: user.role,
    });
  }

  @UseGuards(SuperAdminGuard)
  @HttpCode(HttpStatus.OK)
  @Post('super-admin/logout')
  superAdminLogout(@Res({ passthrough: true }) response: Response) {
    response.clearCookie('super_admin_token', cookieOptions());
    return success('Super Admin logged out successfully');
  }
}

function success(message: string, data?: unknown) {
  return { success: true, message, ...(data === undefined ? {} : { data }) };
}

function cookieOptions() {
  return {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax' as const,
    maxAge: 7 * 24 * 60 * 60 * 1000,
    path: '/',
  };
}
