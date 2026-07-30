export interface AuthUser {
  sub: string;
  email: string;
  role: 'user' | 'super_admin';
  tokenVersion?: number;
  iat?: number;
  exp?: number;
}
