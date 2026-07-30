type Environment = Record<string, string | undefined>;

export function validateEnvironment(config: Environment) {
  const required = [
    'MONGODB_URI',
    'JWT_SECRET',
    'SUPER_ADMIN_EMAIL',
    'SUPER_ADMIN_PASSWORD',
  ] as const;

  const missing = required.filter((key) => !config[key]?.trim());
  if (missing.length) {
    throw new Error(
      `Missing required environment variables: ${missing.join(', ')}`,
    );
  }
  if ((config.JWT_SECRET?.length ?? 0) < 32) {
    throw new Error('JWT_SECRET must contain at least 32 characters');
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(config.SUPER_ADMIN_EMAIL ?? '')) {
    throw new Error('SUPER_ADMIN_EMAIL must be a valid email address');
  }
  return config;
}
