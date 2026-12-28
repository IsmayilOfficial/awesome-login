import crypto from 'node:crypto';
import path from 'node:path';
import dotenv from 'dotenv';

dotenv.config();

const runtimeFallbackSessionSecret = crypto.randomBytes(32).toString('hex');
const runtimeFallbackCsrfSecret = crypto.randomBytes(32).toString('hex');

function parseRetryDelays(rawValue) {
  if (typeof rawValue !== 'string' || !rawValue.trim()) {
    return [2000, 5000];
  }
  const parsed = rawValue
    .split(',')
    .map((part) => Number.parseInt(part.trim(), 10))
    .filter((ms) => Number.isFinite(ms) && ms >= 0 && ms <= 60_000);
  return parsed.length > 0 ? parsed : [2000, 5000];
}

export function loadConfig() {
  const port = Number.parseInt(process.env.PORT || '3000', 10) || 3000;
  const nodeEnv = process.env.NODE_ENV || 'development';
  const isProd = nodeEnv === 'production';

  const appUrl = (process.env.APP_URL || `http://localhost:${port}`).replace(/\/+$/, '');
  const dbPath = process.env.SQLITE_DB_PATH
    ? path.resolve(process.env.SQLITE_DB_PATH)
    : path.resolve(process.cwd(), 'data', 'nexus_auth.db');

  const bcryptRoundsRaw = Number.parseInt(process.env.BCRYPT_ROUNDS || '12', 10);
  const bcryptRounds = Number.isFinite(bcryptRoundsRaw) && bcryptRoundsRaw >= 8 && bcryptRoundsRaw <= 14
    ? bcryptRoundsRaw
    : 12;

  const tokenRateRaw = Number.parseInt(process.env.API_TOKEN_RATE_LIMIT_PER_MIN || '60', 10);
  const apiTokenRateLimitPerMin =
    Number.isFinite(tokenRateRaw) && tokenRateRaw >= 10 && tokenRateRaw <= 600
      ? tokenRateRaw
      : 60;

  const webhookRetryDelaysMs = parseRetryDelays(process.env.WEBHOOK_RETRY_DELAYS_MS);

  return {
    port,
    nodeEnv,
    isProd,
    appUrl,
    dbPath,
    bcryptRounds,
    sessionSecret: process.env.SESSION_SECRET || runtimeFallbackSessionSecret,
    csrfSecret: process.env.CSRF_SECRET || runtimeFallbackCsrfSecret,
    sessionCookieName: 'nexus_session',
    csrfCookieName: 'nexus_csrf',
    sessionTtlMs: 24 * 60 * 60 * 1000, // 24 hours
    rememberMeTtlMs: 30 * 24 * 60 * 60 * 1000, // 30 days
    resetTokenTtlMs: 15 * 60 * 1000, // 15 minutes
    magicLinkTtlMs: 15 * 60 * 1000, // 15 minutes
    emailVerifyTokenTtlMs: 24 * 60 * 60 * 1000, // 24 hours
    webauthnChallengeTtlMs: 5 * 60 * 1000, // 5 minutes
    stepUpWindowMs: 10 * 60 * 1000, // 10 minutes
    apiTokenRateLimitPerMin,
    webhookTimeoutMs: 5000,
    webhookMaxAttempts: 1 + webhookRetryDelaysMs.length,
    webhookRetryDelaysMs,
    webauthn: {
      rpName: (process.env.WEBAUTHN_RP_NAME || 'NEXUS AUTH').trim(),
      rpId: (process.env.WEBAUTHN_RP_ID || '').trim(),
      origin: (process.env.WEBAUTHN_ORIGIN || '').trim().replace(/\/+$/, ''),
      requireUserVerification: process.env.WEBAUTHN_REQUIRE_UV === 'true',
    },
    smtp: {
      host: process.env.SMTP_HOST || '',
      port: Number.parseInt(process.env.SMTP_PORT || '587', 10) || 587,
      secure: process.env.SMTP_SECURE === 'true',
      user: process.env.SMTP_USER || '',
      pass: process.env.SMTP_PASS || '',
      from: process.env.SMTP_FROM || 'NEXUS AUTH <no-reply@nexus-auth.local>',
      isConfigured: Boolean(process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS),
    },
    oauth: {
      google: {
        clientId: process.env.GOOGLE_CLIENT_ID || '',
        clientSecret: process.env.GOOGLE_CLIENT_SECRET || '',
        callbackUrl: process.env.GOOGLE_CALLBACK_URL || `${appUrl}/api/auth/oauth/google/callback`,
        isConfigured: Boolean(process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET),
      },
      github: {
        clientId: process.env.GITHUB_CLIENT_ID || '',
        clientSecret: process.env.GITHUB_CLIENT_SECRET || '',
        callbackUrl: process.env.GITHUB_CALLBACK_URL || `${appUrl}/api/auth/oauth/github/callback`,
        isConfigured: Boolean(process.env.GITHUB_CLIENT_ID && process.env.GITHUB_CLIENT_SECRET),
      },
    },
  };
}

export const config = loadConfig();
