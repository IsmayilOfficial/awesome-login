import bcrypt from 'bcryptjs';
import { config } from '../config/env.js';
import { getDatabase } from '../database/db.js';
import { AppError } from '../middleware/errorMiddleware.js';
import { generateId, generateOpaqueToken, hashToken } from '../utils/crypto.js';
import { verifyTotpCode } from '../utils/totp.js';
import { parseDeviceInfo } from '../utils/userAgent.js';
import {
  evaluatePasswordStrength,
  isValidEmail,
  normalizeEmail,
  validateFullName,
  validatePassword,
} from '../utils/validation.js';
import { sendEmailVerification, sendMagicLinkEmail, sendPasswordResetEmail } from './emailService.js';
import { publishUserEvent } from './realtimeService.js';
import { createSecurityAlert, recordLoginDeviceCheck } from './securityIntelService.js';
import { dispatchUserWebhooks } from './webhookService.js';

const DUMMY_BCRYPT_HASH = '$2b$10$CwTycUXWue0Thq9StjUM0uJ8dP4f7Y7x2z6B5Q3J4s3W7e8L6W8K.';
const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_DURATION_MS = 15 * 60 * 1000;

export function logActivity(
  db,
  {
    userId,
    eventType,
    category,
    description,
    status = 'success',
    ipAddress = 'unknown',
    userAgent = 'Unknown',
    metadata = null,
  }
) {
  const id = generateId();
  const createdAt = new Date().toISOString();
  db.prepare(
    `INSERT INTO activity_logs
      (id, user_id, event_type, category, description, status, ip_address, user_agent, metadata_json, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    id,
    userId,
    eventType,
    category,
    description,
    status,
    ipAddress,
    userAgent,
    metadata ? JSON.stringify(metadata) : null,
    createdAt
  );

  publishUserEvent(userId, 'security.timeline', {
    id,
    eventType,
    category,
    description,
    status,
    ipAddress,
    createdAt,
  });
}

export function formatPublicUser(row) {
  return {
    id: row.id,
    fullName: row.full_name,
    email: row.email,
    pendingEmail: row.pending_email || null,
    passwordStrengthScore: row.password_strength_score ?? 0,
    passwordUpdatedAt: row.password_updated_at || null,
    avatarType: row.avatar_type || 'monogram',
    avatarValue: row.avatar_value || 'violet',
    accountStatus: row.account_status || 'active',
    emailVerified: Boolean(row.email_verified),
    twoFactorEnabled: Boolean(row.two_factor_enabled),
    oauthProvider: row.oauth_provider || null,
    settings: {
      notifyNewLogin: Boolean(row.notify_new_login ?? 1),
      notifyPasswordChange: Boolean(row.notify_password_change ?? 1),
      notifyEmailChange: Boolean(row.notify_email_change ?? 1),
      defaultRememberMe: Boolean(row.default_remember_me ?? 0),
      reducedMotion: Boolean(row.reduced_motion ?? 0),
    },
    lastLoginAt: row.last_login_at || null,
    lastLoginIp: row.last_login_ip || null,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export function createUserSession(db, { userId, rememberMe = false, ipAddress = 'unknown', userAgent = '' }) {
  const rawToken = generateOpaqueToken(32);
  const tokenHash = hashToken(rawToken);
  const sessionId = generateId();
  const now = Date.now();
  const ttlMs = rememberMe ? config.rememberMeTtlMs : config.sessionTtlMs;
  const createdAt = new Date(now).toISOString();
  const expiresAt = new Date(now + ttlMs).toISOString();
  const { userAgent: cleanUa, deviceLabel } = parseDeviceInfo(userAgent);

  db.prepare(
    `INSERT INTO sessions
      (id, user_id, token_hash, remember_me, ip_address, user_agent, device_label, expires_at, created_at, last_active_at, step_up_verified_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    sessionId,
    userId,
    tokenHash,
    rememberMe ? 1 : 0,
    ipAddress,
    cleanUa,
    deviceLabel,
    expiresAt,
    createdAt,
    createdAt,
    createdAt
  );

  return {
    sessionId,
    rawToken,
    expiresAt,
    ttlMs,
    rememberMe: Boolean(rememberMe),
  };
}

export async function registerUser({ fullName, email, password, acceptTerms, ipAddress, userAgent, appOrigin }) {
  const nameResult = validateFullName(fullName);
  if (!nameResult.valid) {
    throw new AppError(nameResult.message, 400);
  }

  const normalizedEmail = normalizeEmail(email);
  if (!isValidEmail(normalizedEmail)) {
    throw new AppError('Please enter a valid email address.', 400);
  }

  if (acceptTerms !== true) {
    throw new AppError('You must accept the Terms of Service and Privacy Policy.', 400);
  }

  const passwordResult = validatePassword(password);
  if (!passwordResult.valid) {
    throw new AppError(passwordResult.message, 400);
  }

  const db = getDatabase(config.dbPath);
  const existing = db.prepare('SELECT id FROM users WHERE email = ? LIMIT 1').get(normalizedEmail);
  if (existing) {
    throw new AppError('An account with this email address already exists.', 409);
  }

  const passwordHash = await bcrypt.hash(password, config.bcryptRounds);
  const userId = generateId();
  const nowIso = new Date().toISOString();
  const { deviceLabel } = parseDeviceInfo(userAgent);

  db.prepare(
    `INSERT INTO users
      (id, full_name, email, password_hash, password_strength_score, password_updated_at,
       avatar_type, avatar_value, account_status, email_verified, last_login_at, last_login_ip, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, 'monogram', 'violet', 'active', 0, ?, ?, ?, ?)`
  ).run(
    userId,
    nameResult.value,
    normalizedEmail,
    passwordHash,
    passwordResult.strength.score,
    nowIso,
    nowIso,
    ipAddress,
    nowIso,
    nowIso
  );

  const verifyRawToken = generateOpaqueToken(32);
  const verifyExpiresAt = new Date(Date.now() + config.emailVerifyTokenTtlMs).toISOString();
  db.prepare(
    `INSERT INTO email_verification_tokens (id, user_id, target_email, token_hash, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?)`
  ).run(generateId(), userId, normalizedEmail, hashToken(verifyRawToken), verifyExpiresAt, nowIso);

  const baseOrigin = appOrigin || config.appUrl;
  await sendEmailVerification({
    to: normalizedEmail,
    fullName: nameResult.value,
    verifyUrl: `${baseOrigin}/verify-email?token=${encodeURIComponent(verifyRawToken)}`,
  });

  const session = createUserSession(db, {
    userId,
    rememberMe: false,
    ipAddress,
    userAgent,
  });

  recordLoginDeviceCheck(db, {
    userId,
    ipAddress,
    userAgent,
    method: 'registration',
    isFirstLogin: true,
  });

  logActivity(db, {
    userId,
    eventType: 'account.registered',
    category: 'account',
    description: `Account created from ${deviceLabel}`,
    status: 'success',
    ipAddress,
    userAgent,
  });

  const userRow = db.prepare('SELECT * FROM users WHERE id = ? LIMIT 1').get(userId);
  return {
    user: formatPublicUser(userRow),
    session,
  };
}

export async function loginUser({ email, password, rememberMe = false, ipAddress, userAgent }) {
  const normalizedEmail = normalizeEmail(email);
  if (!isValidEmail(normalizedEmail) || typeof password !== 'string' || password.length === 0) {
    throw new AppError('Please provide a valid email address and password.', 400);
  }

  const db = getDatabase(config.dbPath);
  const userRow = db.prepare('SELECT * FROM users WHERE email = ? LIMIT 1').get(normalizedEmail);

  if (!userRow) {
    await bcrypt.compare(password, DUMMY_BCRYPT_HASH);
    throw new AppError('Invalid email or password.', 401);
  }

  if (userRow.locked_until) {
    const lockedUntilMs = Date.parse(userRow.locked_until);
    if (Number.isFinite(lockedUntilMs) && lockedUntilMs > Date.now()) {
      const minutesLeft = Math.max(1, Math.ceil((lockedUntilMs - Date.now()) / 60_000));
      throw new AppError(
        `Account temporarily locked due to repeated failed attempts. Try again in ${minutesLeft} minute(s).`,
        423
      );
    }
  }

  if (!userRow.password_hash) {
    await bcrypt.compare(password, DUMMY_BCRYPT_HASH);
    throw new AppError(
      'This account uses external sign-in. Sign in with your connected provider or reset your password.',
      401
    );
  }

  const matches = await bcrypt.compare(password, userRow.password_hash);
  if (!matches) {
    const nextFailures = (userRow.failed_login_attempts || 0) + 1;
    const lockedUntil =
      nextFailures >= MAX_FAILED_ATTEMPTS
        ? new Date(Date.now() + LOCKOUT_DURATION_MS).toISOString()
        : null;

    db.prepare(
      'UPDATE users SET failed_login_attempts = ?, locked_until = ?, updated_at = ? WHERE id = ?'
    ).run(nextFailures, lockedUntil, new Date().toISOString(), userRow.id);

    const { deviceLabel } = parseDeviceInfo(userAgent);
    logActivity(db, {
      userId: userRow.id,
      eventType: 'auth.login_failed',
      category: 'security',
      description: `Failed sign-in attempt from ${deviceLabel}`,
      status: 'error',
      ipAddress,
      userAgent,
    });

    throw new AppError('Invalid email or password.', 401);
  }

  const nowIso = new Date().toISOString();
  db.prepare(
    'UPDATE users SET failed_login_attempts = 0, locked_until = NULL, updated_at = ? WHERE id = ?'
  ).run(nowIso, userRow.id);

  if (userRow.two_factor_enabled && userRow.two_factor_secret) {
    const challengeToken = generateOpaqueToken(32);
    const challengeExpires = new Date(Date.now() + 5 * 60 * 1000).toISOString();
    db.prepare(
      `INSERT INTO two_factor_challenges (id, user_id, token_hash, remember_me, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`
    ).run(generateId(), userRow.id, hashToken(challengeToken), rememberMe ? 1 : 0, challengeExpires, nowIso);

    return {
      requiresTwoFactor: true,
      challengeToken,
    };
  }

  db.prepare(
    'UPDATE users SET last_login_at = ?, last_login_ip = ?, updated_at = ? WHERE id = ?'
  ).run(nowIso, ipAddress, nowIso, userRow.id);

  const session = createUserSession(db, {
    userId: userRow.id,
    rememberMe: Boolean(rememberMe),
    ipAddress,
    userAgent,
  });

  const deviceCheck = recordLoginDeviceCheck(db, {
    userId: userRow.id,
    ipAddress,
    userAgent,
    method: 'password',
  });

  logActivity(db, {
    userId: userRow.id,
    eventType: 'auth.login_success',
    category: 'auth',
    description: `Signed in from ${deviceCheck.deviceLabel}`,
    status: 'success',
    ipAddress,
    userAgent,
  });

  dispatchUserWebhooks(userRow.id, 'auth.login_success', {
    method: 'password',
    deviceLabel: deviceCheck.deviceLabel,
    ipAddress,
    isNewDevice: deviceCheck.isNewDevice,
  });

  const refreshed = db.prepare('SELECT * FROM users WHERE id = ? LIMIT 1').get(userRow.id);
  return {
    requiresTwoFactor: false,
    user: formatPublicUser(refreshed),
    session,
  };
}

export function verifyTwoFactorLogin({ challengeToken, code, ipAddress, userAgent }) {
  if (typeof challengeToken !== 'string' || !challengeToken) {
    throw new AppError('Two-factor challenge token is required.', 400);
  }
  const cleanCode = String(code || '').trim().toUpperCase();
  if (!cleanCode) {
    throw new AppError('Verification or backup code is required.', 400);
  }

  const db = getDatabase(config.dbPath);
  const nowIso = new Date().toISOString();
  const challenge = db
    .prepare(
      `SELECT * FROM two_factor_challenges
       WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?
       LIMIT 1`
    )
    .get(hashToken(challengeToken), nowIso);

  if (!challenge) {
    throw new AppError('Two-factor session expired. Please sign in again.', 401);
  }

  const userRow = db.prepare('SELECT * FROM users WHERE id = ? LIMIT 1').get(challenge.user_id);
  if (!userRow || !userRow.two_factor_enabled || !userRow.two_factor_secret) {
    throw new AppError('Two-factor authentication is not active for this account.', 400);
  }

  let verified = verifyTotpCode(userRow.two_factor_secret, cleanCode, 1);
  let usedBackupCode = false;

  if (!verified && userRow.two_factor_backup_codes) {
    const storedHashes = JSON.parse(userRow.two_factor_backup_codes);
    const candidateHash = hashToken(cleanCode);
    const matchIndex = storedHashes.findIndex((h) => h === candidateHash);
    if (matchIndex !== -1) {
      verified = true;
      usedBackupCode = true;
      storedHashes.splice(matchIndex, 1);
      db.prepare('UPDATE users SET two_factor_backup_codes = ?, updated_at = ? WHERE id = ?').run(
        JSON.stringify(storedHashes),
        nowIso,
        userRow.id
      );
      if (storedHashes.length <= 2) {
        createSecurityAlert(db, {
          userId: userRow.id,
          alertType: 'security.low_backup_codes',
          severity: storedHashes.length === 0 ? 'critical' : 'warning',
          title: 'Running low on 2FA recovery codes',
          message: `You have ${storedHashes.length} backup recovery code(s) remaining. Regenerate a fresh set in Security Center.`,
          ipAddress,
        });
      }
    }
  }

  if (!verified) {
    logActivity(db, {
      userId: userRow.id,
      eventType: 'auth.2fa_failed',
      category: 'security',
      description: 'Invalid two-factor verification code submitted',
      status: 'error',
      ipAddress,
      userAgent,
    });
    throw new AppError('Invalid authenticator or recovery code.', 401);
  }

  db.prepare('UPDATE two_factor_challenges SET used_at = ? WHERE id = ?').run(nowIso, challenge.id);
  db.prepare('UPDATE users SET last_login_at = ?, last_login_ip = ?, updated_at = ? WHERE id = ?').run(
    nowIso,
    ipAddress,
    nowIso,
    userRow.id
  );

  const session = createUserSession(db, {
    userId: userRow.id,
    rememberMe: Boolean(challenge.remember_me),
    ipAddress,
    userAgent,
  });

  const deviceCheck = recordLoginDeviceCheck(db, {
    userId: userRow.id,
    ipAddress,
    userAgent,
    method: usedBackupCode ? '2fa_backup_code' : '2fa_totp',
  });

  logActivity(db, {
    userId: userRow.id,
    eventType: 'auth.login_2fa_success',
    category: 'auth',
    description: usedBackupCode
      ? `Signed in with backup recovery code from ${deviceCheck.deviceLabel}`
      : `Signed in with 2FA from ${deviceCheck.deviceLabel}`,
    status: 'success',
    ipAddress,
    userAgent,
  });

  dispatchUserWebhooks(userRow.id, 'auth.login_success', {
    method: usedBackupCode ? '2fa_backup_code' : '2fa_totp',
    deviceLabel: deviceCheck.deviceLabel,
    ipAddress,
    isNewDevice: deviceCheck.isNewDevice,
  });

  const refreshed = db.prepare('SELECT * FROM users WHERE id = ? LIMIT 1').get(userRow.id);
  return {
    user: formatPublicUser(refreshed),
    session,
    usedBackupCode,
  };
}

export function logoutSession({ sessionId, userId, ipAddress, userAgent }) {
  const db = getDatabase(config.dbPath);
  const nowIso = new Date().toISOString();
  db.prepare('UPDATE sessions SET revoked_at = ? WHERE id = ? AND user_id = ?').run(
    nowIso,
    sessionId,
    userId
  );

  logActivity(db, {
    userId,
    eventType: 'auth.logout',
    category: 'auth',
    description: 'Signed out of active session',
    status: 'success',
    ipAddress,
    userAgent,
  });
}

export async function requestPasswordReset({ email, ipAddress, userAgent, appOrigin }) {
  const normalizedEmail = normalizeEmail(email);
  if (!isValidEmail(normalizedEmail)) {
    throw new AppError('Please enter a valid email address.', 400);
  }

  const db = getDatabase(config.dbPath);
  const userRow = db.prepare('SELECT id, full_name, email FROM users WHERE email = ? LIMIT 1').get(normalizedEmail);

  if (userRow) {
    const nowIso = new Date().toISOString();
    db.prepare(
      'UPDATE password_reset_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL'
    ).run(nowIso, userRow.id);

    const rawToken = generateOpaqueToken(32);
    const expiresAt = new Date(Date.now() + config.resetTokenTtlMs).toISOString();

    db.prepare(
      `INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?)`
    ).run(generateId(), userRow.id, hashToken(rawToken), expiresAt, nowIso);

    const baseOrigin = appOrigin || config.appUrl;
    const resetUrl = `${baseOrigin}/reset-password?token=${encodeURIComponent(rawToken)}`;

    await sendPasswordResetEmail({
      to: userRow.email,
      fullName: userRow.full_name,
      resetUrl,
    });

    logActivity(db, {
      userId: userRow.id,
      eventType: 'auth.password_reset_requested',
      category: 'security',
      description: 'Password recovery link requested',
      status: 'info',
      ipAddress,
      userAgent,
    });
  }

  return {
    message:
      'If an account matches that email address, password recovery instructions have been dispatched.',
    deliveryMode: config.smtp.isConfigured ? 'smtp' : 'development',
  };
}

export async function resetPasswordWithToken({ token, newPassword, ipAddress, userAgent }) {
  if (typeof token !== 'string' || token.trim().length < 16) {
    throw new AppError('Invalid password reset token.', 400);
  }

  const passwordResult = validatePassword(newPassword);
  if (!passwordResult.valid) {
    throw new AppError(passwordResult.message, 400);
  }

  const db = getDatabase(config.dbPath);
  const tokenHash = hashToken(token.trim());
  const tokenRow = db
    .prepare('SELECT * FROM password_reset_tokens WHERE token_hash = ? LIMIT 1')
    .get(tokenHash);

  if (!tokenRow) {
    throw new AppError('Invalid or unrecognized reset token.', 400);
  }

  if (tokenRow.used_at) {
    throw new AppError('This reset token has already been used. Please request a new one.', 400);
  }

  if (Date.parse(tokenRow.expires_at) <= Date.now()) {
    throw new AppError('This reset token has expired. Please request a new password reset.', 400);
  }

  const passwordHash = await bcrypt.hash(newPassword, config.bcryptRounds);
  const strength = evaluatePasswordStrength(newPassword);
  const nowIso = new Date().toISOString();

  db.prepare(
    `UPDATE users
     SET password_hash = ?,
         password_strength_score = ?,
         password_updated_at = ?,
         failed_login_attempts = 0,
         locked_until = NULL,
         updated_at = ?
     WHERE id = ?`
  ).run(passwordHash, strength.score, nowIso, nowIso, tokenRow.user_id);

  db.prepare('UPDATE password_reset_tokens SET used_at = ? WHERE id = ?').run(nowIso, tokenRow.id);

  db.prepare(
    'UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL'
  ).run(nowIso, tokenRow.user_id);

  logActivity(db, {
    userId: tokenRow.user_id,
    eventType: 'auth.password_reset_completed',
    category: 'security',
    description: 'Password reset completed and all prior sessions terminated',
    status: 'success',
    ipAddress,
    userAgent,
  });

  createSecurityAlert(db, {
    userId: tokenRow.user_id,
    alertType: 'security.password_reset',
    severity: 'warning',
    title: 'Account password was reset',
    message: 'Your password was changed via a recovery link and all prior sessions were terminated.',
    ipAddress,
  });

  dispatchUserWebhooks(tokenRow.user_id, 'security.password_changed', {
    action: 'reset',
    ipAddress,
  });

  return {
    message: 'Your password has been reset successfully. All existing sessions were signed out.',
  };
}

export function verifyEmailWithToken({ token, ipAddress, userAgent }) {
  if (typeof token !== 'string' || token.trim().length < 16) {
    throw new AppError('Invalid email verification token.', 400);
  }

  const db = getDatabase(config.dbPath);
  const tokenRow = db
    .prepare('SELECT * FROM email_verification_tokens WHERE token_hash = ? LIMIT 1')
    .get(hashToken(token.trim()));

  if (!tokenRow) {
    throw new AppError('Verification token was not found.', 400);
  }
  if (tokenRow.used_at) {
    throw new AppError('This verification link has already been used.', 400);
  }
  if (Date.parse(tokenRow.expires_at) <= Date.now()) {
    throw new AppError('This verification link has expired. Please request a new verification email.', 400);
  }

  const conflict = db
    .prepare('SELECT id FROM users WHERE email = ? AND id != ? LIMIT 1')
    .get(tokenRow.target_email, tokenRow.user_id);
  if (conflict) {
    throw new AppError('That email address is already claimed by another account.', 409);
  }

  const nowIso = new Date().toISOString();
  db.prepare(
    `UPDATE users
     SET email = ?, pending_email = NULL, email_verified = 1, updated_at = ?
     WHERE id = ?`
  ).run(tokenRow.target_email, nowIso, tokenRow.user_id);

  db.prepare('UPDATE email_verification_tokens SET used_at = ? WHERE id = ?').run(nowIso, tokenRow.id);

  logActivity(db, {
    userId: tokenRow.user_id,
    eventType: 'account.email_verified',
    category: 'account',
    description: `Verified email address ${tokenRow.target_email}`,
    status: 'success',
    ipAddress,
    userAgent,
  });

  return {
    email: tokenRow.target_email,
    message: 'Email address verified successfully.',
  };
}

export async function requestMagicLinkLogin({ email, ipAddress = 'unknown', userAgent = '', appOrigin }) {
  const normalizedEmail = normalizeEmail(email);
  if (!isValidEmail(normalizedEmail)) {
    throw new AppError('Please enter a valid email address.', 400);
  }

  const db = getDatabase(config.dbPath);
  const userRow = db
    .prepare('SELECT id, full_name, email, account_status FROM users WHERE email = ? LIMIT 1')
    .get(normalizedEmail);

  if (userRow && userRow.account_status === 'active') {
    const nowIso = new Date().toISOString();
    db.prepare('UPDATE magic_link_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL').run(
      nowIso,
      userRow.id
    );

    const rawToken = generateOpaqueToken(32);
    const expiresAt = new Date(Date.now() + config.magicLinkTtlMs).toISOString();
    db.prepare(
      `INSERT INTO magic_link_tokens
        (id, user_id, token_hash, ip_address, user_agent, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).run(generateId(), userRow.id, hashToken(rawToken), ipAddress, userAgent || 'Unknown', expiresAt, nowIso);

    const baseOrigin = appOrigin || config.appUrl;
    const magicUrl = `${baseOrigin}/magic-login?token=${encodeURIComponent(rawToken)}`;

    await sendMagicLinkEmail({
      to: userRow.email,
      fullName: userRow.full_name,
      magicUrl,
    });

    logActivity(db, {
      userId: userRow.id,
      eventType: 'auth.magic_link_requested',
      category: 'auth',
      description: 'Requested passwordless email magic sign-in link',
      status: 'info',
      ipAddress,
      userAgent,
    });
  }

  return {
    message: 'If an account matches that email address, a single-use sign-in link has been dispatched.',
    deliveryMode: config.smtp.isConfigured ? 'smtp' : 'development',
  };
}

export function verifyMagicLinkLogin({ token, rememberMe = false, ipAddress = 'unknown', userAgent = '' }) {
  if (typeof token !== 'string' || token.trim().length < 16) {
    throw new AppError('Invalid magic sign-in link token.', 400);
  }

  const db = getDatabase(config.dbPath);
  const nowIso = new Date().toISOString();
  const tokenRow = db
    .prepare('SELECT * FROM magic_link_tokens WHERE token_hash = ? LIMIT 1')
    .get(hashToken(token.trim()));

  if (!tokenRow) {
    throw new AppError('Invalid or unrecognized magic sign-in link.', 401);
  }
  if (tokenRow.used_at) {
    throw new AppError('This magic sign-in link has already been used. Request a fresh link.', 401);
  }
  if (Date.parse(tokenRow.expires_at) <= Date.now()) {
    throw new AppError('This magic sign-in link has expired. Please request a new one.', 401);
  }

  const userRow = db.prepare('SELECT * FROM users WHERE id = ? LIMIT 1').get(tokenRow.user_id);
  if (!userRow || userRow.account_status !== 'active') {
    throw new AppError('Account is unavailable for sign-in.', 401);
  }

  if (userRow.locked_until) {
    const lockedUntilMs = Date.parse(userRow.locked_until);
    if (Number.isFinite(lockedUntilMs) && lockedUntilMs > Date.now()) {
      const minutesLeft = Math.max(1, Math.ceil((lockedUntilMs - Date.now()) / 60_000));
      throw new AppError(
        `Account temporarily locked due to repeated failed attempts. Try again in ${minutesLeft} minute(s).`,
        423
      );
    }
  }

  const consumeRes = db
    .prepare('UPDATE magic_link_tokens SET used_at = ? WHERE id = ? AND used_at IS NULL')
    .run(nowIso, tokenRow.id);
  if (!consumeRes.changes) {
    throw new AppError('This magic sign-in link has already been used.', 401);
  }

  db.prepare(
    `UPDATE users
     SET email_verified = 1,
         failed_login_attempts = 0,
         locked_until = NULL,
         updated_at = ?
     WHERE id = ?`
  ).run(nowIso, userRow.id);

  if (userRow.two_factor_enabled && userRow.two_factor_secret) {
    const challengeToken = generateOpaqueToken(32);
    const challengeExpires = new Date(Date.now() + 5 * 60 * 1000).toISOString();
    db.prepare(
      `INSERT INTO two_factor_challenges (id, user_id, token_hash, remember_me, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`
    ).run(generateId(), userRow.id, hashToken(challengeToken), rememberMe ? 1 : 0, challengeExpires, nowIso);

    logActivity(db, {
      userId: userRow.id,
      eventType: 'auth.magic_link_2fa_required',
      category: 'auth',
      description: 'Magic link verified; awaiting 2FA authenticator check',
      status: 'info',
      ipAddress,
      userAgent,
    });

    return {
      requiresTwoFactor: true,
      challengeToken,
    };
  }

  db.prepare(
    'UPDATE users SET last_login_at = ?, last_login_ip = ?, updated_at = ? WHERE id = ?'
  ).run(nowIso, ipAddress, nowIso, userRow.id);

  const session = createUserSession(db, {
    userId: userRow.id,
    rememberMe: Boolean(rememberMe),
    ipAddress,
    userAgent,
  });

  const deviceCheck = recordLoginDeviceCheck(db, {
    userId: userRow.id,
    ipAddress,
    userAgent,
    method: 'magic_link',
  });

  logActivity(db, {
    userId: userRow.id,
    eventType: 'auth.login_magic_link_success',
    category: 'auth',
    description: `Signed in via email magic link from ${deviceCheck.deviceLabel}`,
    status: 'success',
    ipAddress,
    userAgent,
  });

  dispatchUserWebhooks(userRow.id, 'auth.login_success', {
    method: 'magic_link',
    deviceLabel: deviceCheck.deviceLabel,
    ipAddress,
    isNewDevice: deviceCheck.isNewDevice,
  });

  const refreshed = db.prepare('SELECT * FROM users WHERE id = ? LIMIT 1').get(userRow.id);
  return {
    requiresTwoFactor: false,
    user: formatPublicUser(refreshed),
    session,
  };
}

