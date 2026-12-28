import bcrypt from 'bcryptjs';
import QRCode from 'qrcode';
import { config } from '../config/env.js';
import { getDatabase } from '../database/db.js';
import { AppError } from '../middleware/errorMiddleware.js';
import { generateId, generateOpaqueToken, hashToken } from '../utils/crypto.js';
import { buildCsvDocument } from '../utils/export.js';
import {
  buildOtpAuthUri,
  generateBackupCodes,
  generateTotpSecret,
  verifyTotpCode,
} from '../utils/totp.js';
import {
  evaluatePasswordStrength,
  isValidEmail,
  normalizeEmail,
  validateAvatarPayload,
  validateFullName,
  validatePassword,
} from '../utils/validation.js';
import { formatPublicUser, logActivity } from './authService.js';
import { sendEmailVerification } from './emailService.js';
import { listUserPasskeys } from './passkeyService.js';
import {
  computeDeviceFingerprint,
  computeSecurityScore,
  countUnreadAlerts,
  getTrustedFingerprintSet,
  listSecurityAlerts,
  listTrustedDevices,
} from './securityIntelService.js';
import { countActiveUserTokens, listUserTokens } from './tokenService.js';
import { dispatchUserWebhooks, listUserWebhooks } from './webhookService.js';

export function getUserOverview(userId, currentSessionId) {
  const db = getDatabase(config.dbPath);
  const userRow = db.prepare('SELECT * FROM users WHERE id = ? LIMIT 1').get(userId);
  if (!userRow) {
    throw new AppError('User account not found.', 404);
  }

  const nowIso = new Date().toISOString();
  const sessionRows = db
    .prepare(
      `SELECT id, device_label, ip_address, remember_me, expires_at, created_at, last_active_at
       FROM sessions
       WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?
       ORDER BY last_active_at DESC`
    )
    .all(userId, nowIso);

  const activityRows = db
    .prepare(
      `SELECT id, event_type, category, description, status, ip_address, created_at
       FROM activity_logs
       WHERE user_id = ?
       ORDER BY created_at DESC
       LIMIT 12`
    )
    .all(userId);

  const passkeys = listUserPasskeys(userId);
  const tokens = listUserTokens(userId);
  const trustedFingerprints = getTrustedFingerprintSet(userId);
  const trustedDevices = listTrustedDevices(userId);
  const alerts = listSecurityAlerts(userId, { limit: 15 });
  const unreadAlertsCount = countUnreadAlerts(userId);
  const webhooks = listUserWebhooks(userId);

  const backupCodesRemaining = (() => {
    if (!userRow.two_factor_enabled || !userRow.two_factor_backup_codes) return 0;
    try {
      const parsed = JSON.parse(userRow.two_factor_backup_codes);
      return Array.isArray(parsed) ? parsed.length : 0;
    } catch {
      return 0;
    }
  })();

  const securityScore = computeSecurityScore({
    userRow,
    passkeysCount: passkeys.length,
    backupCodesRemaining,
    tokens,
  });

  const expiringTokensCount = tokens.filter(
    (t) => t.status === 'active' && (t.expiryWarning === 'expiring_soon' || t.expiryWarning === 'never_expires')
  ).length;

  return {
    user: formatPublicUser(userRow),
    sessions: sessionRows.map((s) => ({
      id: s.id,
      deviceLabel: s.device_label,
      ipAddress: s.ip_address,
      rememberMe: Boolean(s.remember_me),
      expiresAt: s.expires_at,
      createdAt: s.created_at,
      lastActiveAt: s.last_active_at,
      isCurrent: s.id === currentSessionId,
      isTrustedDevice: trustedFingerprints.has(computeDeviceFingerprint(userId, s.device_label)),
    })),
    passkeys,
    trustedDevices,
    alerts,
    securityScore,
    recentActivity: activityRows.map((a) => ({
      id: a.id,
      eventType: a.event_type,
      category: a.category,
      description: a.description,
      status: a.status,
      ipAddress: a.ip_address,
      createdAt: a.created_at,
    })),
    stats: {
      activeSessionsCount: sessionRows.length,
      recentEventsCount: activityRows.length,
      hasPassword: Boolean(userRow.password_hash),
      passkeysCount: passkeys.length,
      activeTokensCount: countActiveUserTokens(userId),
      expiringTokensCount,
      unreadAlertsCount,
      trustedDevicesCount: trustedDevices.length,
      webhooksCount: webhooks.length,
      backupCodesRemaining,
    },
  };
}

export async function updateUserProfile(
  userId,
  { fullName, email, avatarType, avatarValue, ipAddress, userAgent, appOrigin }
) {
  const db = getDatabase(config.dbPath);
  const userRow = db.prepare('SELECT * FROM users WHERE id = ? LIMIT 1').get(userId);
  if (!userRow) {
    throw new AppError('User account not found.', 404);
  }

  let nextName = userRow.full_name;
  if (typeof fullName === 'string') {
    const nameResult = validateFullName(fullName);
    if (!nameResult.valid) {
      throw new AppError(nameResult.message, 400);
    }
    nextName = nameResult.value;
  }

  let nextAvatarType = userRow.avatar_type;
  let nextAvatarValue = userRow.avatar_value;
  if (avatarType !== undefined || avatarValue !== undefined) {
    const avatarResult = validateAvatarPayload(avatarType, avatarValue);
    if (!avatarResult.valid) {
      throw new AppError(avatarResult.message, 400);
    }
    nextAvatarType = avatarResult.avatarType;
    nextAvatarValue = avatarResult.avatarValue;
  }

  let nextPendingEmail = userRow.pending_email;
  let emailVerificationRequested = false;

  if (typeof email === 'string' && email.trim() !== '') {
    const normalizedEmail = normalizeEmail(email);
    if (!isValidEmail(normalizedEmail)) {
      throw new AppError('Please enter a valid email address.', 400);
    }

    if (normalizedEmail !== userRow.email) {
      const conflict = db
        .prepare('SELECT id FROM users WHERE email = ? AND id != ? LIMIT 1')
        .get(normalizedEmail, userId);
      if (conflict) {
        throw new AppError('That email address is already associated with another account.', 409);
      }

      nextPendingEmail = normalizedEmail;
      emailVerificationRequested = true;

      const nowIso = new Date().toISOString();
      db.prepare(
        'UPDATE email_verification_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL'
      ).run(nowIso, userId);

      const rawToken = generateOpaqueToken(32);
      const expiresAt = new Date(Date.now() + config.emailVerifyTokenTtlMs).toISOString();
      db.prepare(
        `INSERT INTO email_verification_tokens (id, user_id, target_email, token_hash, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`
      ).run(generateId(), userId, normalizedEmail, hashToken(rawToken), expiresAt, nowIso);

      const baseOrigin = appOrigin || config.appUrl;
      await sendEmailVerification({
        to: normalizedEmail,
        fullName: nextName,
        verifyUrl: `${baseOrigin}/verify-email?token=${encodeURIComponent(rawToken)}`,
      });
    }
  }

  const nowIso = new Date().toISOString();
  db.prepare(
    `UPDATE users
     SET full_name = ?, pending_email = ?, avatar_type = ?, avatar_value = ?, updated_at = ?
     WHERE id = ?`
  ).run(nextName, nextPendingEmail, nextAvatarType, nextAvatarValue, nowIso, userId);

  logActivity(db, {
    userId,
    eventType: emailVerificationRequested ? 'profile.email_change_requested' : 'profile.updated',
    category: 'account',
    description: emailVerificationRequested
      ? `Profile updated and verification dispatched to ${nextPendingEmail}`
      : 'Updated profile name and avatar preferences',
    status: 'success',
    ipAddress,
    userAgent,
  });

  const updated = db.prepare('SELECT * FROM users WHERE id = ? LIMIT 1').get(userId);
  return {
    user: formatPublicUser(updated),
    emailVerificationRequested,
  };
}

export async function resendVerificationEmail(userId, { ipAddress, userAgent, appOrigin }) {
  const db = getDatabase(config.dbPath);
  const userRow = db.prepare('SELECT * FROM users WHERE id = ? LIMIT 1').get(userId);
  if (!userRow) {
    throw new AppError('User account not found.', 404);
  }

  const targetEmail = userRow.pending_email || userRow.email;
  if (!userRow.pending_email && userRow.email_verified) {
    return { message: 'Your primary email address is already verified.' };
  }

  const nowIso = new Date().toISOString();
  db.prepare(
    'UPDATE email_verification_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL'
  ).run(nowIso, userId);

  const rawToken = generateOpaqueToken(32);
  const expiresAt = new Date(Date.now() + config.emailVerifyTokenTtlMs).toISOString();
  db.prepare(
    `INSERT INTO email_verification_tokens (id, user_id, target_email, token_hash, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?)`
  ).run(generateId(), userId, targetEmail, hashToken(rawToken), expiresAt, nowIso);

  const baseOrigin = appOrigin || config.appUrl;
  await sendEmailVerification({
    to: targetEmail,
    fullName: userRow.full_name,
    verifyUrl: `${baseOrigin}/verify-email?token=${encodeURIComponent(rawToken)}`,
  });

  logActivity(db, {
    userId,
    eventType: 'account.verification_sent',
    category: 'account',
    description: `Email verification dispatched to ${targetEmail}`,
    status: 'info',
    ipAddress,
    userAgent,
  });

  return {
    message: `Verification instructions dispatched for ${targetEmail}.`,
    deliveryMode: config.smtp.isConfigured ? 'smtp' : 'development',
  };
}

export function updateUserSettings(userId, settings, { ipAddress, userAgent }) {
  const db = getDatabase(config.dbPath);
  const userRow = db.prepare('SELECT * FROM users WHERE id = ? LIMIT 1').get(userId);
  if (!userRow) {
    throw new AppError('User account not found.', 404);
  }

  const notifyNewLogin =
    typeof settings.notifyNewLogin === 'boolean'
      ? settings.notifyNewLogin ? 1 : 0
      : userRow.notify_new_login;
  const notifyPasswordChange =
    typeof settings.notifyPasswordChange === 'boolean'
      ? settings.notifyPasswordChange ? 1 : 0
      : userRow.notify_password_change;
  const notifyEmailChange =
    typeof settings.notifyEmailChange === 'boolean'
      ? settings.notifyEmailChange ? 1 : 0
      : userRow.notify_email_change;
  const defaultRememberMe =
    typeof settings.defaultRememberMe === 'boolean'
      ? settings.defaultRememberMe ? 1 : 0
      : userRow.default_remember_me;
  const reducedMotion =
    typeof settings.reducedMotion === 'boolean'
      ? settings.reducedMotion ? 1 : 0
      : userRow.reduced_motion;

  const nowIso = new Date().toISOString();
  db.prepare(
    `UPDATE users
     SET notify_new_login = ?,
         notify_password_change = ?,
         notify_email_change = ?,
         default_remember_me = ?,
         reduced_motion = ?,
         updated_at = ?
     WHERE id = ?`
  ).run(
    notifyNewLogin,
    notifyPasswordChange,
    notifyEmailChange,
    defaultRememberMe,
    reducedMotion,
    nowIso,
    userId
  );

  logActivity(db, {
    userId,
    eventType: 'settings.updated',
    category: 'account',
    description: 'Updated account and security notification preferences',
    status: 'success',
    ipAddress,
    userAgent,
  });

  const updated = db.prepare('SELECT * FROM users WHERE id = ? LIMIT 1').get(userId);
  return formatPublicUser(updated);
}

export async function changeUserPassword(
  userId,
  currentSessionId,
  { currentPassword, newPassword, ipAddress, userAgent }
) {
  const db = getDatabase(config.dbPath);
  const userRow = db.prepare('SELECT * FROM users WHERE id = ? LIMIT 1').get(userId);
  if (!userRow) {
    throw new AppError('User account not found.', 404);
  }

  if (userRow.password_hash) {
    if (typeof currentPassword !== 'string' || !currentPassword) {
      throw new AppError('Current password is required.', 400);
    }
    const matches = await bcrypt.compare(currentPassword, userRow.password_hash);
    if (!matches) {
      logActivity(db, {
        userId,
        eventType: 'security.password_change_failed',
        category: 'security',
        description: 'Password change rejected due to incorrect current password',
        status: 'error',
        ipAddress,
        userAgent,
      });
      throw new AppError('Current password is incorrect.', 401);
    }
    if (currentPassword === newPassword) {
      throw new AppError('New password must be different from your current password.', 400);
    }
  }

  const pwResult = validatePassword(newPassword);
  if (!pwResult.valid) {
    throw new AppError(pwResult.message, 400);
  }

  const nextHash = await bcrypt.hash(newPassword, config.bcryptRounds);
  const strength = evaluatePasswordStrength(newPassword);
  const nowIso = new Date().toISOString();

  db.prepare(
    `UPDATE users
     SET password_hash = ?, password_strength_score = ?, password_updated_at = ?, updated_at = ?
     WHERE id = ?`
  ).run(nextHash, strength.score, nowIso, nowIso, userId);

  db.prepare(
    'UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND id != ? AND revoked_at IS NULL'
  ).run(nowIso, userId, currentSessionId);

  logActivity(db, {
    userId,
    eventType: 'security.password_changed',
    category: 'security',
    description: 'Password updated and other active sessions terminated',
    status: 'success',
    ipAddress,
    userAgent,
  });

  dispatchUserWebhooks(userId, 'security.password_changed', {
    action: 'updated',
    ipAddress,
  });

  const updated = db.prepare('SELECT * FROM users WHERE id = ? LIMIT 1').get(userId);
  return formatPublicUser(updated);
}

export function listUserSessions(userId, currentSessionId) {
  const db = getDatabase(config.dbPath);
  const nowIso = new Date().toISOString();
  const rows = db
    .prepare(
      `SELECT id, device_label, ip_address, remember_me, expires_at, created_at, last_active_at
       FROM sessions
       WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?
       ORDER BY last_active_at DESC`
    )
    .all(userId, nowIso);

  const trustedFingerprints = getTrustedFingerprintSet(userId);

  return rows.map((s) => ({
    id: s.id,
    deviceLabel: s.device_label,
    ipAddress: s.ip_address,
    rememberMe: Boolean(s.remember_me),
    expiresAt: s.expires_at,
    createdAt: s.created_at,
    lastActiveAt: s.last_active_at,
    isCurrent: s.id === currentSessionId,
    isTrustedDevice: trustedFingerprints.has(computeDeviceFingerprint(userId, s.device_label)),
  }));
}

export function revokeUserSession(userId, targetSessionId, currentSessionId, { ipAddress, userAgent }) {
  const db = getDatabase(config.dbPath);
  const existing = db
    .prepare('SELECT id, device_label FROM sessions WHERE id = ? AND user_id = ? AND revoked_at IS NULL LIMIT 1')
    .get(targetSessionId, userId);

  if (!existing) {
    throw new AppError('Session not found or already terminated.', 404);
  }

  const nowIso = new Date().toISOString();
  db.prepare('UPDATE sessions SET revoked_at = ? WHERE id = ? AND user_id = ?').run(
    nowIso,
    targetSessionId,
    userId
  );

  logActivity(db, {
    userId,
    eventType: 'security.session_revoked',
    category: 'security',
    description: `Terminated session (${existing.device_label})`,
    status: 'success',
    ipAddress,
    userAgent,
  });

  return {
    revokedCurrentSession: targetSessionId === currentSessionId,
  };
}

export function revokeAllOtherSessions(userId, currentSessionId, { ipAddress, userAgent }) {
  const db = getDatabase(config.dbPath);
  const nowIso = new Date().toISOString();
  const result = db
    .prepare(
      'UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND id != ? AND revoked_at IS NULL'
    )
    .run(nowIso, userId, currentSessionId);

  logActivity(db, {
    userId,
    eventType: 'security.sessions_revoked_all',
    category: 'security',
    description: `Terminated ${result.changes} other active session(s)`,
    status: 'success',
    ipAddress,
    userAgent,
  });

  return { revokedCount: Number(result.changes || 0) };
}

function escapeLikePattern(value) {
  return String(value).replace(/[\\%_]/g, '\\$&');
}

const VALID_ACTIVITY_CATEGORIES = new Set(['auth', 'security', 'account']);

export function listUserActivity(userId, { category = 'all', search = '', limit = 50 } = {}) {
  const db = getDatabase(config.dbPath);
  const safeLimit = Math.min(500, Math.max(1, Number.parseInt(limit, 10) || 50));

  const conditions = ['user_id = ?'];
  const params = [userId];

  if (category && category !== 'all' && VALID_ACTIVITY_CATEGORIES.has(category)) {
    conditions.push('category = ?');
    params.push(category);
  }

  const trimmedSearch = typeof search === 'string' ? search.trim().slice(0, 120) : '';
  if (trimmedSearch) {
    const likeTerm = `%${escapeLikePattern(trimmedSearch)}%`;
    conditions.push(
      `(description LIKE ? ESCAPE '\\' OR event_type LIKE ? ESCAPE '\\' OR ip_address LIKE ? ESCAPE '\\' OR user_agent LIKE ? ESCAPE '\\')`
    );
    params.push(likeTerm, likeTerm, likeTerm, likeTerm);
  }

  params.push(safeLimit);
  const rows = db
    .prepare(
      `SELECT id, event_type, category, description, status, ip_address, user_agent, created_at
       FROM activity_logs
       WHERE ${conditions.join(' AND ')}
       ORDER BY created_at DESC
       LIMIT ?`
    )
    .all(...params);

  return rows.map((row) => ({
    id: row.id,
    eventType: row.event_type,
    category: row.category,
    description: row.description,
    status: row.status,
    ipAddress: row.ip_address,
    userAgent: row.user_agent,
    createdAt: row.created_at,
  }));
}

export function exportActivityCsv(userId, { category = 'all', search = '' } = {}) {
  const rows = listUserActivity(userId, { category, search, limit: 500 });
  const headers = ['Timestamp', 'Category', 'Event Type', 'Status', 'Description', 'IP Address', 'User Agent'];
  const data = rows.map((r) => [
    r.createdAt,
    r.category,
    r.eventType,
    r.status,
    r.description,
    r.ipAddress,
    r.userAgent,
  ]);
  return buildCsvDocument(headers, data);
}

export function exportUserAccountData(userId, currentSessionId) {
  const db = getDatabase(config.dbPath);
  const userRow = db.prepare('SELECT * FROM users WHERE id = ? LIMIT 1').get(userId);
  if (!userRow) {
    throw new AppError('User account not found.', 404);
  }

  const sessions = db
    .prepare(
      `SELECT id, device_label, ip_address, user_agent, remember_me, created_at, last_active_at, expires_at, revoked_at
       FROM sessions
       WHERE user_id = ?
       ORDER BY created_at DESC`
    )
    .all(userId)
    .map((s) => ({
      id: s.id,
      deviceLabel: s.device_label,
      ipAddress: s.ip_address,
      userAgent: s.user_agent,
      rememberMe: Boolean(s.remember_me),
      isCurrent: s.id === currentSessionId,
      createdAt: s.created_at,
      lastActiveAt: s.last_active_at,
      expiresAt: s.expires_at,
      revokedAt: s.revoked_at || null,
    }));

  const activityLogs = listUserActivity(userId, { limit: 500 });
  const passkeys = listUserPasskeys(userId);
  const apiTokens = listUserTokens(userId);
  const trustedDevices = listTrustedDevices(userId);
  const securityAlerts = listSecurityAlerts(userId, { limit: 100 });
  const webhooks = listUserWebhooks(userId);

  return {
    exportedAt: new Date().toISOString(),
    platform: 'NEXUS AUTH',
    account: formatPublicUser(userRow),
    passkeys,
    apiTokens,
    trustedDevices,
    securityAlerts,
    webhooks,
    sessions,
    activityLogs,
  };
}

export async function deleteUserAccount(userId, { currentPassword, confirmEmail }) {
  const db = getDatabase(config.dbPath);
  const userRow = db.prepare('SELECT * FROM users WHERE id = ? LIMIT 1').get(userId);
  if (!userRow) {
    throw new AppError('User account not found.', 404);
  }

  const normalizedConfirm = normalizeEmail(confirmEmail || '');
  if (!normalizedConfirm || normalizedConfirm !== userRow.email) {
    throw new AppError('Please type your exact primary email address to confirm account deletion.', 400);
  }

  if (userRow.password_hash) {
    if (typeof currentPassword !== 'string' || !currentPassword) {
      throw new AppError('Current password is required to delete your account.', 400);
    }
    const matches = await bcrypt.compare(currentPassword, userRow.password_hash);
    if (!matches) {
      throw new AppError('Current password is incorrect.', 401);
    }
  }

  // Foreign keys with ON DELETE CASCADE remove sessions, tokens, challenges, and activity logs.
  db.prepare('DELETE FROM users WHERE id = ?').run(userId);

  return { deleted: true };
}

export async function beginTwoFactorSetup(userId) {
  const db = getDatabase(config.dbPath);
  const userRow = db.prepare('SELECT id, email, two_factor_enabled FROM users WHERE id = ? LIMIT 1').get(userId);
  if (!userRow) {
    throw new AppError('User account not found.', 404);
  }
  if (userRow.two_factor_enabled) {
    throw new AppError('Two-factor authentication is already enabled.', 400);
  }

  const secret = generateTotpSecret(20);
  const otpAuthUri = buildOtpAuthUri({ secret, email: userRow.email, issuer: 'NEXUS AUTH' });
  const qrCodeDataUrl = await QRCode.toDataURL(otpAuthUri, {
    width: 220,
    margin: 2,
    errorCorrectionLevel: 'M',
    color: {
      dark: '#080B14',
      light: '#F8FAFC',
    },
  });

  db.prepare('UPDATE users SET two_factor_secret = ?, updated_at = ? WHERE id = ?').run(
    secret,
    new Date().toISOString(),
    userId
  );

  return {
    secret,
    otpAuthUri,
    qrCodeDataUrl,
    issuer: 'NEXUS AUTH',
    accountName: userRow.email,
  };
}

export function confirmTwoFactorSetup(userId, code, { ipAddress, userAgent }) {
  const db = getDatabase(config.dbPath);
  const userRow = db.prepare('SELECT * FROM users WHERE id = ? LIMIT 1').get(userId);
  if (!userRow) {
    throw new AppError('User account not found.', 404);
  }
  if (userRow.two_factor_enabled) {
    throw new AppError('Two-factor authentication is already active.', 400);
  }
  if (!userRow.two_factor_secret) {
    throw new AppError('Start two-factor setup before verifying a code.', 400);
  }

  if (!verifyTotpCode(userRow.two_factor_secret, code, 1)) {
    throw new AppError('Verification code did not match. Check your authenticator clock and try again.', 400);
  }

  const backupCodes = generateBackupCodes(8);
  const hashedBackupCodes = backupCodes.map((c) => hashToken(c));
  const nowIso = new Date().toISOString();

  db.prepare(
    'UPDATE users SET two_factor_enabled = 1, two_factor_backup_codes = ?, updated_at = ? WHERE id = ?'
  ).run(JSON.stringify(hashedBackupCodes), nowIso, userId);

  logActivity(db, {
    userId,
    eventType: 'security.2fa_enabled',
    category: 'security',
    description: 'Enabled TOTP two-factor authentication',
    status: 'success',
    ipAddress,
    userAgent,
  });

  dispatchUserWebhooks(userId, 'security.2fa_changed', {
    action: 'enabled',
  });

  return {
    backupCodes,
    user: formatPublicUser(db.prepare('SELECT * FROM users WHERE id = ? LIMIT 1').get(userId)),
  };
}

export async function disableTwoFactorAuth(userId, { currentPassword, code, ipAddress, userAgent }) {
  const db = getDatabase(config.dbPath);
  const userRow = db.prepare('SELECT * FROM users WHERE id = ? LIMIT 1').get(userId);
  if (!userRow) {
    throw new AppError('User account not found.', 404);
  }
  if (!userRow.two_factor_enabled) {
    throw new AppError('Two-factor authentication is not enabled.', 400);
  }

  if (userRow.password_hash) {
    if (typeof currentPassword !== 'string' || !currentPassword) {
      throw new AppError('Current password is required to disable 2FA.', 400);
    }
    const matches = await bcrypt.compare(currentPassword, userRow.password_hash);
    if (!matches) {
      throw new AppError('Incorrect current password.', 401);
    }
  }

  if (!verifyTotpCode(userRow.two_factor_secret, code, 1)) {
    throw new AppError('Invalid authenticator code.', 400);
  }

  const nowIso = new Date().toISOString();
  db.prepare(
    `UPDATE users
     SET two_factor_enabled = 0, two_factor_secret = NULL, two_factor_backup_codes = NULL, updated_at = ?
     WHERE id = ?`
  ).run(nowIso, userId);

  logActivity(db, {
    userId,
    eventType: 'security.2fa_disabled',
    category: 'security',
    description: 'Disabled TOTP two-factor authentication',
    status: 'info',
    ipAddress,
    userAgent,
  });

  dispatchUserWebhooks(userId, 'security.2fa_changed', {
    action: 'disabled',
  });

  return formatPublicUser(db.prepare('SELECT * FROM users WHERE id = ? LIMIT 1').get(userId));
}

export function regenerateBackupCodes(userId, { ipAddress, userAgent }) {
  const db = getDatabase(config.dbPath);
  const userRow = db.prepare('SELECT * FROM users WHERE id = ? LIMIT 1').get(userId);
  if (!userRow) {
    throw new AppError('User account not found.', 404);
  }
  if (!userRow.two_factor_enabled || !userRow.two_factor_secret) {
    throw new AppError('Enable two-factor authentication before regenerating recovery codes.', 400);
  }

  const backupCodes = generateBackupCodes(8);
  const hashedBackupCodes = backupCodes.map((c) => hashToken(c));
  const nowIso = new Date().toISOString();

  db.prepare('UPDATE users SET two_factor_backup_codes = ?, updated_at = ? WHERE id = ?').run(
    JSON.stringify(hashedBackupCodes),
    nowIso,
    userId
  );

  logActivity(db, {
    userId,
    eventType: 'security.backup_codes_regenerated',
    category: 'security',
    description: 'Regenerated 8 single-use 2FA recovery codes',
    status: 'success',
    ipAddress,
    userAgent,
  });

  dispatchUserWebhooks(userId, 'security.2fa_changed', {
    action: 'backup_codes_regenerated',
    backupCodesRemaining: backupCodes.length,
  });

  return {
    backupCodes,
    backupCodesRemaining: backupCodes.length,
  };
}

export async function verifyStepUpIdentity(
  userId,
  sessionId,
  { password, totpCode, ipAddress = 'unknown', userAgent = '' }
) {
  const db = getDatabase(config.dbPath);
  const userRow = db.prepare('SELECT * FROM users WHERE id = ? LIMIT 1').get(userId);
  if (!userRow) {
    throw new AppError('User account not found.', 404);
  }

  let verified = false;
  let methodUsed = '';

  if (typeof totpCode === 'string' && totpCode.trim()) {
    if (!userRow.two_factor_enabled || !userRow.two_factor_secret) {
      throw new AppError('Two-factor authentication is not enabled for this account.', 400);
    }
    if (!verifyTotpCode(userRow.two_factor_secret, totpCode.trim(), 1)) {
      logActivity(db, {
        userId,
        eventType: 'security.step_up_failed',
        category: 'security',
        description: 'Step-up identity check failed (invalid authenticator code)',
        status: 'error',
        ipAddress,
        userAgent,
      });
      throw new AppError('Invalid authenticator code.', 401);
    }
    verified = true;
    methodUsed = 'totp';
  } else if (typeof password === 'string' && password.length > 0) {
    if (!userRow.password_hash) {
      throw new AppError('This account does not have a local password configured.', 400);
    }
    const matches = await bcrypt.compare(password, userRow.password_hash);
    if (!matches) {
      logActivity(db, {
        userId,
        eventType: 'security.step_up_failed',
        category: 'security',
        description: 'Step-up identity check failed (incorrect password)',
        status: 'error',
        ipAddress,
        userAgent,
      });
      throw new AppError('Incorrect password.', 401);
    }
    verified = true;
    methodUsed = 'password';
  }

  if (!verified) {
    throw new AppError('Provide your password or 6-digit authenticator code to verify your identity.', 400);
  }

  const nowIso = new Date().toISOString();
  const expiresAt = new Date(Date.now() + config.stepUpWindowMs).toISOString();
  db.prepare('UPDATE sessions SET step_up_verified_at = ? WHERE id = ? AND user_id = ?').run(
    nowIso,
    sessionId,
    userId
  );

  logActivity(db, {
    userId,
    eventType: 'security.step_up_verified',
    category: 'security',
    description: `Completed step-up identity check (${methodUsed})`,
    status: 'success',
    ipAddress,
    userAgent,
  });

  return {
    verifiedAt: nowIso,
    expiresAt,
    method: methodUsed,
  };
}
