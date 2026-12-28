import { config } from '../config/env.js';
import { getDatabase } from '../database/db.js';
import { AppError } from '../middleware/errorMiddleware.js';
import { generateId, hashToken } from '../utils/crypto.js';
import { parseDeviceInfo } from '../utils/userAgent.js';
import { logActivity } from './authService.js';
import { publishUserEvent } from './realtimeService.js';
import { dispatchUserWebhooks } from './webhookService.js';

export function computeDeviceFingerprint(userId, deviceLabel) {
  return hashToken(`${userId}|${String(deviceLabel || 'Unknown Device').trim().toLowerCase()}`).slice(0, 32);
}

export function formatTrustedDevice(row) {
  return {
    id: row.id,
    deviceFingerprint: row.device_fingerprint,
    deviceLabel: row.device_label,
    lastIp: row.last_ip,
    trustedAt: row.trusted_at,
    lastSeenAt: row.last_seen_at,
  };
}

export function formatSecurityAlert(row) {
  return {
    id: row.id,
    alertType: row.alert_type,
    severity: row.severity,
    title: row.title,
    message: row.message,
    ipAddress: row.ip_address,
    deviceLabel: row.device_label || null,
    readAt: row.read_at || null,
    resolvedAt: row.resolved_at || null,
    createdAt: row.created_at,
    isUnread: !row.read_at,
  };
}

export function createSecurityAlert(
  db,
  {
    userId,
    alertType,
    severity = 'info',
    title,
    message,
    ipAddress = 'unknown',
    deviceLabel = null,
    dispatchWebhook = true,
  }
) {
  const id = generateId();
  const nowIso = new Date().toISOString();
  db.prepare(
    `INSERT INTO security_alerts
      (id, user_id, alert_type, severity, title, message, ip_address, device_label, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(id, userId, alertType, severity, title, message, ipAddress, deviceLabel, nowIso);

  const alertRow = db.prepare('SELECT * FROM security_alerts WHERE id = ? LIMIT 1').get(id);
  const formattedAlert = formatSecurityAlert(alertRow);
  publishUserEvent(userId, 'security.alert', formattedAlert);

  if (dispatchWebhook && (severity === 'warning' || severity === 'critical')) {
    dispatchUserWebhooks(userId, 'security.alert_created', {
      alertId: id,
      alertType,
      severity,
      title,
      message,
      ipAddress,
      deviceLabel,
    });
  }

  return id;
}

export function recordLoginDeviceCheck(
  db,
  { userId, ipAddress = 'unknown', userAgent = '', method = 'password', isFirstLogin = false }
) {
  const { deviceLabel } = parseDeviceInfo(userAgent);
  const fingerprint = computeDeviceFingerprint(userId, deviceLabel);
  const nowIso = new Date().toISOString();

  const trusted = db
    .prepare('SELECT id FROM trusted_devices WHERE user_id = ? AND device_fingerprint = ? LIMIT 1')
    .get(userId, fingerprint);

  if (trusted) {
    db.prepare('UPDATE trusted_devices SET last_seen_at = ?, last_ip = ? WHERE id = ?').run(
      nowIso,
      ipAddress,
      trusted.id
    );
    return { isTrusted: true, isNewDevice: false, deviceLabel, deviceFingerprint: fingerprint };
  }

  // On initial registration/first login, automatically trust the creating device.
  if (isFirstLogin) {
    db.prepare(
      `INSERT OR IGNORE INTO trusted_devices
        (id, user_id, device_fingerprint, device_label, last_ip, trusted_at, last_seen_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).run(generateId(), userId, fingerprint, deviceLabel, ipAddress, nowIso, nowIso);
    return { isTrusted: true, isNewDevice: false, deviceLabel, deviceFingerprint: fingerprint };
  }

  const userPrefs = db
    .prepare('SELECT notify_new_login FROM users WHERE id = ? LIMIT 1')
    .get(userId);

  if (userPrefs?.notify_new_login) {
    createSecurityAlert(db, {
      userId,
      alertType: 'auth.new_device_login',
      severity: 'warning',
      title: `New sign-in from ${deviceLabel}`,
      message: `Your account signed in via ${method} from an unrecognized device (${ipAddress}). Mark it as trusted if this was you, or revoke the session immediately.`,
      ipAddress,
      deviceLabel,
    });
  }

  dispatchUserWebhooks(userId, 'auth.login_new_device', {
    method,
    deviceLabel,
    ipAddress,
  });

  return { isTrusted: false, isNewDevice: true, deviceLabel, deviceFingerprint: fingerprint };
}

export function listTrustedDevices(userId) {
  const db = getDatabase(config.dbPath);
  const rows = db
    .prepare(
      `SELECT id, device_fingerprint, device_label, last_ip, trusted_at, last_seen_at
       FROM trusted_devices
       WHERE user_id = ?
       ORDER BY last_seen_at DESC`
    )
    .all(userId);
  return rows.map(formatTrustedDevice);
}

export function getTrustedFingerprintSet(userId) {
  const db = getDatabase(config.dbPath);
  const rows = db
    .prepare('SELECT device_fingerprint FROM trusted_devices WHERE user_id = ?')
    .all(userId);
  return new Set(rows.map((r) => r.device_fingerprint));
}

export function trustSessionDevice(userId, sessionId, { ipAddress = 'unknown', userAgent = '' }) {
  const db = getDatabase(config.dbPath);
  const session = db
    .prepare('SELECT id, device_label, ip_address FROM sessions WHERE id = ? AND user_id = ? AND revoked_at IS NULL LIMIT 1')
    .get(sessionId, userId);
  if (!session) {
    throw new AppError('Active session not found.', 404);
  }

  const fingerprint = computeDeviceFingerprint(userId, session.device_label);
  const nowIso = new Date().toISOString();
  const existing = db
    .prepare('SELECT id FROM trusted_devices WHERE user_id = ? AND device_fingerprint = ? LIMIT 1')
    .get(userId, fingerprint);

  let deviceId;
  if (existing) {
    deviceId = existing.id;
    db.prepare('UPDATE trusted_devices SET last_seen_at = ?, last_ip = ? WHERE id = ?').run(
      nowIso,
      session.ip_address,
      deviceId
    );
  } else {
    deviceId = generateId();
    db.prepare(
      `INSERT INTO trusted_devices
        (id, user_id, device_fingerprint, device_label, last_ip, trusted_at, last_seen_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).run(deviceId, userId, fingerprint, session.device_label, session.ip_address, nowIso, nowIso);
  }

  logActivity(db, {
    userId,
    eventType: 'security.device_trusted',
    category: 'security',
    description: `Marked "${session.device_label}" as a trusted device`,
    status: 'success',
    ipAddress,
    userAgent,
  });

  const saved = db.prepare('SELECT * FROM trusted_devices WHERE id = ? LIMIT 1').get(deviceId);
  return formatTrustedDevice(saved);
}

export function removeTrustedDevice(userId, deviceId, { ipAddress = 'unknown', userAgent = '' }) {
  const db = getDatabase(config.dbPath);
  const existing = db
    .prepare('SELECT id, device_label FROM trusted_devices WHERE id = ? AND user_id = ? LIMIT 1')
    .get(deviceId, userId);
  if (!existing) {
    throw new AppError('Trusted device not found.', 404);
  }

  db.prepare('DELETE FROM trusted_devices WHERE id = ? AND user_id = ?').run(deviceId, userId);

  logActivity(db, {
    userId,
    eventType: 'security.device_untrusted',
    category: 'security',
    description: `Removed "${existing.device_label}" from trusted devices`,
    status: 'info',
    ipAddress,
    userAgent,
  });

  return { deleted: true };
}

export function listSecurityAlerts(userId, { unreadOnly = false, limit = 50 } = {}) {
  const db = getDatabase(config.dbPath);
  const safeLimit = Math.min(100, Math.max(1, Number.parseInt(limit, 10) || 50));
  const query = unreadOnly
    ? 'SELECT * FROM security_alerts WHERE user_id = ? AND read_at IS NULL ORDER BY created_at DESC LIMIT ?'
    : 'SELECT * FROM security_alerts WHERE user_id = ? ORDER BY created_at DESC LIMIT ?';
  const rows = db.prepare(query).all(userId, safeLimit);
  return rows.map(formatSecurityAlert);
}

export function countUnreadAlerts(userId) {
  const db = getDatabase(config.dbPath);
  const row = db
    .prepare('SELECT COUNT(*) AS cnt FROM security_alerts WHERE user_id = ? AND read_at IS NULL')
    .get(userId);
  return Number(row?.cnt || 0);
}

export function markAlertRead(userId, alertId) {
  const db = getDatabase(config.dbPath);
  const existing = db
    .prepare('SELECT id FROM security_alerts WHERE id = ? AND user_id = ? LIMIT 1')
    .get(alertId, userId);
  if (!existing) {
    throw new AppError('Security alert not found.', 404);
  }
  const nowIso = new Date().toISOString();
  db.prepare('UPDATE security_alerts SET read_at = COALESCE(read_at, ?) WHERE id = ? AND user_id = ?').run(
    nowIso,
    alertId,
    userId
  );
  const alert = formatSecurityAlert(
    db.prepare('SELECT * FROM security_alerts WHERE id = ? LIMIT 1').get(alertId)
  );
  publishUserEvent(userId, 'security.alerts_sync', { unreadCount: countUnreadAlerts(userId) });
  return alert;
}

export function markAllAlertsRead(userId) {
  const db = getDatabase(config.dbPath);
  const nowIso = new Date().toISOString();
  const result = db
    .prepare('UPDATE security_alerts SET read_at = ? WHERE user_id = ? AND read_at IS NULL')
    .run(nowIso, userId);
  publishUserEvent(userId, 'security.alerts_sync', { unreadCount: 0 });
  return { updatedCount: Number(result.changes || 0) };
}

export function dismissAlert(userId, alertId) {
  const db = getDatabase(config.dbPath);
  const existing = db
    .prepare('SELECT id FROM security_alerts WHERE id = ? AND user_id = ? LIMIT 1')
    .get(alertId, userId);
  if (!existing) {
    throw new AppError('Security alert not found.', 404);
  }
  db.prepare('DELETE FROM security_alerts WHERE id = ? AND user_id = ?').run(alertId, userId);
  publishUserEvent(userId, 'security.alerts_sync', { unreadCount: countUnreadAlerts(userId) });
  return { deleted: true };
}

export function getSecurityObservability(userId) {
  const db = getDatabase(config.dbPath);
  const sevenDaysAgoIso = new Date(Date.now() - 7 * 24 * 60 * 60 * 1000).toISOString();
  const twentyFourHoursAgoIso = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();

  const activityRows = db
    .prepare(
      `SELECT event_type, status, created_at
       FROM activity_logs
       WHERE user_id = ? AND created_at >= ?`
    )
    .all(userId, sevenDaysAgoIso);

  const webhookRows = db
    .prepare(
      `SELECT event_type, success, duration_ms, status, created_at
       FROM webhook_deliveries
       WHERE user_id = ? AND created_at >= ?`
    )
    .all(userId, sevenDaysAgoIso);

  const alertRows = db
    .prepare(
      `SELECT alert_type, severity, created_at
       FROM security_alerts
       WHERE user_id = ? AND created_at >= ?`
    )
    .all(userId, sevenDaysAgoIso);

  const tokenUsageRows = db
    .prepare(
      `SELECT allowed, status_code
       FROM api_token_usage_logs
       WHERE user_id = ? AND created_at >= ?`
    )
    .all(userId, twentyFourHoursAgoIso);

  const deadLetterCountRow = db
    .prepare(
      `SELECT COUNT(*) AS cnt
       FROM webhook_deliveries
       WHERE user_id = ? AND status = 'dead_letter'`
    )
    .get(userId);

  let signIns7d = 0;
  let failedAttempts7d = 0;
  let passkeyLogins7d = 0;
  let magicLinkLogins7d = 0;

  for (const row of activityRows) {
    if (row.event_type.startsWith('auth.login') && row.status === 'success') {
      signIns7d += 1;
      if (row.event_type.includes('passkey')) passkeyLogins7d += 1;
      if (row.event_type.includes('magic_link')) magicLinkLogins7d += 1;
    } else if (row.event_type === 'auth.login_failed') {
      failedAttempts7d += 1;
    }
  }

  const webhookDeliveries7d = webhookRows.length;
  const webhookSuccesses7d = webhookRows.filter((w) => Boolean(w.success)).length;
  const webhookSuccessRate =
    webhookDeliveries7d === 0 ? 100 : Math.round((webhookSuccesses7d / webhookDeliveries7d) * 100);

  const successfulDurations = webhookRows
    .filter((w) => Boolean(w.success) && typeof w.duration_ms === 'number')
    .map((w) => w.duration_ms);
  const avgWebhookLatencyMs =
    successfulDurations.length > 0
      ? Math.round(successfulDurations.reduce((a, b) => a + b, 0) / successfulDurations.length)
      : 0;

  const tokenRequests24h = tokenUsageRows.length;
  const blockedTokenHits24h = tokenUsageRows.filter((t) => !t.allowed).length;

  const daysSeries = [];
  const dayNames = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];

  for (let i = 6; i >= 0; i--) {
    const d = new Date(Date.now() - i * 24 * 60 * 60 * 1000);
    const dateStr = d.toISOString().slice(0, 10);
    const label = dayNames[d.getDay()];

    const daySignIns = activityRows.filter(
      (r) =>
        r.created_at.slice(0, 10) === dateStr &&
        r.event_type.startsWith('auth.login') &&
        r.status === 'success'
    ).length;

    const dayFails = activityRows.filter(
      (r) => r.created_at.slice(0, 10) === dateStr && r.event_type === 'auth.login_failed'
    ).length;

    const dayHooks = webhookRows.filter((w) => w.created_at.slice(0, 10) === dateStr).length;
    const dayHookFails = webhookRows.filter(
      (w) => w.created_at.slice(0, 10) === dateStr && !w.success
    ).length;

    const dayAlerts = alertRows.filter((a) => a.created_at.slice(0, 10) === dateStr).length;

    daysSeries.push({
      date: dateStr,
      label,
      signIns: daySignIns,
      failedAttempts: dayFails,
      webhookDeliveries: dayHooks,
      webhookFailures: dayHookFails,
      alerts: dayAlerts,
    });
  }

  const recentActivity = db
    .prepare(
      `SELECT id, event_type, category, description, status, ip_address, created_at
       FROM activity_logs
       WHERE user_id = ?
       ORDER BY created_at DESC
       LIMIT 10`
    )
    .all(userId)
    .map((r) => ({
      type: 'activity',
      id: r.id,
      title: r.description,
      subtitle: `${r.event_type} (${r.ip_address})`,
      status: r.status,
      timestamp: r.created_at,
    }));

  const recentAlerts = db
    .prepare(
      `SELECT id, alert_type, severity, title, message, created_at
       FROM security_alerts
       WHERE user_id = ?
       ORDER BY created_at DESC
       LIMIT 10`
    )
    .all(userId)
    .map((a) => ({
      type: 'alert',
      id: a.id,
      title: a.title,
      subtitle: a.message,
      status: a.severity,
      timestamp: a.created_at,
    }));

  const recentWebhooks = db
    .prepare(
      `SELECT id, event_type, status_code, success, status, error_message, created_at
       FROM webhook_deliveries
       WHERE user_id = ?
       ORDER BY created_at DESC
       LIMIT 10`
    )
    .all(userId)
    .map((w) => ({
      type: 'webhook',
      id: w.id,
      title: `Webhook delivery: ${w.event_type}`,
      subtitle: w.success
        ? `Delivered HTTP ${w.status_code}`
        : w.error_message || `Failed (${w.status})`,
      status: w.status || (w.success ? 'delivered' : 'failed'),
      timestamp: w.created_at,
    }));

  const liveTimeline = [...recentActivity, ...recentAlerts, ...recentWebhooks]
    .sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp))
    .slice(0, 15);

  return {
    metrics: {
      signIns7d,
      failedAttempts7d,
      passkeyLogins7d,
      magicLinkLogins7d,
      webhookDeliveries7d,
      webhookSuccessRate,
      avgWebhookLatencyMs,
      deadLetterCount: Number(deadLetterCountRow?.cnt || 0),
      tokenRequests24h,
      blockedTokenHits24h,
    },
    daysSeries,
    liveTimeline,
  };
}

export function computeSecurityScore({ userRow, passkeysCount, backupCodesRemaining, tokens }) {
  const checks = [];

  // 1. Email verified (15 pts)
  const emailVerified = Boolean(userRow.email_verified);
  checks.push({
    id: 'email_verified',
    label: 'Verified primary email',
    status: emailVerified ? 'pass' : 'fail',
    points: emailVerified ? 15 : 0,
    maxPoints: 15,
    detail: emailVerified
      ? 'Primary email ownership is verified for recovery and alerts.'
      : 'Verify your primary email address to enable secure account recovery.',
    ctaLabel: 'Verify email',
    ctaPath: '/profile',
  });

  // 2. Strong password or OAuth-only (20 pts)
  const hasPassword = Boolean(userRow.password_hash);
  const strength = Number(userRow.password_strength_score || 0);
  const passwordPass = !hasPassword || strength >= 3;
  checks.push({
    id: 'strong_password',
    label: 'Strong password policy',
    status: passwordPass ? 'pass' : strength >= 2 ? 'warn' : 'fail',
    points: passwordPass ? 20 : strength >= 2 ? 10 : 0,
    maxPoints: 20,
    detail: !hasPassword
      ? 'Protected by external OAuth provider with no weak local password.'
      : passwordPass
        ? `Password strength score is ${strength}/4.`
        : 'Update to a stronger password with mixed case, numbers, and symbols.',
    ctaLabel: 'Update password',
    ctaPath: '/security',
  });

  // 3. TOTP 2FA enabled (25 pts)
  const totpEnabled = Boolean(userRow.two_factor_enabled);
  checks.push({
    id: 'totp_enabled',
    label: 'Two-factor authentication (TOTP)',
    status: totpEnabled ? 'pass' : 'fail',
    points: totpEnabled ? 25 : 0,
    maxPoints: 25,
    detail: totpEnabled
      ? 'Time-based 6-digit authenticator verification is active.'
      : 'Enable TOTP 2FA to block unauthorized password-only logins.',
    ctaLabel: 'Enable 2FA',
    ctaPath: '/security',
  });

  // 4. Passkey registered (20 pts)
  const hasPasskey = Number(passkeysCount || 0) > 0;
  checks.push({
    id: 'passkey_registered',
    label: 'Biometric / hardware passkey',
    status: hasPasskey ? 'pass' : 'fail',
    points: hasPasskey ? 20 : 0,
    maxPoints: 20,
    detail: hasPasskey
      ? `${passkeysCount} phishing-resistant passkey(s) registered.`
      : 'Register Face ID, Touch ID, Windows Hello, or a security key.',
    ctaLabel: 'Add passkey',
    ctaPath: '/security',
  });

  // 5. Recovery backup codes healthy (10 pts)
  const codesCount = Number(backupCodesRemaining || 0);
  const backupStatus = !totpEnabled ? 'warn' : codesCount >= 4 ? 'pass' : codesCount > 0 ? 'warn' : 'fail';
  const backupPoints = !totpEnabled ? 0 : codesCount >= 4 ? 10 : codesCount > 0 ? 5 : 0;
  checks.push({
    id: 'backup_codes',
    label: 'Backup recovery codes',
    status: backupStatus,
    points: backupPoints,
    maxPoints: 10,
    detail: !totpEnabled
      ? 'Generated automatically once TOTP two-factor authentication is enabled.'
      : codesCount >= 4
        ? `${codesCount} unused single-use recovery codes available.`
        : `Only ${codesCount} recovery code(s) remaining. Regenerate a fresh set.`,
    ctaLabel: 'Manage codes',
    ctaPath: '/security',
  });

  // 6. Token hygiene (10 pts)
  const activeTokens = (tokens || []).filter((t) => t.status === 'active');
  const riskyTokens = activeTokens.filter(
    (t) => t.expiryWarning === 'never_expires' || t.expiryWarning === 'expiring_soon'
  );
  const tokenStatus = riskyTokens.length === 0 ? 'pass' : 'warn';
  const tokenPoints = riskyTokens.length === 0 ? 10 : 5;
  checks.push({
    id: 'token_hygiene',
    label: 'API token expiration hygiene',
    status: tokenStatus,
    points: tokenPoints,
    maxPoints: 10,
    detail:
      activeTokens.length === 0
        ? 'No active API tokens — minimal external attack surface.'
        : riskyTokens.length === 0
          ? `All ${activeTokens.length} active token(s) have healthy expiration windows.`
          : `${riskyTokens.length} active token(s) are expiring soon or never expire.`,
    ctaLabel: 'Review tokens',
    ctaPath: '/dashboard/tokens',
  });

  const score = checks.reduce((sum, item) => sum + item.points, 0);
  const grade =
    score >= 95 ? 'A+' : score >= 85 ? 'A' : score >= 70 ? 'B' : score >= 50 ? 'C' : 'D';
  const label =
    score >= 85 ? 'Strong posture' : score >= 65 ? 'Good — improvements available' : 'Action recommended';

  return {
    score,
    maxScore: 100,
    grade,
    label,
    completedCount: checks.filter((c) => c.status === 'pass').length,
    totalCount: checks.length,
    checks,
  };
}
