import { config } from '../config/env.js';
import { getDatabase } from '../database/db.js';
import { AppError } from '../middleware/errorMiddleware.js';
import { generateId, generateOpaqueToken, hashToken } from '../utils/crypto.js';
import { parseAllowedIpList } from '../utils/ipMatcher.js';
import { logActivity } from './authService.js';
import { dispatchUserWebhooks } from './webhookService.js';

export const TOKEN_PREFIX = 'nx_pat_';
const MAX_ACTIVE_TOKENS_PER_USER = 25;
const ALLOWED_EXPIRY_DAYS = new Set([7, 30, 90, 365]);

export const AVAILABLE_TOKEN_SCOPES = [
  {
    id: 'profile:read',
    label: 'Read profile',
    description: 'View account profile details, status, and overview summary.',
  },
  {
    id: 'sessions:read',
    label: 'Read sessions',
    description: 'List active authenticated browsers and device sessions.',
  },
  {
    id: 'sessions:revoke',
    label: 'Revoke sessions',
    description: 'Terminate active device sessions remotely.',
  },
  {
    id: 'activity:read',
    label: 'Read activity logs',
    description: 'Query and export account authentication and security events.',
  },
  {
    id: 'passkeys:read',
    label: 'Read passkeys',
    description: 'List registered passkey metadata (never exposes keys).',
  },
  {
    id: 'account:export',
    label: 'Export account data',
    description: 'Download the portable JSON account data archive.',
  },
];

const VALID_SCOPE_IDS = new Set(AVAILABLE_TOKEN_SCOPES.map((s) => s.id));

function validateTokenName(rawName) {
  const cleaned = typeof rawName === 'string' ? rawName.trim().replace(/\s+/g, ' ') : '';
  if (!cleaned) {
    return { valid: false, message: 'Token name is required.' };
  }
  if (cleaned.length < 2 || cleaned.length > 60) {
    return { valid: false, message: 'Token name must be between 2 and 60 characters.' };
  }
  if (/[<>]/.test(cleaned)) {
    return { valid: false, message: 'Token name cannot contain angle brackets.' };
  }
  return { valid: true, value: cleaned };
}

function validateScopes(rawScopes) {
  if (!Array.isArray(rawScopes) || rawScopes.length === 0) {
    return { valid: false, message: 'Select at least one permission scope.' };
  }
  const unique = Array.from(
    new Set(rawScopes.filter((s) => typeof s === 'string').map((s) => s.trim()))
  );
  if (unique.length === 0 || unique.some((s) => !VALID_SCOPE_IDS.has(s))) {
    return { valid: false, message: 'One or more requested scopes are invalid.' };
  }
  return { valid: true, value: unique };
}

function resolveExpiryIso(expiresInDays) {
  if (expiresInDays === null || expiresInDays === undefined || expiresInDays === '' || expiresInDays === 'never') {
    return null;
  }
  const num = Number(expiresInDays);
  if (!Number.isInteger(num) || !ALLOWED_EXPIRY_DAYS.has(num)) {
    throw new AppError('Expiration must be 7, 30, 90, 365 days, or never.', 400);
  }
  return new Date(Date.now() + num * 24 * 60 * 60 * 1000).toISOString();
}

function parseScopes(scopesJson) {
  if (!scopesJson) return [];
  try {
    const parsed = JSON.parse(scopesJson);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((s) => typeof s === 'string' && VALID_SCOPE_IDS.has(s));
  } catch {
    return [];
  }
}

function parseAllowedIps(jsonStr) {
  if (!jsonStr) return [];
  try {
    const parsed = JSON.parse(jsonStr);
    return Array.isArray(parsed) ? parsed.filter((s) => typeof s === 'string') : [];
  } catch {
    return [];
  }
}

export function formatPublicToken(row) {
  const nowMs = Date.now();
  const isRevoked = Boolean(row.revoked_at);
  const expiresMs = row.expires_at ? Date.parse(row.expires_at) : null;
  const isExpired = Boolean(expiresMs !== null && expiresMs <= nowMs);
  const daysUntilExpiry =
    expiresMs !== null ? Math.ceil((expiresMs - nowMs) / (24 * 60 * 60 * 1000)) : null;

  let expiryWarning = null;
  if (!isRevoked) {
    if (isExpired) {
      expiryWarning = 'expired';
    } else if (expiresMs === null) {
      expiryWarning = 'never_expires';
    } else if (daysUntilExpiry !== null && daysUntilExpiry <= 7) {
      expiryWarning = 'expiring_soon';
    }
  }

  return {
    id: row.id,
    name: row.name,
    tokenPrefix: row.token_prefix,
    scopes: parseScopes(row.scopes_json),
    allowedIps: parseAllowedIps(row.allowed_ips_json),
    rateLimitPerMin: Number(row.rate_limit_per_min || 60),
    requestCount: Number(row.request_count || 0),
    lastRateLimitedAt: row.last_rate_limited_at || null,
    expiresAt: row.expires_at || null,
    daysUntilExpiry,
    expiryWarning,
    lastUsedAt: row.last_used_at || null,
    lastUsedIp: row.last_used_ip || null,
    revokedAt: row.revoked_at || null,
    createdAt: row.created_at,
    status: isRevoked ? 'revoked' : isExpired ? 'expired' : 'active',
  };
}

export function listUserTokens(userId) {
  const db = getDatabase(config.dbPath);
  const rows = db
    .prepare(
      `SELECT id, name, token_prefix, scopes_json, allowed_ips_json, rate_limit_per_min, request_count, last_rate_limited_at, expires_at, last_used_at, last_used_ip, revoked_at, created_at
       FROM api_tokens
       WHERE user_id = ?
       ORDER BY created_at DESC`
    )
    .all(userId);
  return rows.map(formatPublicToken);
}

export function countActiveUserTokens(userId) {
  const db = getDatabase(config.dbPath);
  const nowIso = new Date().toISOString();
  const row = db
    .prepare(
      `SELECT COUNT(*) AS cnt
       FROM api_tokens
       WHERE user_id = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)`
    )
    .get(userId, nowIso);
  return Number(row?.cnt || 0);
}

export function createUserToken(
  userId,
  {
    name,
    scopes,
    expiresInDays = 30,
    allowedIps = [],
    rateLimitPerMin = 60,
    ipAddress = 'unknown',
    userAgent = '',
  }
) {
  const nameCheck = validateTokenName(name);
  if (!nameCheck.valid) {
    throw new AppError(nameCheck.message, 400);
  }
  const scopesCheck = validateScopes(scopes);
  if (!scopesCheck.valid) {
    throw new AppError(scopesCheck.message, 400);
  }
  const ipCheck = parseAllowedIpList(allowedIps);
  if (!ipCheck.valid) {
    throw new AppError(ipCheck.message, 400);
  }
  const cleanRate = Number.parseInt(rateLimitPerMin ?? 60, 10);
  if (!Number.isInteger(cleanRate) || cleanRate < 10 || cleanRate > 600) {
    throw new AppError('Rate limit must be an integer between 10 and 600 requests per minute.', 400);
  }
  const expiresAt = resolveExpiryIso(expiresInDays);

  const db = getDatabase(config.dbPath);
  const userRow = db.prepare('SELECT id FROM users WHERE id = ? LIMIT 1').get(userId);
  if (!userRow) {
    throw new AppError('User account not found.', 404);
  }

  if (countActiveUserTokens(userId) >= MAX_ACTIVE_TOKENS_PER_USER) {
    throw new AppError(`You can keep up to ${MAX_ACTIVE_TOKENS_PER_USER} active API tokens.`, 400);
  }

  const secretPart = generateOpaqueToken(28);
  const plainToken = `${TOKEN_PREFIX}${secretPart}`;
  const tokenPrefix = `${TOKEN_PREFIX}${secretPart.slice(0, 6)}`;
  const tokenHash = hashToken(plainToken);
  const tokenId = generateId();
  const nowIso = new Date().toISOString();

  db.prepare(
    `INSERT INTO api_tokens
      (id, user_id, name, token_prefix, token_hash, scopes_json, allowed_ips_json, rate_limit_per_min, request_count, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`
  ).run(
    tokenId,
    userId,
    nameCheck.value,
    tokenPrefix,
    tokenHash,
    JSON.stringify(scopesCheck.value),
    JSON.stringify(ipCheck.value),
    cleanRate,
    expiresAt,
    nowIso
  );

  logActivity(db, {
    userId,
    eventType: 'security.api_token_created',
    category: 'security',
    description: `Created API token "${nameCheck.value}" (${scopesCheck.value.join(', ')})`,
    status: 'success',
    ipAddress,
    userAgent,
  });

  const saved = db
    .prepare(
      `SELECT id, name, token_prefix, scopes_json, allowed_ips_json, rate_limit_per_min, request_count, last_rate_limited_at, expires_at, last_used_at, last_used_ip, revoked_at, created_at
       FROM api_tokens WHERE id = ? LIMIT 1`
    )
    .get(tokenId);

  const formatted = formatPublicToken(saved);
  dispatchUserWebhooks(userId, 'security.api_token_changed', {
    action: 'created',
    tokenId: formatted.id,
    name: formatted.name,
    scopes: formatted.scopes,
    allowedIps: formatted.allowedIps,
    rateLimitPerMin: formatted.rateLimitPerMin,
    expiresAt: formatted.expiresAt,
  });

  return {
    token: formatted,
    plainToken,
  };
}

export function rotateUserToken(userId, tokenId, { ipAddress = 'unknown', userAgent = '' }) {
  const db = getDatabase(config.dbPath);
  const existing = db
    .prepare('SELECT * FROM api_tokens WHERE id = ? AND user_id = ? LIMIT 1')
    .get(tokenId, userId);

  if (!existing) {
    throw new AppError('API token not found.', 404);
  }
  if (existing.revoked_at) {
    throw new AppError('Revoked API tokens cannot be rotated. Create a new token instead.', 400);
  }

  const scopes = parseScopes(existing.scopes_json);
  if (scopes.length === 0) {
    throw new AppError('Cannot rotate a token with no valid scopes.', 400);
  }

  let nextExpiresAt = null;
  if (existing.expires_at) {
    const originalDurationMs = Date.parse(existing.expires_at) - Date.parse(existing.created_at);
    const matchedDays =
      originalDurationMs <= 8 * 86_400_000
        ? 7
        : originalDurationMs <= 32 * 86_400_000
          ? 30
          : originalDurationMs <= 95 * 86_400_000
            ? 90
            : 365;
    nextExpiresAt = new Date(Date.now() + matchedDays * 24 * 60 * 60 * 1000).toISOString();
  }

  const nowIso = new Date().toISOString();
  db.prepare('UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND user_id = ?').run(
    nowIso,
    tokenId,
    userId
  );

  const secretPart = generateOpaqueToken(28);
  const plainToken = `${TOKEN_PREFIX}${secretPart}`;
  const tokenPrefix = `${TOKEN_PREFIX}${secretPart.slice(0, 6)}`;
  const tokenHash = hashToken(plainToken);
  const newTokenId = generateId();

  db.prepare(
    `INSERT INTO api_tokens
      (id, user_id, name, token_prefix, token_hash, scopes_json, allowed_ips_json, rate_limit_per_min, request_count, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`
  ).run(
    newTokenId,
    userId,
    existing.name,
    tokenPrefix,
    tokenHash,
    JSON.stringify(scopes),
    existing.allowed_ips_json || '[]',
    Number(existing.rate_limit_per_min || 60),
    nextExpiresAt,
    nowIso
  );

  logActivity(db, {
    userId,
    eventType: 'security.api_token_rotated',
    category: 'security',
    description: `Rotated API token "${existing.name}" (old token revoked immediately)`,
    status: 'success',
    ipAddress,
    userAgent,
  });

  const revokedRow = db
    .prepare(
      `SELECT id, name, token_prefix, scopes_json, allowed_ips_json, rate_limit_per_min, request_count, last_rate_limited_at, expires_at, last_used_at, last_used_ip, revoked_at, created_at
       FROM api_tokens WHERE id = ? LIMIT 1`
    )
    .get(tokenId);
  const newRow = db
    .prepare(
      `SELECT id, name, token_prefix, scopes_json, allowed_ips_json, rate_limit_per_min, request_count, last_rate_limited_at, expires_at, last_used_at, last_used_ip, revoked_at, created_at
       FROM api_tokens WHERE id = ? LIMIT 1`
    )
    .get(newTokenId);

  const formattedNew = formatPublicToken(newRow);
  dispatchUserWebhooks(userId, 'security.api_token_changed', {
    action: 'rotated',
    oldTokenId: tokenId,
    newTokenId: formattedNew.id,
    name: formattedNew.name,
  });

  return {
    token: formattedNew,
    revokedToken: formatPublicToken(revokedRow),
    plainToken,
  };
}

export function updateUserToken(
  userId,
  tokenId,
  { name, allowedIps, rateLimitPerMin },
  { ipAddress = 'unknown', userAgent = '' } = {}
) {
  const db = getDatabase(config.dbPath);
  const existing = db
    .prepare('SELECT * FROM api_tokens WHERE id = ? AND user_id = ? LIMIT 1')
    .get(tokenId, userId);

  if (!existing) {
    throw new AppError('API token not found.', 404);
  }
  if (existing.revoked_at) {
    throw new AppError('Cannot update a revoked API token.', 400);
  }

  let nextName = existing.name;
  if (name !== undefined) {
    const nameCheck = validateTokenName(name);
    if (!nameCheck.valid) throw new AppError(nameCheck.message, 400);
    nextName = nameCheck.value;
  }

  let nextAllowedIpsJson = existing.allowed_ips_json || '[]';
  if (allowedIps !== undefined) {
    const ipCheck = parseAllowedIpList(allowedIps);
    if (!ipCheck.valid) throw new AppError(ipCheck.message, 400);
    nextAllowedIpsJson = JSON.stringify(ipCheck.value);
  }

  let nextRateLimit = Number(existing.rate_limit_per_min || 60);
  if (rateLimitPerMin !== undefined) {
    const cleanRate = Number.parseInt(rateLimitPerMin, 10);
    if (!Number.isInteger(cleanRate) || cleanRate < 10 || cleanRate > 600) {
      throw new AppError('Rate limit must be an integer between 10 and 600 requests per minute.', 400);
    }
    nextRateLimit = cleanRate;
  }

  db.prepare(
    'UPDATE api_tokens SET name = ?, allowed_ips_json = ?, rate_limit_per_min = ? WHERE id = ? AND user_id = ?'
  ).run(nextName, nextAllowedIpsJson, nextRateLimit, tokenId, userId);

  logActivity(db, {
    userId,
    eventType: 'security.api_token_updated',
    category: 'security',
    description: `Updated settings for API token "${nextName}"`,
    status: 'info',
    ipAddress,
    userAgent,
  });

  const updated = db
    .prepare(
      `SELECT id, name, token_prefix, scopes_json, allowed_ips_json, rate_limit_per_min, request_count, last_rate_limited_at, expires_at, last_used_at, last_used_ip, revoked_at, created_at
       FROM api_tokens WHERE id = ? LIMIT 1`
    )
    .get(tokenId);

  return formatPublicToken(updated);
}

export function getTokenTelemetry(userId, tokenId) {
  const db = getDatabase(config.dbPath);
  const tokenRow = db
    .prepare(
      `SELECT id, name, token_prefix, scopes_json, allowed_ips_json, rate_limit_per_min, request_count, last_rate_limited_at, expires_at, last_used_at, last_used_ip, revoked_at, created_at
       FROM api_tokens WHERE id = ? AND user_id = ? LIMIT 1`
    )
    .get(tokenId, userId);

  if (!tokenRow) {
    throw new AppError('API token not found.', 404);
  }

  const now = Date.now();
  const oneHourAgoIso = new Date(now - 60 * 60 * 1000).toISOString();
  const twentyFourHoursAgoIso = new Date(now - 24 * 60 * 60 * 1000).toISOString();
  const oneMinuteAgoIso = new Date(now - 60 * 1000).toISOString();

  const hourCountRow = db
    .prepare(
      'SELECT COUNT(*) AS cnt FROM api_token_usage_logs WHERE token_id = ? AND created_at > ?'
    )
    .get(tokenId, oneHourAgoIso);
  const dayCountRow = db
    .prepare(
      'SELECT COUNT(*) AS cnt FROM api_token_usage_logs WHERE token_id = ? AND created_at > ?'
    )
    .get(tokenId, twentyFourHoursAgoIso);
  const blockedDayCountRow = db
    .prepare(
      'SELECT COUNT(*) AS cnt FROM api_token_usage_logs WHERE token_id = ? AND created_at > ? AND allowed = 0'
    )
    .get(tokenId, twentyFourHoursAgoIso);
  const rateLimitedDayCountRow = db
    .prepare(
      'SELECT COUNT(*) AS cnt FROM api_token_usage_logs WHERE token_id = ? AND created_at > ? AND status_code = 429'
    )
    .get(tokenId, twentyFourHoursAgoIso);
  const minuteCountRow = db
    .prepare(
      'SELECT COUNT(*) AS cnt FROM api_token_usage_logs WHERE token_id = ? AND created_at > ?'
    )
    .get(tokenId, oneMinuteAgoIso);

  const recentLogs = db
    .prepare(
      `SELECT id, method, path, status_code, ip_address, allowed, created_at
       FROM api_token_usage_logs
       WHERE token_id = ?
       ORDER BY created_at DESC
       LIMIT 15`
    )
    .all(tokenId)
    .map((l) => ({
      id: l.id,
      method: l.method,
      path: l.path,
      statusCode: l.status_code,
      ipAddress: l.ip_address,
      allowed: Boolean(l.allowed),
      createdAt: l.created_at,
    }));

  return {
    token: formatPublicToken(tokenRow),
    requestsLastHour: Number(hourCountRow?.cnt || 0),
    requestsLast24h: Number(dayCountRow?.cnt || 0),
    blockedLast24h: Number(blockedDayCountRow?.cnt || 0),
    rateLimitedLast24h: Number(rateLimitedDayCountRow?.cnt || 0),
    currentMinuteRequests: Number(minuteCountRow?.cnt || 0),
    rateLimitPerMin: Number(tokenRow.rate_limit_per_min || 60),
    recentRequests: recentLogs,
  };
}

export function revokeUserToken(userId, tokenId, { ipAddress = 'unknown', userAgent = '' }) {
  const db = getDatabase(config.dbPath);
  const existing = db
    .prepare(
      'SELECT id, name, revoked_at FROM api_tokens WHERE id = ? AND user_id = ? LIMIT 1'
    )
    .get(tokenId, userId);

  if (!existing) {
    throw new AppError('API token not found.', 404);
  }
  if (existing.revoked_at) {
    throw new AppError('This API token has already been revoked.', 400);
  }

  const nowIso = new Date().toISOString();
  db.prepare('UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND user_id = ?').run(
    nowIso,
    tokenId,
    userId
  );

  logActivity(db, {
    userId,
    eventType: 'security.api_token_revoked',
    category: 'security',
    description: `Revoked API token "${existing.name}"`,
    status: 'info',
    ipAddress,
    userAgent,
  });

  const updated = db
    .prepare(
      `SELECT id, name, token_prefix, scopes_json, expires_at, last_used_at, last_used_ip, revoked_at, created_at
       FROM api_tokens WHERE id = ? LIMIT 1`
    )
    .get(tokenId);

  const formatted = formatPublicToken(updated);
  dispatchUserWebhooks(userId, 'security.api_token_changed', {
    action: 'revoked',
    tokenId: formatted.id,
    name: formatted.name,
  });
  return formatted;
}

export function deleteRevokedToken(userId, tokenId, { ipAddress = 'unknown', userAgent = '' }) {
  const db = getDatabase(config.dbPath);
  const existing = db
    .prepare('SELECT id, name, revoked_at, expires_at FROM api_tokens WHERE id = ? AND user_id = ? LIMIT 1')
    .get(tokenId, userId);

  if (!existing) {
    throw new AppError('API token not found.', 404);
  }

  db.prepare('DELETE FROM api_tokens WHERE id = ? AND user_id = ?').run(tokenId, userId);

  logActivity(db, {
    userId,
    eventType: 'security.api_token_deleted',
    category: 'security',
    description: `Deleted API token record "${existing.name}"`,
    status: 'info',
    ipAddress,
    userAgent,
  });

  return { deleted: true };
}
