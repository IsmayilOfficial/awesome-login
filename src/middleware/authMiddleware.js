import { config } from '../config/env.js';
import { getDatabase } from '../database/db.js';
import { TOKEN_PREFIX } from '../services/tokenService.js';
import { hashToken } from '../utils/crypto.js';
import { extractClientIp } from '../utils/userAgent.js';
import { getCookieOptions } from './csrfMiddleware.js';

function mapUserRow(row) {
  return {
    id: row.user_id,
    fullName: row.full_name,
    email: row.email,
    pendingEmail: row.pending_email,
    passwordStrengthScore: row.password_strength_score,
    passwordUpdatedAt: row.password_updated_at,
    avatarType: row.avatar_type,
    avatarValue: row.avatar_value,
    accountStatus: row.account_status,
    emailVerified: Boolean(row.email_verified),
    twoFactorEnabled: Boolean(row.two_factor_enabled),
    oauthProvider: row.oauth_provider,
    settings: {
      notifyNewLogin: Boolean(row.notify_new_login),
      notifyPasswordChange: Boolean(row.notify_password_change),
      notifyEmailChange: Boolean(row.notify_email_change),
      defaultRememberMe: Boolean(row.default_remember_me),
      reducedMotion: Boolean(row.reduced_motion),
    },
    lastLoginAt: row.last_login_at,
    lastLoginIp: row.last_login_ip,
    createdAt: row.user_created_at,
    updatedAt: row.user_updated_at,
  };
}

export function extractBearerToken(req) {
  const authHeader = req.headers?.authorization;
  if (typeof authHeader !== 'string') return null;
  const parts = authHeader.trim().split(/\s+/);
  if (parts.length !== 2 || parts[0] !== 'Bearer' || !parts[1]) {
    return null;
  }
  return parts[1];
}

export function resolveApiToken(req) {
  const rawToken = extractBearerToken(req);
  if (!rawToken || !rawToken.startsWith(TOKEN_PREFIX)) {
    return null;
  }

  const db = getDatabase(config.dbPath);
  const tokenHash = hashToken(rawToken);
  const nowIso = new Date().toISOString();

  const row = db
    .prepare(
      `SELECT
        t.id AS token_id,
        t.name AS token_name,
        t.token_prefix AS token_prefix,
        t.scopes_json AS token_scopes_json,
        t.expires_at AS token_expires_at,
        u.id AS user_id,
        u.full_name,
        u.email,
        u.pending_email,
        u.password_strength_score,
        u.password_updated_at,
        u.avatar_type,
        u.avatar_value,
        u.account_status,
        u.email_verified,
        u.two_factor_enabled,
        u.oauth_provider,
        u.notify_new_login,
        u.notify_password_change,
        u.notify_email_change,
        u.default_remember_me,
        u.reduced_motion,
        u.last_login_at,
        u.last_login_ip,
        u.created_at AS user_created_at,
        u.updated_at AS user_updated_at
      FROM api_tokens t
      INNER JOIN users u ON u.id = t.user_id
      WHERE t.token_hash = ?
        AND t.revoked_at IS NULL
        AND (t.expires_at IS NULL OR t.expires_at > ?)
      LIMIT 1`
    )
    .get(tokenHash, nowIso);

  if (!row || row.account_status !== 'active') {
    return null;
  }

  let scopes = [];
  try {
    const parsed = JSON.parse(row.token_scopes_json || '[]');
    if (Array.isArray(parsed)) scopes = parsed.filter((s) => typeof s === 'string');
  } catch {
    scopes = [];
  }

  db.prepare('UPDATE api_tokens SET last_used_at = ?, last_used_ip = ? WHERE id = ?').run(
    nowIso,
    extractClientIp(req),
    row.token_id
  );

  return {
    authMethod: 'api_token',
    session: null,
    token: {
      id: row.token_id,
      name: row.token_name,
      tokenPrefix: row.token_prefix,
      scopes,
      expiresAt: row.token_expires_at || null,
    },
    user: mapUserRow(row),
  };
}

export function resolveSession(req) {
  const rawToken = req.cookies?.[config.sessionCookieName];
  if (!rawToken || typeof rawToken !== 'string') {
    return null;
  }

  const db = getDatabase(config.dbPath);
  const tokenHash = hashToken(rawToken);
  const nowIso = new Date().toISOString();

  const row = db
    .prepare(
      `SELECT
        s.id AS session_id,
        s.user_id AS session_user_id,
        s.remember_me AS session_remember_me,
        s.ip_address AS session_ip,
        s.device_label AS session_device_label,
        s.expires_at AS session_expires_at,
        s.created_at AS session_created_at,
        s.last_active_at AS session_last_active_at,
        u.id AS user_id,
        u.full_name,
        u.email,
        u.pending_email,
        u.password_strength_score,
        u.password_updated_at,
        u.avatar_type,
        u.avatar_value,
        u.account_status,
        u.email_verified,
        u.two_factor_enabled,
        u.oauth_provider,
        u.notify_new_login,
        u.notify_password_change,
        u.notify_email_change,
        u.default_remember_me,
        u.reduced_motion,
        u.last_login_at,
        u.last_login_ip,
        u.created_at AS user_created_at,
        u.updated_at AS user_updated_at
      FROM sessions s
      INNER JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = ?
        AND s.revoked_at IS NULL
        AND s.expires_at > ?
      LIMIT 1`
    )
    .get(tokenHash, nowIso);

  if (!row) {
    return null;
  }

  const lastActiveMs = Date.parse(row.session_last_active_at || 0);
  if (!Number.isFinite(lastActiveMs) || Date.now() - lastActiveMs > 60_000) {
    db.prepare('UPDATE sessions SET last_active_at = ? WHERE id = ?').run(nowIso, row.session_id);
  }

  return {
    authMethod: 'session',
    token: null,
    session: {
      id: row.session_id,
      rememberMe: Boolean(row.session_remember_me),
      ipAddress: row.session_ip,
      deviceLabel: row.session_device_label,
      expiresAt: row.session_expires_at,
      createdAt: row.session_created_at,
      lastActiveAt: nowIso,
    },
    user: mapUserRow(row),
  };
}

export function requireAuth(req, res, next) {
  const hasAuthorizationHeader = typeof req.headers?.authorization === 'string' && req.headers.authorization.trim() !== '';

  if (hasAuthorizationHeader) {
    const tokenAuth = resolveApiToken(req);
    if (!tokenAuth) {
      return res.status(401).json({
        error: 'Invalid, expired, or revoked API token.',
      });
    }
    req.auth = tokenAuth;
    return next();
  }

  const auth = resolveSession(req);
  if (!auth) {
    if (req.cookies?.[config.sessionCookieName]) {
      res.clearCookie(config.sessionCookieName, getCookieOptions(req, { httpOnly: true }));
    }
    return res.status(401).json({
      error: 'Authentication required. Please sign in to continue.',
    });
  }

  req.auth = auth;
  return next();
}

export function requireSessionAuth(req, res, next) {
  if (!req.auth || req.auth.authMethod !== 'session') {
    return res.status(403).json({
      error: 'This action requires an interactive browser session, not an API token.',
    });
  }
  return next();
}

export function requireScope(scope) {
  return (req, res, next) => {
    if (!req.auth) {
      return res.status(401).json({ error: 'Authentication required.' });
    }
    if (req.auth.authMethod === 'session') {
      return next();
    }
    if (req.auth.authMethod === 'api_token' && Array.isArray(req.auth.token?.scopes) && req.auth.token.scopes.includes(scope)) {
      return next();
    }
    return res.status(403).json({
      error: `API token is missing required scope: ${scope}`,
    });
  };
}
