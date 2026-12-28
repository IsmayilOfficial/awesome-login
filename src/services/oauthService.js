import { config } from '../config/env.js';
import { getDatabase } from '../database/db.js';
import { AppError } from '../middleware/errorMiddleware.js';
import { generateId } from '../utils/crypto.js';
import { normalizeEmail, sanitizeString } from '../utils/validation.js';
import { createUserSession, logActivity } from './authService.js';
import { recordLoginDeviceCheck } from './securityIntelService.js';
import { dispatchUserWebhooks } from './webhookService.js';

export function getConfiguredProviders() {
  return {
    google: config.oauth.google.isConfigured,
    github: config.oauth.github.isConfigured,
  };
}

export function buildOAuthAuthorizationUrl(provider, state) {
  if (provider === 'google') {
    if (!config.oauth.google.isConfigured) {
      throw new AppError('Google OAuth is not configured on this server.', 501);
    }
    const params = new URLSearchParams({
      client_id: config.oauth.google.clientId,
      redirect_uri: config.oauth.google.callbackUrl,
      response_type: 'code',
      scope: 'openid email profile',
      state,
      access_type: 'online',
      prompt: 'select_account',
    });
    return `https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`;
  }

  if (provider === 'github') {
    if (!config.oauth.github.isConfigured) {
      throw new AppError('GitHub OAuth is not configured on this server.', 501);
    }
    const params = new URLSearchParams({
      client_id: config.oauth.github.clientId,
      redirect_uri: config.oauth.github.callbackUrl,
      scope: 'read:user user:email',
      state,
    });
    return `https://github.com/login/oauth/authorize?${params.toString()}`;
  }

  throw new AppError('Unsupported OAuth provider.', 400);
}

async function fetchGoogleProfile(code) {
  const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      code,
      client_id: config.oauth.google.clientId,
      client_secret: config.oauth.google.clientSecret,
      redirect_uri: config.oauth.google.callbackUrl,
      grant_type: 'authorization_code',
    }),
  });

  if (!tokenRes.ok) {
    throw new AppError('Failed to exchange Google authorization code.', 401);
  }
  const tokenData = await tokenRes.json();

  const userRes = await fetch('https://www.googleapis.com/oauth2/v3/userinfo', {
    headers: { Authorization: `Bearer ${tokenData.access_token}` },
  });
  if (!userRes.ok) {
    throw new AppError('Failed to fetch Google user profile.', 401);
  }
  const profile = await userRes.json();
  if (!profile.email || !profile.email_verified) {
    throw new AppError('Google account does not have a verified email address.', 401);
  }

  return {
    provider: 'google',
    subject: String(profile.sub),
    email: normalizeEmail(profile.email),
    fullName: sanitizeString(profile.name || profile.email.split('@')[0], 80) || 'Nexus User',
  };
}

async function fetchGitHubProfile(code) {
  const tokenRes = await fetch('https://github.com/login/oauth/access_token', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
    body: JSON.stringify({
      client_id: config.oauth.github.clientId,
      client_secret: config.oauth.github.clientSecret,
      code,
      redirect_uri: config.oauth.github.callbackUrl,
    }),
  });

  if (!tokenRes.ok) {
    throw new AppError('Failed to exchange GitHub authorization code.', 401);
  }
  const tokenData = await tokenRes.json();
  if (!tokenData.access_token) {
    throw new AppError('GitHub access token missing in response.', 401);
  }

  const headers = {
    Authorization: `Bearer ${tokenData.access_token}`,
    Accept: 'application/vnd.github+json',
    'User-Agent': 'NEXUS-AUTH',
  };

  const [userRes, emailsRes] = await Promise.all([
    fetch('https://api.github.com/user', { headers }),
    fetch('https://api.github.com/user/emails', { headers }),
  ]);

  if (!userRes.ok) {
    throw new AppError('Failed to fetch GitHub user profile.', 401);
  }
  const ghUser = await userRes.json();
  let primaryEmail = ghUser.email;

  if (emailsRes.ok) {
    const emails = await emailsRes.json();
    const verifiedPrimary = emails.find((e) => e.primary && e.verified) || emails.find((e) => e.verified);
    if (verifiedPrimary?.email) {
      primaryEmail = verifiedPrimary.email;
    }
  }

  if (!primaryEmail) {
    throw new AppError('GitHub account does not expose a verified email address.', 401);
  }

  return {
    provider: 'github',
    subject: String(ghUser.id),
    email: normalizeEmail(primaryEmail),
    fullName: sanitizeString(ghUser.name || ghUser.login || 'Nexus User', 80) || 'Nexus User',
  };
}

export async function completeOAuthLogin(provider, code, { ipAddress, userAgent }) {
  const profile =
    provider === 'google'
      ? await fetchGoogleProfile(code)
      : provider === 'github'
        ? await fetchGitHubProfile(code)
        : null;

  if (!profile) {
    throw new AppError('Unsupported OAuth provider.', 400);
  }

  const db = getDatabase(config.dbPath);
  const nowIso = new Date().toISOString();

  let userRow = db
    .prepare('SELECT * FROM users WHERE oauth_provider = ? AND oauth_subject = ? LIMIT 1')
    .get(profile.provider, profile.subject);

  if (!userRow) {
    userRow = db.prepare('SELECT * FROM users WHERE email = ? LIMIT 1').get(profile.email);
  }

  if (!userRow) {
    const userId = generateId();
    db.prepare(
      `INSERT INTO users
        (id, full_name, email, avatar_type, avatar_value, account_status, email_verified,
         oauth_provider, oauth_subject, last_login_at, last_login_ip, created_at, updated_at)
       VALUES (?, ?, ?, 'monogram', 'cyan', 'active', 1, ?, ?, ?, ?, ?, ?)`
    ).run(
      userId,
      profile.fullName,
      profile.email,
      profile.provider,
      profile.subject,
      nowIso,
      ipAddress,
      nowIso,
      nowIso
    );
    userRow = db.prepare('SELECT * FROM users WHERE id = ? LIMIT 1').get(userId);
    logActivity(db, {
      userId,
      eventType: `auth.oauth_${profile.provider}_registered`,
      category: 'account',
      description: `Account created via ${profile.provider} OAuth`,
      status: 'success',
      ipAddress,
      userAgent,
    });
    recordLoginDeviceCheck(db, {
      userId,
      ipAddress,
      userAgent,
      method: `oauth_${profile.provider}`,
      isFirstLogin: true,
    });
  } else {
    db.prepare(
      `UPDATE users
       SET email_verified = 1,
           oauth_provider = COALESCE(oauth_provider, ?),
           oauth_subject = COALESCE(oauth_subject, ?),
           last_login_at = ?,
           last_login_ip = ?,
           updated_at = ?
       WHERE id = ?`
    ).run(profile.provider, profile.subject, nowIso, ipAddress, nowIso, userRow.id);

    const deviceCheck = recordLoginDeviceCheck(db, {
      userId: userRow.id,
      ipAddress,
      userAgent,
      method: `oauth_${profile.provider}`,
    });

    logActivity(db, {
      userId: userRow.id,
      eventType: `auth.oauth_${profile.provider}_login`,
      category: 'auth',
      description: `Signed in via ${profile.provider} OAuth`,
      status: 'success',
      ipAddress,
      userAgent,
    });

    dispatchUserWebhooks(userRow.id, 'auth.login_success', {
      method: `oauth_${profile.provider}`,
      deviceLabel: deviceCheck.deviceLabel,
      ipAddress,
      isNewDevice: deviceCheck.isNewDevice,
    });
  }

  return createUserSession(db, {
    userId: userRow.id,
    rememberMe: true,
    ipAddress,
    userAgent,
  });
}
