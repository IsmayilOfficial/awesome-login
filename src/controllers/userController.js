import { config } from '../config/env.js';
import { getCookieOptions } from '../middleware/csrfMiddleware.js';
import {
  beginTwoFactorSetup,
  changeUserPassword,
  confirmTwoFactorSetup,
  deleteUserAccount,
  disableTwoFactorAuth,
  exportActivityCsv,
  exportUserAccountData,
  getUserOverview,
  listUserActivity,
  listUserSessions,
  resendVerificationEmail,
  revokeAllOtherSessions,
  revokeUserSession,
  updateUserProfile,
  updateUserSettings,
} from '../services/userService.js';
import {
  beginPasskeyRegistration,
  completePasskeyRegistration,
  deleteUserPasskey,
  listUserPasskeys,
  renameUserPasskey,
} from '../services/passkeyService.js';
import {
  AVAILABLE_TOKEN_SCOPES,
  createUserToken,
  deleteRevokedToken,
  listUserTokens,
  revokeUserToken,
} from '../services/tokenService.js';
import { extractClientIp } from '../utils/userAgent.js';

function getAppOrigin(req) {
  const proto = req.headers['x-forwarded-proto'] || req.protocol || 'http';
  const forwardedHost = req.headers['x-forwarded-host'];
  const host = typeof forwardedHost === 'string' && forwardedHost
    ? forwardedHost.split(',')[0].trim()
    : req.headers.host;
  return host ? `${proto}://${host}` : config.appUrl;
}

export function overview(req, res, next) {
  try {
    const data = getUserOverview(req.auth.user.id, req.auth.session?.id || null);
    res.status(200).json(data);
  } catch (err) {
    next(err);
  }
}

export function getProfile(req, res) {
  res.status(200).json({ user: req.auth.user });
}

export async function updateProfile(req, res, next) {
  try {
    const { fullName, email, avatarType, avatarValue } = req.body || {};
    const result = await updateUserProfile(req.auth.user.id, {
      fullName,
      email,
      avatarType,
      avatarValue,
      ipAddress: extractClientIp(req),
      userAgent: req.headers['user-agent'] || '',
      appOrigin: getAppOrigin(req),
    });
    res.status(200).json({
      ...result,
      message: result.emailVerificationRequested
        ? 'Profile updated. Please verify your new email address to complete the change.'
        : 'Profile updated successfully.',
    });
  } catch (err) {
    next(err);
  }
}

export async function resendVerification(req, res, next) {
  try {
    const result = await resendVerificationEmail(req.auth.user.id, {
      ipAddress: extractClientIp(req),
      userAgent: req.headers['user-agent'] || '',
      appOrigin: getAppOrigin(req),
    });
    res.status(200).json(result);
  } catch (err) {
    next(err);
  }
}

export function updateSettings(req, res, next) {
  try {
    const user = updateUserSettings(req.auth.user.id, req.body || {}, {
      ipAddress: extractClientIp(req),
      userAgent: req.headers['user-agent'] || '',
    });
    res.status(200).json({
      user,
      message: 'Preferences saved.',
    });
  } catch (err) {
    next(err);
  }
}

export async function updatePassword(req, res, next) {
  try {
    const { currentPassword, newPassword } = req.body || {};
    const user = await changeUserPassword(req.auth.user.id, req.auth.session.id, {
      currentPassword,
      newPassword,
      ipAddress: extractClientIp(req),
      userAgent: req.headers['user-agent'] || '',
    });
    res.status(200).json({
      user,
      message: 'Password updated. All other active sessions have been signed out.',
    });
  } catch (err) {
    next(err);
  }
}

export function getSessions(req, res, next) {
  try {
    const sessions = listUserSessions(req.auth.user.id, req.auth.session?.id || null);
    res.status(200).json({ sessions });
  } catch (err) {
    next(err);
  }
}

export function deleteSession(req, res, next) {
  try {
    const result = revokeUserSession(req.auth.user.id, req.params.id, req.auth.session?.id || null, {
      ipAddress: extractClientIp(req),
      userAgent: req.headers['user-agent'] || '',
    });
    if (result.revokedCurrentSession) {
      res.clearCookie(config.sessionCookieName, getCookieOptions(req, { httpOnly: true }));
    }
    res.status(200).json({
      ...result,
      message: 'Session terminated successfully.',
    });
  } catch (err) {
    next(err);
  }
}

export function deleteOtherSessions(req, res, next) {
  try {
    const result = revokeAllOtherSessions(req.auth.user.id, req.auth.session.id, {
      ipAddress: extractClientIp(req),
      userAgent: req.headers['user-agent'] || '',
    });
    res.status(200).json({
      ...result,
      message: `Signed out of ${result.revokedCount} other session(s).`,
    });
  } catch (err) {
    next(err);
  }
}

export function getActivity(req, res, next) {
  try {
    const category = typeof req.query.category === 'string' ? req.query.category : 'all';
    const search = typeof req.query.search === 'string' ? req.query.search : '';
    const limit = req.query.limit;
    const activity = listUserActivity(req.auth.user.id, { category, search, limit });
    res.status(200).json({ activity, total: activity.length });
  } catch (err) {
    next(err);
  }
}

export function exportActivity(req, res, next) {
  try {
    const category = typeof req.query.category === 'string' ? req.query.category : 'all';
    const search = typeof req.query.search === 'string' ? req.query.search : '';
    const csv = exportActivityCsv(req.auth.user.id, { category, search });
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="nexus-auth-activity.csv"');
    res.status(200).send(csv);
  } catch (err) {
    next(err);
  }
}

export function exportAccountData(req, res, next) {
  try {
    const payload = exportUserAccountData(req.auth.user.id, req.auth.session?.id || null);
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="nexus-auth-account-data.json"');
    res.status(200).send(JSON.stringify(payload, null, 2));
  } catch (err) {
    next(err);
  }
}

export async function deleteAccount(req, res, next) {
  try {
    const { currentPassword, confirmEmail } = req.body || {};
    await deleteUserAccount(req.auth.user.id, {
      currentPassword,
      confirmEmail,
    });
    res.clearCookie(config.sessionCookieName, getCookieOptions(req, { httpOnly: true }));
    res.status(200).json({
      deleted: true,
      message: 'Your account and associated data have been permanently deleted.',
    });
  } catch (err) {
    next(err);
  }
}

export async function setupTwoFactor(req, res, next) {
  try {
    const setupData = await beginTwoFactorSetup(req.auth.user.id);
    res.status(200).json(setupData);
  } catch (err) {
    next(err);
  }
}

export function enableTwoFactor(req, res, next) {
  try {
    const { code } = req.body || {};
    const result = confirmTwoFactorSetup(req.auth.user.id, code, {
      ipAddress: extractClientIp(req),
      userAgent: req.headers['user-agent'] || '',
    });
    res.status(200).json({
      ...result,
      message: 'Two-factor authentication enabled.',
    });
  } catch (err) {
    next(err);
  }
}

export async function disableTwoFactor(req, res, next) {
  try {
    const { currentPassword, code } = req.body || {};
    const user = await disableTwoFactorAuth(req.auth.user.id, {
      currentPassword,
      code,
      ipAddress: extractClientIp(req),
      userAgent: req.headers['user-agent'] || '',
    });
    res.status(200).json({
      user,
      message: 'Two-factor authentication disabled.',
    });
  } catch (err) {
    next(err);
  }
}

export function getPasskeys(req, res, next) {
  try {
    const passkeys = listUserPasskeys(req.auth.user.id);
    res.status(200).json({ passkeys });
  } catch (err) {
    next(err);
  }
}

export async function startPasskeyRegistration(req, res, next) {
  try {
    const { name } = req.body || {};
    const result = await beginPasskeyRegistration(req.auth.user.id, {
      name,
      appOrigin: getAppOrigin(req),
    });
    res.status(200).json(result);
  } catch (err) {
    next(err);
  }
}

export async function verifyPasskeyRegistration(req, res, next) {
  try {
    const { challengeToken, response, name } = req.body || {};
    const passkey = await completePasskeyRegistration(req.auth.user.id, {
      challengeToken,
      response,
      name,
      ipAddress: extractClientIp(req),
      userAgent: req.headers['user-agent'] || '',
    });
    res.status(201).json({
      passkey,
      message: `Passkey "${passkey.name}" registered successfully.`,
    });
  } catch (err) {
    next(err);
  }
}

export function updatePasskey(req, res, next) {
  try {
    const { name } = req.body || {};
    const passkey = renameUserPasskey(req.auth.user.id, req.params.id, name, {
      ipAddress: extractClientIp(req),
      userAgent: req.headers['user-agent'] || '',
    });
    res.status(200).json({
      passkey,
      message: 'Passkey renamed.',
    });
  } catch (err) {
    next(err);
  }
}

export function removePasskey(req, res, next) {
  try {
    const result = deleteUserPasskey(req.auth.user.id, req.params.id, {
      ipAddress: extractClientIp(req),
      userAgent: req.headers['user-agent'] || '',
    });
    res.status(200).json({
      ...result,
      message: 'Passkey removed.',
    });
  } catch (err) {
    next(err);
  }
}

export function getTokens(req, res, next) {
  try {
    const tokens = listUserTokens(req.auth.user.id);
    res.status(200).json({
      tokens,
      availableScopes: AVAILABLE_TOKEN_SCOPES,
    });
  } catch (err) {
    next(err);
  }
}

export function createToken(req, res, next) {
  try {
    const { name, scopes, expiresInDays } = req.body || {};
    const result = createUserToken(req.auth.user.id, {
      name,
      scopes,
      expiresInDays,
      ipAddress: extractClientIp(req),
      userAgent: req.headers['user-agent'] || '',
    });
    res.status(201).json({
      ...result,
      message: `API token "${result.token.name}" created. Copy it now — it will not be shown again.`,
    });
  } catch (err) {
    next(err);
  }
}

export function revokeToken(req, res, next) {
  try {
    const token = revokeUserToken(req.auth.user.id, req.params.id, {
      ipAddress: extractClientIp(req),
      userAgent: req.headers['user-agent'] || '',
    });
    res.status(200).json({
      token,
      message: `API token "${token.name}" revoked.`,
    });
  } catch (err) {
    next(err);
  }
}

export function removeToken(req, res, next) {
  try {
    const result = deleteRevokedToken(req.auth.user.id, req.params.id, {
      ipAddress: extractClientIp(req),
      userAgent: req.headers['user-agent'] || '',
    });
    res.status(200).json({
      ...result,
      message: 'API token record deleted.',
    });
  } catch (err) {
    next(err);
  }
}
