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
  regenerateBackupCodes,
  resendVerificationEmail,
  revokeAllOtherSessions,
  revokeUserSession,
  updateUserProfile,
  updateUserSettings,
  verifyStepUpIdentity,
} from '../services/userService.js';
import {
  beginPasskeyRegistration,
  beginPasskeyStepUp,
  completePasskeyRegistration,
  completePasskeyStepUp,
  deleteUserPasskey,
  listUserPasskeys,
  renameUserPasskey,
} from '../services/passkeyService.js';
import {
  AVAILABLE_TOKEN_SCOPES,
  createUserToken,
  deleteRevokedToken,
  getTokenTelemetry,
  listUserTokens,
  revokeUserToken,
  rotateUserToken,
  updateUserToken,
} from '../services/tokenService.js';
import {
  dismissAlert,
  listSecurityAlerts,
  listTrustedDevices,
  markAlertRead,
  markAllAlertsRead,
  removeTrustedDevice,
  trustSessionDevice,
} from '../services/securityIntelService.js';
import {
  AVAILABLE_WEBHOOK_EVENTS,
  createUserWebhook,
  deleteUserWebhook,
  listUserWebhooks,
  listWebhookDeliveries,
  rotateWebhookSecret,
  sendTestWebhookDelivery,
  updateUserWebhook,
} from '../services/webhookService.js';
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

export function rotateToken(req, res, next) {
  try {
    const result = rotateUserToken(req.auth.user.id, req.params.id, {
      ipAddress: extractClientIp(req),
      userAgent: req.headers['user-agent'] || '',
    });
    res.status(201).json({
      ...result,
      message: `API token "${result.token.name}" rotated. Copy the new token now — the previous token has been revoked.`,
    });
  } catch (err) {
    next(err);
  }
}

export function patchToken(req, res, next) {
  try {
    const { name, allowedIps, rateLimitPerMin } = req.body || {};
    const token = updateUserToken(
      req.auth.user.id,
      req.params.id,
      { name, allowedIps, rateLimitPerMin },
      { ipAddress: extractClientIp(req), userAgent: req.headers['user-agent'] || '' }
    );
    res.status(200).json({
      token,
      message: `API token "${token.name}" updated.`,
    });
  } catch (err) {
    next(err);
  }
}

export function getTokenTelemetryHandler(req, res, next) {
  try {
    const telemetry = getTokenTelemetry(req.auth.user.id, req.params.id);
    res.status(200).json(telemetry);
  } catch (err) {
    next(err);
  }
}

export async function stepUpVerify(req, res, next) {
  try {
    const { password, totpCode } = req.body || {};
    const result = await verifyStepUpIdentity(req.auth.user.id, req.auth.session.id, {
      password,
      totpCode,
      ipAddress: extractClientIp(req),
      userAgent: req.headers['user-agent'] || '',
    });
    res.status(200).json({
      ...result,
      stepUpFresh: true,
      message: 'Identity verified for sensitive actions (valid for 10 minutes).',
    });
  } catch (err) {
    next(err);
  }
}

export async function stepUpPasskeyOptions(req, res, next) {
  try {
    const result = await beginPasskeyStepUp(req.auth.user.id, {
      appOrigin: getAppOrigin(req),
    });
    res.status(200).json(result);
  } catch (err) {
    next(err);
  }
}

export async function stepUpPasskeyVerify(req, res, next) {
  try {
    const { challengeToken, response } = req.body || {};
    const result = await completePasskeyStepUp(req.auth.user.id, req.auth.session.id, {
      challengeToken,
      response,
      ipAddress: extractClientIp(req),
      userAgent: req.headers['user-agent'] || '',
    });
    res.status(200).json({
      ...result,
      stepUpFresh: true,
      message: 'Identity verified with passkey (valid for 10 minutes).',
    });
  } catch (err) {
    next(err);
  }
}

export function regenerateTwoFactorBackupCodes(req, res, next) {
  try {
    const result = regenerateBackupCodes(req.auth.user.id, {
      ipAddress: extractClientIp(req),
      userAgent: req.headers['user-agent'] || '',
    });
    res.status(200).json({
      ...result,
      message: 'Generated 8 fresh recovery codes. Previous unused codes are now invalid.',
    });
  } catch (err) {
    next(err);
  }
}

export function getTrustedDevices(req, res, next) {
  try {
    const devices = listTrustedDevices(req.auth.user.id);
    res.status(200).json({ devices });
  } catch (err) {
    next(err);
  }
}

export function trustSession(req, res, next) {
  try {
    const device = trustSessionDevice(req.auth.user.id, req.params.sessionId, {
      ipAddress: extractClientIp(req),
      userAgent: req.headers['user-agent'] || '',
    });
    res.status(200).json({
      device,
      message: `"${device.deviceLabel}" marked as a trusted device.`,
    });
  } catch (err) {
    next(err);
  }
}

export function untrustDevice(req, res, next) {
  try {
    const result = removeTrustedDevice(req.auth.user.id, req.params.id, {
      ipAddress: extractClientIp(req),
      userAgent: req.headers['user-agent'] || '',
    });
    res.status(200).json({
      ...result,
      message: 'Device removed from trusted list.',
    });
  } catch (err) {
    next(err);
  }
}

export function getAlerts(req, res, next) {
  try {
    const unreadOnly = req.query.unreadOnly === 'true';
    const alerts = listSecurityAlerts(req.auth.user.id, { unreadOnly, limit: req.query.limit });
    res.status(200).json({
      alerts,
      unreadCount: alerts.filter((a) => a.isUnread).length,
    });
  } catch (err) {
    next(err);
  }
}

export function readAlert(req, res, next) {
  try {
    const alert = markAlertRead(req.auth.user.id, req.params.id);
    res.status(200).json({ alert });
  } catch (err) {
    next(err);
  }
}

export function readAllAlerts(req, res, next) {
  try {
    const result = markAllAlertsRead(req.auth.user.id);
    res.status(200).json({
      ...result,
      message: 'All security alerts marked as read.',
    });
  } catch (err) {
    next(err);
  }
}

export function removeAlert(req, res, next) {
  try {
    const result = dismissAlert(req.auth.user.id, req.params.id);
    res.status(200).json({
      ...result,
      message: 'Alert dismissed.',
    });
  } catch (err) {
    next(err);
  }
}

export function getWebhooks(req, res, next) {
  try {
    const webhooks = listUserWebhooks(req.auth.user.id);
    res.status(200).json({
      webhooks,
      availableEvents: AVAILABLE_WEBHOOK_EVENTS,
    });
  } catch (err) {
    next(err);
  }
}

export function createWebhook(req, res, next) {
  try {
    const { name, url, events } = req.body || {};
    const result = createUserWebhook(req.auth.user.id, {
      name,
      url,
      events,
      ipAddress: extractClientIp(req),
      userAgent: req.headers['user-agent'] || '',
    });
    res.status(201).json({
      ...result,
      message: `Webhook "${result.webhook.name}" created. Store the signing secret securely.`,
    });
  } catch (err) {
    next(err);
  }
}

export function patchWebhook(req, res, next) {
  try {
    const { name, url, events, active } = req.body || {};
    const webhook = updateUserWebhook(
      req.auth.user.id,
      req.params.id,
      { name, url, events, active },
      { ipAddress: extractClientIp(req), userAgent: req.headers['user-agent'] || '' }
    );
    res.status(200).json({
      webhook,
      message: `Webhook "${webhook.name}" updated.`,
    });
  } catch (err) {
    next(err);
  }
}

export function rotateUserWebhookSecret(req, res, next) {
  try {
    const result = rotateWebhookSecret(req.auth.user.id, req.params.id, {
      ipAddress: extractClientIp(req),
      userAgent: req.headers['user-agent'] || '',
    });
    res.status(200).json({
      ...result,
      message: `Signing secret rotated for "${result.webhook.name}".`,
    });
  } catch (err) {
    next(err);
  }
}

export async function testWebhook(req, res, next) {
  try {
    const delivery = await sendTestWebhookDelivery(req.auth.user.id, req.params.id, {
      ipAddress: extractClientIp(req),
      userAgent: req.headers['user-agent'] || '',
    });
    res.status(200).json({
      delivery,
      message: delivery.success
        ? `Test delivery succeeded (HTTP ${delivery.statusCode}).`
        : delivery.errorMessage || 'Test delivery failed.',
    });
  } catch (err) {
    next(err);
  }
}

export function getWebhookDeliveries(req, res, next) {
  try {
    const deliveries = listWebhookDeliveries(req.auth.user.id, req.params.id, req.query.limit);
    res.status(200).json({ deliveries });
  } catch (err) {
    next(err);
  }
}

export function removeWebhook(req, res, next) {
  try {
    const result = deleteUserWebhook(req.auth.user.id, req.params.id, {
      ipAddress: extractClientIp(req),
      userAgent: req.headers['user-agent'] || '',
    });
    res.status(200).json({
      ...result,
      message: 'Webhook deleted.',
    });
  } catch (err) {
    next(err);
  }
}
