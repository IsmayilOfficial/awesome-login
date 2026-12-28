import { Router } from 'express';
import {
  createToken,
  createWebhook,
  deleteAccount,
  deleteOtherSessions,
  deleteSession,
  disableTwoFactor,
  enableTwoFactor,
  exportAccountData,
  exportActivity,
  getActivity,
  getAlerts,
  getPasskeys,
  getProfile,
  getSessions,
  getTokens,
  getTokenTelemetryHandler,
  getTrustedDevices,
  getWebhookDeliveries,
  getWebhooks,
  overview,
  patchToken,
  patchWebhook,
  readAlert,
  readAllAlerts,
  regenerateTwoFactorBackupCodes,
  removeAlert,
  removePasskey,
  removeToken,
  removeWebhook,
  resendVerification,
  revokeToken,
  rotateToken,
  rotateUserWebhookSecret,
  setupTwoFactor,
  startPasskeyRegistration,
  stepUpPasskeyOptions,
  stepUpPasskeyVerify,
  stepUpVerify,
  testWebhook,
  trustSession,
  untrustDevice,
  updatePasskey,
  updatePassword,
  updateProfile,
  updateSettings,
  verifyPasskeyRegistration,
} from '../controllers/userController.js';
import {
  requireAuth,
  requireFreshStepUp,
  requireScope,
  requireSessionAuth,
} from '../middleware/authMiddleware.js';
import { verifyCsrf } from '../middleware/csrfMiddleware.js';

export function createUserRouter() {
  const router = Router();

  router.use(requireAuth);

  // Scoped endpoints (session OR matching Bearer API token scope)
  router.get('/overview', requireScope('profile:read'), overview);
  router.get('/profile', requireScope('profile:read'), getProfile);
  router.get('/sessions', requireScope('sessions:read'), getSessions);
  router.delete('/sessions/:id', verifyCsrf, requireScope('sessions:revoke'), deleteSession);
  router.get('/activity', requireScope('activity:read'), getActivity);
  router.get('/activity/export', requireScope('activity:read'), exportActivity);
  router.get('/export', requireScope('account:export'), exportAccountData);
  router.get('/passkeys', requireScope('passkeys:read'), getPasskeys);
  router.get('/devices', requireScope('sessions:read'), getTrustedDevices);
  router.get('/alerts', requireScope('activity:read'), getAlerts);

  // Interactive session step-up identity verification
  router.post('/step-up', requireSessionAuth, verifyCsrf, stepUpVerify);
  router.post('/step-up/passkey/options', requireSessionAuth, verifyCsrf, stepUpPasskeyOptions);
  router.post('/step-up/passkey/verify', requireSessionAuth, verifyCsrf, stepUpPasskeyVerify);

  // Profile & notification settings
  router.put('/profile', requireSessionAuth, verifyCsrf, updateProfile);
  router.post('/email/resend-verification', requireSessionAuth, verifyCsrf, resendVerification);
  router.put('/settings', requireSessionAuth, verifyCsrf, updateSettings);

  // Sensitive security mutations guarded by fresh step-up verification
  router.put('/password', requireSessionAuth, verifyCsrf, requireFreshStepUp, updatePassword);
  router.delete('/sessions', requireSessionAuth, verifyCsrf, deleteOtherSessions);
  router.delete('/account', requireSessionAuth, verifyCsrf, requireFreshStepUp, deleteAccount);

  router.post('/2fa/setup', requireSessionAuth, verifyCsrf, requireFreshStepUp, setupTwoFactor);
  router.post('/2fa/enable', requireSessionAuth, verifyCsrf, requireFreshStepUp, enableTwoFactor);
  router.post('/2fa/disable', requireSessionAuth, verifyCsrf, requireFreshStepUp, disableTwoFactor);
  router.post(
    '/2fa/backup-codes/regenerate',
    requireSessionAuth,
    verifyCsrf,
    requireFreshStepUp,
    regenerateTwoFactorBackupCodes
  );

  router.post(
    '/passkeys/register/options',
    requireSessionAuth,
    verifyCsrf,
    requireFreshStepUp,
    startPasskeyRegistration
  );
  router.post(
    '/passkeys/register/verify',
    requireSessionAuth,
    verifyCsrf,
    requireFreshStepUp,
    verifyPasskeyRegistration
  );
  router.patch('/passkeys/:id', requireSessionAuth, verifyCsrf, updatePasskey);
  router.delete('/passkeys/:id', requireSessionAuth, verifyCsrf, requireFreshStepUp, removePasskey);

  // API tokens & one-click rotation
  router.get('/tokens', requireSessionAuth, getTokens);
  router.get('/tokens/:id/telemetry', requireSessionAuth, getTokenTelemetryHandler);
  router.post('/tokens', requireSessionAuth, verifyCsrf, requireFreshStepUp, createToken);
  router.patch('/tokens/:id', requireSessionAuth, verifyCsrf, patchToken);
  router.post('/tokens/:id/rotate', requireSessionAuth, verifyCsrf, requireFreshStepUp, rotateToken);
  router.post('/tokens/:id/revoke', requireSessionAuth, verifyCsrf, revokeToken);
  router.delete('/tokens/:id', requireSessionAuth, verifyCsrf, removeToken);

  // Trusted devices & security alerts
  router.post('/devices/trust-session/:sessionId', requireSessionAuth, verifyCsrf, trustSession);
  router.delete('/devices/:id', requireSessionAuth, verifyCsrf, untrustDevice);
  router.post('/alerts/read-all', requireSessionAuth, verifyCsrf, readAllAlerts);
  router.post('/alerts/:id/read', requireSessionAuth, verifyCsrf, readAlert);
  router.delete('/alerts/:id', requireSessionAuth, verifyCsrf, removeAlert);

  // Signed security webhooks
  router.get('/webhooks', requireSessionAuth, getWebhooks);
  router.post('/webhooks', requireSessionAuth, verifyCsrf, requireFreshStepUp, createWebhook);
  router.patch('/webhooks/:id', requireSessionAuth, verifyCsrf, patchWebhook);
  router.post(
    '/webhooks/:id/rotate-secret',
    requireSessionAuth,
    verifyCsrf,
    requireFreshStepUp,
    rotateUserWebhookSecret
  );
  router.post('/webhooks/:id/test', requireSessionAuth, verifyCsrf, testWebhook);
  router.get('/webhooks/:id/deliveries', requireSessionAuth, getWebhookDeliveries);
  router.delete('/webhooks/:id', requireSessionAuth, verifyCsrf, requireFreshStepUp, removeWebhook);

  return router;
}
