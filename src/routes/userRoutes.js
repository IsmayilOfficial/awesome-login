import { Router } from 'express';
import {
  createToken,
  deleteAccount,
  deleteOtherSessions,
  deleteSession,
  disableTwoFactor,
  enableTwoFactor,
  exportAccountData,
  exportActivity,
  getActivity,
  getPasskeys,
  getProfile,
  getSessions,
  getTokens,
  overview,
  removePasskey,
  removeToken,
  resendVerification,
  revokeToken,
  setupTwoFactor,
  startPasskeyRegistration,
  updatePasskey,
  updatePassword,
  updateProfile,
  updateSettings,
  verifyPasskeyRegistration,
} from '../controllers/userController.js';
import { requireAuth, requireScope, requireSessionAuth } from '../middleware/authMiddleware.js';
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

  // Session-only sensitive mutations & credential management
  router.put('/profile', requireSessionAuth, verifyCsrf, updateProfile);
  router.post('/email/resend-verification', requireSessionAuth, verifyCsrf, resendVerification);
  router.put('/settings', requireSessionAuth, verifyCsrf, updateSettings);
  router.put('/password', requireSessionAuth, verifyCsrf, updatePassword);
  router.delete('/sessions', requireSessionAuth, verifyCsrf, deleteOtherSessions);
  router.delete('/account', requireSessionAuth, verifyCsrf, deleteAccount);

  router.post('/2fa/setup', requireSessionAuth, verifyCsrf, setupTwoFactor);
  router.post('/2fa/enable', requireSessionAuth, verifyCsrf, enableTwoFactor);
  router.post('/2fa/disable', requireSessionAuth, verifyCsrf, disableTwoFactor);

  router.post('/passkeys/register/options', requireSessionAuth, verifyCsrf, startPasskeyRegistration);
  router.post('/passkeys/register/verify', requireSessionAuth, verifyCsrf, verifyPasskeyRegistration);
  router.patch('/passkeys/:id', requireSessionAuth, verifyCsrf, updatePasskey);
  router.delete('/passkeys/:id', requireSessionAuth, verifyCsrf, removePasskey);

  router.get('/tokens', requireSessionAuth, getTokens);
  router.post('/tokens', requireSessionAuth, verifyCsrf, createToken);
  router.post('/tokens/:id/revoke', requireSessionAuth, verifyCsrf, revokeToken);
  router.delete('/tokens/:id', requireSessionAuth, verifyCsrf, removeToken);

  return router;
}
