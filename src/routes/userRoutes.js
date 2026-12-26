import { Router } from 'express';
import {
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
  overview,
  removePasskey,
  resendVerification,
  setupTwoFactor,
  startPasskeyRegistration,
  updatePasskey,
  updatePassword,
  updateProfile,
  updateSettings,
  verifyPasskeyRegistration,
} from '../controllers/userController.js';
import { requireAuth } from '../middleware/authMiddleware.js';
import { verifyCsrf } from '../middleware/csrfMiddleware.js';

export function createUserRouter() {
  const router = Router();

  router.use(requireAuth);

  router.get('/overview', overview);
  router.get('/profile', getProfile);
  router.put('/profile', verifyCsrf, updateProfile);
  router.post('/email/resend-verification', verifyCsrf, resendVerification);
  router.put('/settings', verifyCsrf, updateSettings);
  router.put('/password', verifyCsrf, updatePassword);

  router.get('/sessions', getSessions);
  router.delete('/sessions/:id', verifyCsrf, deleteSession);
  router.delete('/sessions', verifyCsrf, deleteOtherSessions);

  router.get('/activity', getActivity);
  router.get('/activity/export', exportActivity);

  router.get('/export', exportAccountData);
  router.delete('/account', verifyCsrf, deleteAccount);

  router.post('/2fa/setup', verifyCsrf, setupTwoFactor);
  router.post('/2fa/enable', verifyCsrf, enableTwoFactor);
  router.post('/2fa/disable', verifyCsrf, disableTwoFactor);

  router.get('/passkeys', getPasskeys);
  router.post('/passkeys/register/options', verifyCsrf, startPasskeyRegistration);
  router.post('/passkeys/register/verify', verifyCsrf, verifyPasskeyRegistration);
  router.patch('/passkeys/:id', verifyCsrf, updatePasskey);
  router.delete('/passkeys/:id', verifyCsrf, removePasskey);

  return router;
}
