import { Router } from 'express';
import {
  deleteOtherSessions,
  deleteSession,
  disableTwoFactor,
  enableTwoFactor,
  getActivity,
  getProfile,
  getSessions,
  overview,
  resendVerification,
  setupTwoFactor,
  updatePassword,
  updateProfile,
  updateSettings,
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

  router.post('/2fa/setup', verifyCsrf, setupTwoFactor);
  router.post('/2fa/enable', verifyCsrf, enableTwoFactor);
  router.post('/2fa/disable', verifyCsrf, disableTwoFactor);

  return router;
}
