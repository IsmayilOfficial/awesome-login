import { Router } from 'express';
import {
  forgotPassword,
  getCsrf,
  getProviders,
  login,
  logout,
  magicLinkRequest,
  magicLinkVerify,
  me,
  oauthCallback,
  passkeyLoginOptions,
  passkeyLoginVerify,
  register,
  resetPassword,
  startOAuth,
  verifyEmail,
  verifyTwoFactor,
} from '../controllers/authController.js';
import { requireAuth, requireScope, requireSessionAuth } from '../middleware/authMiddleware.js';
import { verifyCsrf } from '../middleware/csrfMiddleware.js';
import { createRateLimiter } from '../middleware/rateLimitMiddleware.js';

export function createAuthRouter({ rateLimitMax = 20 } = {}) {
  const router = Router();

  const authRateLimiter = createRateLimiter({
    windowMs: 15 * 60 * 1000,
    maxAttempts: rateLimitMax,
    keyPrefix: 'auth',
    message: 'Too many authentication attempts. Please wait 15 minutes and try again.',
  });

  const recoveryRateLimiter = createRateLimiter({
    windowMs: 15 * 60 * 1000,
    maxAttempts: Math.max(5, Math.floor(rateLimitMax / 2)),
    keyPrefix: 'recovery',
    message: 'Too many recovery requests. Please wait before trying again.',
  });

  router.get('/csrf', getCsrf);
  router.get('/providers', getProviders);

  router.post('/register', verifyCsrf, authRateLimiter, register);
  router.post('/login', verifyCsrf, authRateLimiter, login);
  router.post('/2fa/verify', verifyCsrf, authRateLimiter, verifyTwoFactor);
  router.post('/passkey/login/options', verifyCsrf, authRateLimiter, passkeyLoginOptions);
  router.post('/passkey/login/verify', verifyCsrf, authRateLimiter, passkeyLoginVerify);
  router.post('/logout', verifyCsrf, requireAuth, requireSessionAuth, logout);
  router.get('/me', requireAuth, requireScope('profile:read'), me);

  router.post('/forgot-password', verifyCsrf, recoveryRateLimiter, forgotPassword);
  router.post('/reset-password', verifyCsrf, recoveryRateLimiter, resetPassword);
  router.post('/verify-email', verifyCsrf, recoveryRateLimiter, verifyEmail);
  router.post('/magic-link/request', verifyCsrf, recoveryRateLimiter, magicLinkRequest);
  router.post('/magic-link/verify', verifyCsrf, authRateLimiter, magicLinkVerify);

  router.get('/oauth/:provider', startOAuth);
  router.get('/oauth/:provider/callback', oauthCallback);

  return router;
}
