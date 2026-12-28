import { config } from '../config/env.js';
import { getCookieOptions, issueCsrfToken } from '../middleware/csrfMiddleware.js';
import { AppError } from '../middleware/errorMiddleware.js';
import {
  loginUser,
  logoutSession,
  registerUser,
  requestMagicLinkLogin,
  requestPasswordReset,
  resetPasswordWithToken,
  verifyEmailWithToken,
  verifyMagicLinkLogin,
  verifyTwoFactorLogin,
} from '../services/authService.js';
import {
  buildOAuthAuthorizationUrl,
  completeOAuthLogin,
  getConfiguredProviders,
} from '../services/oauthService.js';
import {
  beginPasskeyAuthentication,
  completePasskeyAuthentication,
} from '../services/passkeyService.js';
import { constantTimeEqual, generateOpaqueToken } from '../utils/crypto.js';
import { extractClientIp } from '../utils/userAgent.js';

function getAppOrigin(req) {
  const proto = req.headers['x-forwarded-proto'] || req.protocol || 'http';
  const forwardedHost = req.headers['x-forwarded-host'];
  const host = typeof forwardedHost === 'string' && forwardedHost
    ? forwardedHost.split(',')[0].trim()
    : req.headers.host;
  return host ? `${proto}://${host}` : config.appUrl;
}

function setSessionCookie(req, res, session) {
  res.cookie(
    config.sessionCookieName,
    session.rawToken,
    getCookieOptions(req, { httpOnly: true, maxAgeMs: session.ttlMs })
  );
}

export function getCsrf(req, res) {
  const csrfToken = issueCsrfToken(req, res);
  res.json({ csrfToken });
}

export function getProviders(_req, res) {
  const providers = getConfiguredProviders();
  res.json({
    ...providers,
    smtpConfigured: config.smtp.isConfigured,
  });
}

export async function register(req, res, next) {
  try {
    const { fullName, email, password, acceptTerms } = req.body || {};
    const result = await registerUser({
      fullName,
      email,
      password,
      acceptTerms,
      ipAddress: extractClientIp(req),
      userAgent: req.headers['user-agent'] || '',
      appOrigin: getAppOrigin(req),
    });

    setSessionCookie(req, res, result.session);
    const csrfToken = issueCsrfToken(req, res);

    res.status(201).json({
      user: result.user,
      csrfToken,
      message: 'Account created successfully.',
    });
  } catch (err) {
    next(err);
  }
}

export async function login(req, res, next) {
  try {
    const { email, password, rememberMe } = req.body || {};
    const result = await loginUser({
      email,
      password,
      rememberMe: Boolean(rememberMe),
      ipAddress: extractClientIp(req),
      userAgent: req.headers['user-agent'] || '',
    });

    if (result.requiresTwoFactor) {
      return res.status(200).json({
        requiresTwoFactor: true,
        challengeToken: result.challengeToken,
        message: 'Two-factor authentication code required.',
      });
    }

    setSessionCookie(req, res, result.session);
    const csrfToken = issueCsrfToken(req, res);

    return res.status(200).json({
      requiresTwoFactor: false,
      user: result.user,
      csrfToken,
      message: 'Signed in successfully.',
    });
  } catch (err) {
    next(err);
  }
}

export async function verifyTwoFactor(req, res, next) {
  try {
    const { challengeToken, code } = req.body || {};
    const result = verifyTwoFactorLogin({
      challengeToken,
      code,
      ipAddress: extractClientIp(req),
      userAgent: req.headers['user-agent'] || '',
    });

    setSessionCookie(req, res, result.session);
    const csrfToken = issueCsrfToken(req, res);

    res.status(200).json({
      user: result.user,
      csrfToken,
      usedBackupCode: result.usedBackupCode,
      message: 'Two-factor verification successful.',
    });
  } catch (err) {
    next(err);
  }
}

export async function passkeyLoginOptions(req, res, next) {
  try {
    const { email, rememberMe } = req.body || {};
    const result = await beginPasskeyAuthentication({
      email,
      rememberMe: Boolean(rememberMe),
      appOrigin: getAppOrigin(req),
    });
    res.status(200).json(result);
  } catch (err) {
    next(err);
  }
}

export async function passkeyLoginVerify(req, res, next) {
  try {
    const { challengeToken, response } = req.body || {};
    const result = await completePasskeyAuthentication({
      challengeToken,
      response,
      ipAddress: extractClientIp(req),
      userAgent: req.headers['user-agent'] || '',
    });

    setSessionCookie(req, res, result.session);
    const csrfToken = issueCsrfToken(req, res);

    res.status(200).json({
      user: result.user,
      csrfToken,
      userVerified: result.userVerified,
      passkeyName: result.passkeyName,
      message: result.userVerified
        ? 'Signed in with biometric passkey.'
        : 'Signed in with passkey.',
    });
  } catch (err) {
    next(err);
  }
}

export function logout(req, res) {
  logoutSession({
    sessionId: req.auth.session.id,
    userId: req.auth.user.id,
    ipAddress: extractClientIp(req),
    userAgent: req.headers['user-agent'] || '',
  });

  res.clearCookie(config.sessionCookieName, getCookieOptions(req, { httpOnly: true }));
  res.status(200).json({ message: 'Signed out successfully.' });
}

export function me(req, res) {
  if (req.auth.authMethod === 'api_token') {
    return res.status(200).json({
      user: req.auth.user,
      authMethod: 'api_token',
      token: req.auth.token,
    });
  }
  const csrfToken = issueCsrfToken(req, res);
  return res.status(200).json({
    user: req.auth.user,
    session: req.auth.session,
    authMethod: 'session',
    csrfToken,
  });
}

export async function forgotPassword(req, res, next) {
  try {
    const { email } = req.body || {};
    const result = await requestPasswordReset({
      email,
      ipAddress: extractClientIp(req),
      userAgent: req.headers['user-agent'] || '',
      appOrigin: getAppOrigin(req),
    });
    res.status(200).json(result);
  } catch (err) {
    next(err);
  }
}

export async function resetPassword(req, res, next) {
  try {
    const { token, newPassword } = req.body || {};
    const result = await resetPasswordWithToken({
      token,
      newPassword,
      ipAddress: extractClientIp(req),
      userAgent: req.headers['user-agent'] || '',
    });
    res.clearCookie(config.sessionCookieName, getCookieOptions(req, { httpOnly: true }));
    res.status(200).json(result);
  } catch (err) {
    next(err);
  }
}

export function verifyEmail(req, res, next) {
  try {
    const { token } = req.body || {};
    const result = verifyEmailWithToken({
      token,
      ipAddress: extractClientIp(req),
      userAgent: req.headers['user-agent'] || '',
    });
    res.status(200).json(result);
  } catch (err) {
    next(err);
  }
}

export function startOAuth(req, res, next) {
  try {
    const provider = String(req.params.provider || '').toLowerCase();
    const state = generateOpaqueToken(24);
    const authUrl = buildOAuthAuthorizationUrl(provider, state);
    res.cookie(
      'nexus_oauth_state',
      state,
      getCookieOptions(req, { httpOnly: true, maxAgeMs: 10 * 60 * 1000 })
    );
    res.redirect(authUrl);
  } catch (err) {
    next(err);
  }
}

export async function oauthCallback(req, res) {
  try {
    const provider = String(req.params.provider || '').toLowerCase();
    const { code, state } = req.query || {};
    const expectedState = req.cookies?.nexus_oauth_state;
    res.clearCookie('nexus_oauth_state', getCookieOptions(req, { httpOnly: true }));

    if (
      typeof code !== 'string' ||
      typeof state !== 'string' ||
      typeof expectedState !== 'string' ||
      !constantTimeEqual(state, expectedState)
    ) {
      throw new AppError('Invalid OAuth state. Please try signing in again.', 400);
    }

    const session = await completeOAuthLogin(provider, code, {
      ipAddress: extractClientIp(req),
      userAgent: req.headers['user-agent'] || '',
    });

    setSessionCookie(req, res, session);
    res.redirect('/dashboard');
  } catch (err) {
    const message = err?.message || 'OAuth authentication failed.';
    res.redirect(`/login?oauth_error=${encodeURIComponent(message)}`);
  }
}

export async function magicLinkRequest(req, res, next) {
  try {
    const { email } = req.body || {};
    const result = await requestMagicLinkLogin({
      email,
      ipAddress: extractClientIp(req),
      userAgent: req.headers['user-agent'] || '',
      appOrigin: getAppOrigin(req),
    });
    res.status(200).json(result);
  } catch (err) {
    next(err);
  }
}

export async function magicLinkVerify(req, res, next) {
  try {
    const { token, rememberMe } = req.body || {};
    const result = verifyMagicLinkLogin({
      token,
      rememberMe: Boolean(rememberMe),
      ipAddress: extractClientIp(req),
      userAgent: req.headers['user-agent'] || '',
    });

    if (result.requiresTwoFactor) {
      return res.status(200).json({
        requiresTwoFactor: true,
        challengeToken: result.challengeToken,
        message: 'Two-factor authentication code required.',
      });
    }

    setSessionCookie(req, res, result.session);
    const csrfToken = issueCsrfToken(req, res);

    return res.status(200).json({
      requiresTwoFactor: false,
      user: result.user,
      csrfToken,
      message: 'Signed in with email magic link.',
    });
  } catch (err) {
    next(err);
  }
}

