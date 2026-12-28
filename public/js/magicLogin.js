import { apiRequest } from './api.js';
import {
  clearEl,
  createAlertBanner,
  el,
  setButtonLoading,
  showToast,
  svgIcon,
} from './ui.js';

export function buildMagicLoginCard(actions) {
  const alertSlot = el('div');
  const params = new URLSearchParams(window.location.search);
  const initialToken = params.get('token') || '';

  const tokenInput = el('input', {
    id: 'magic-token',
    type: 'text',
    className: 'form-input mono',
    placeholder: 'Paste your single-use sign-in token',
    value: initialToken,
    required: true,
  });

  const submitBtn = el('button', {
    type: 'submit',
    className: 'btn btn-primary btn-block',
    text: 'Sign in with magic link',
  });

  let twoFactorChallenge = null;
  const cardBody = el('div');

  function showTokenForm() {
    clearEl(cardBody);
    twoFactorChallenge = null;

    const form = el('form', { className: 'form-stack', novalidate: true }, [
      el('div', { className: 'form-field' }, [
        el('label', { className: 'form-label', for: 'magic-token', text: 'Sign-in token' }),
        tokenInput,
      ]),
      submitBtn,
    ]);

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      clearEl(alertSlot);
      const tokenVal = tokenInput.value.trim();
      if (!tokenVal || tokenVal.length < 16) {
        alertSlot.appendChild(createAlertBanner('error', 'Enter a valid sign-in link token.'));
        return;
      }

      setButtonLoading(submitBtn, true, 'Signing in...', 'Sign in with magic link');
      try {
        const result = await apiRequest('/api/auth/magic-link/verify', {
          method: 'POST',
          body: { token: tokenVal },
        });

        if (result.requiresTwoFactor) {
          twoFactorChallenge = result.challengeToken;
          showTwoFactorForm();
          return;
        }

        actions.onAuthenticated(result.user);
        showToast('Signed in successfully via email magic link.', 'success');
      } catch (err) {
        alertSlot.appendChild(createAlertBanner('error', err.message));
      } finally {
        setButtonLoading(submitBtn, false, 'Signing in...', 'Sign in with magic link');
      }
    });

    cardBody.appendChild(form);
  }

  function showTwoFactorForm() {
    clearEl(cardBody);
    clearEl(alertSlot);

    const codeInput = el('input', {
      id: 'magic-2fa-code',
      type: 'text',
      className: 'form-input mono',
      placeholder: '6-digit authenticator code',
      maxlength: '6',
      autocomplete: 'one-time-code',
      required: true,
    });
    const verifyBtn = el('button', {
      type: 'submit',
      className: 'btn btn-primary btn-block',
      text: 'Verify and sign in',
    });

    const form = el('form', { className: 'form-stack', novalidate: true }, [
      createAlertBanner(
        'info',
        'Two-factor authentication is enabled on this account. Enter your 6-digit authenticator code or backup code.'
      ),
      el('div', { className: 'form-field' }, [
        el('label', { className: 'form-label', for: 'magic-2fa-code', text: 'Verification code' }),
        codeInput,
      ]),
      verifyBtn,
      el('button', {
        type: 'button',
        className: 'btn btn-ghost btn-block',
        text: 'Back',
        onClick: () => {
          clearEl(alertSlot);
          showTokenForm();
        },
      }),
    ]);

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      clearEl(alertSlot);
      const cleanCode = codeInput.value.trim();
      if (!cleanCode) {
        alertSlot.appendChild(createAlertBanner('error', 'Enter your verification code.'));
        return;
      }

      setButtonLoading(verifyBtn, true, 'Verifying...', 'Verify and sign in');
      try {
        const result = await apiRequest('/api/auth/2fa/verify', {
          method: 'POST',
          body: {
            challengeToken: twoFactorChallenge,
            code: cleanCode,
          },
        });
        actions.onAuthenticated(result.user);
        showToast('Two-factor verification successful.', 'success');
      } catch (err) {
        alertSlot.appendChild(createAlertBanner('error', err.message));
      } finally {
        setButtonLoading(verifyBtn, false, 'Verifying...', 'Verify and sign in');
      }
    });

    cardBody.appendChild(form);
    window.setTimeout(() => codeInput.focus(), 20);
  }

  showTokenForm();

  if (initialToken) {
    window.setTimeout(() => {
      submitBtn.click();
    }, 100);
  }

  return el('div', { className: 'auth-card view-enter' }, [
    el('h1', { className: 'auth-heading', text: 'Passwordless sign-in' }),
    el('p', {
      className: 'auth-subheading',
      text: 'Verifying your single-use email magic link to authenticate your session.',
    }),
    alertSlot,
    cardBody,
    el('p', { className: 'auth-switch' }, [
      el('a', {
        href: '/login',
        className: 'text-link',
        text: 'Return to password sign in',
        onClick: (e) => {
          e.preventDefault();
          actions.navigate('/login');
        },
      }),
    ]),
  ]);
}
