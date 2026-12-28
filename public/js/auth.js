import { apiRequest } from './api.js';
import { buildMagicLoginCard } from './magicLogin.js';
import {
  clearEl,
  createAlertBanner,
  createBrandLockup,
  createPasswordInput,
  createStrengthWidget,
  el,
  setButtonLoading,
  showToast,
  svgIcon,
} from './ui.js';
import { validateEmail, validateFullName } from './validation.js';
import { getPasskeyAssertion, isWebAuthnSupported } from './webauthn.js';

function createAuthShowcase() {
  return el('aside', { className: 'auth-showcase', 'aria-label': 'Platform security overview' }, [
    el('div', { className: 'brand-lockup' }, [
      el('span', { className: 'brand-mark' }, [svgIcon('logo')]),
      el('span', { text: 'NEXUS IDENTITY PLATFORM' }),
    ]),
    el('div', { className: 'showcase-visual' }, [
      el('div', { className: 'vault-graphic', 'aria-hidden': 'true' }, [
        el('div', { className: 'vault-ring vault-ring-outer' }),
        el('div', { className: 'vault-ring vault-ring-mid' }),
        el('div', { className: 'vault-ring vault-ring-inner' }),
        el('div', { className: 'vault-core' }, [svgIcon('shield')]),
      ]),
    ]),
    el('div', { className: 'showcase-copy' }, [
      el('h2', {
        className: 'showcase-tagline',
        text: 'Your Identity. Your Security. Your Control.',
      }),
      el('p', {
        className: 'showcase-description',
        text: 'Built for engineering teams and modern SaaS platforms requiring cryptographic session isolation, hardware-grade two-factor verification, and transparent audit trails.',
      }),
      el('div', { className: 'showcase-pillars' }, [
        el('div', { className: 'pillar-item' }, [
          el('h3', { text: 'Hashed Credentials' }),
          el('p', { text: 'Adaptive bcrypt cost hashing with zero plaintext storage.' }),
        ]),
        el('div', { className: 'pillar-item' }, [
          el('h3', { text: 'Session Isolation' }),
          el('p', { text: 'HTTP-only cookies backed by SHA-256 session digests.' }),
        ]),
        el('div', { className: 'pillar-item' }, [
          el('h3', { text: 'Passkeys & TOTP' }),
          el('p', { text: 'WebAuthn biometrics and RFC 6238 authenticator protection.' }),
        ]),
      ]),
    ]),
  ]);
}

function renderOAuthSection(providers) {
  const hasGoogle = Boolean(providers?.google);
  const hasGithub = Boolean(providers?.github);
  if (!hasGoogle && !hasGithub) return null;

  const buttons = [];
  if (hasGoogle) {
    buttons.push(
      el(
        'a',
        {
          href: '/api/auth/oauth/google',
          className: 'btn btn-secondary',
        },
        [svgIcon('google'), el('span', { text: 'Continue with Google' })]
      )
    );
  }
  if (hasGithub) {
    buttons.push(
      el(
        'a',
        {
          href: '/api/auth/oauth/github',
          className: 'btn btn-secondary',
        },
        [svgIcon('github'), el('span', { text: 'Continue with GitHub' })]
      )
    );
  }

  return el('div', {}, [
    el('div', { className: 'oauth-divider', text: 'or continue with' }),
    el('div', { className: 'oauth-grid' }, buttons),
  ]);
}

function buildLoginCard(state, actions) {
  const alertSlot = el('div');
  const params = new URLSearchParams(window.location.search);
  const oauthError = params.get('oauth_error');
  if (oauthError) {
    alertSlot.appendChild(createAlertBanner('error', oauthError));
  }

  let twoFactorChallenge = null;

  const emailError = el('span', { className: 'field-error' });
  const passwordError = el('span', { className: 'field-error' });

  const emailInput = el('input', {
    id: 'login-email',
    name: 'email',
    type: 'email',
    className: 'form-input',
    placeholder: 'you@company.com',
    autocomplete: 'email',
    required: true,
  });

  const { wrap: passwordWrap, input: passwordInput } = createPasswordInput({
    id: 'login-password',
    name: 'password',
    placeholder: 'Enter your password',
    autocomplete: 'current-password',
  });

  const rememberCheckbox = el('input', {
    id: 'login-remember',
    type: 'checkbox',
    className: 'checkbox-input',
  });

  const submitBtn = el('button', {
    type: 'submit',
    className: 'btn btn-primary btn-block',
    text: 'Sign in',
  });

  emailInput.addEventListener('blur', () => {
    if (!emailInput.value) return;
    const res = validateEmail(emailInput.value);
    emailError.textContent = res.valid ? '' : res.message;
    emailInput.classList.toggle('input-error', !res.valid);
  });

  emailInput.addEventListener('input', () => {
    if (emailError.textContent) {
      const res = validateEmail(emailInput.value);
      if (res.valid) {
        emailError.textContent = '';
        emailInput.classList.remove('input-error');
      }
    }
  });

  const cardBody = el('div');

  function showCredentialsForm() {
    clearEl(cardBody);
    twoFactorChallenge = null;

    const form = el('form', { className: 'form-stack', novalidate: true }, [
      el('div', { className: 'form-field' }, [
        el('label', { className: 'form-label', for: 'login-email', text: 'Email address' }),
        emailInput,
        emailError,
      ]),
      el('div', { className: 'form-field' }, [
        el('div', { className: 'form-label-row' }, [
          el('label', { className: 'form-label', for: 'login-password', text: 'Password' }),
          el('a', {
            href: '/forgot-password',
            className: 'text-link',
            text: 'Forgot password?',
            onClick: (e) => {
              e.preventDefault();
              actions.navigate('/forgot-password');
            },
          }),
        ]),
        passwordWrap,
        passwordError,
      ]),
      el('div', { className: 'form-between' }, [
        el('label', { className: 'checkbox-row', for: 'login-remember' }, [
          rememberCheckbox,
          el('span', { text: 'Keep me signed in for 30 days' }),
        ]),
      ]),
      submitBtn,
    ]);

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      clearEl(alertSlot);
      emailError.textContent = '';
      passwordError.textContent = '';

      const emailCheck = validateEmail(emailInput.value);
      if (!emailCheck.valid) {
        emailError.textContent = emailCheck.message;
        emailInput.classList.add('input-error');
        emailInput.focus();
        return;
      }
      if (!passwordInput.value) {
        passwordError.textContent = 'Password is required.';
        passwordInput.classList.add('input-error');
        passwordInput.focus();
        return;
      }

      setButtonLoading(submitBtn, true, 'Signing in...', 'Sign in');
      try {
        const result = await apiRequest('/api/auth/login', {
          method: 'POST',
          body: {
            email: emailCheck.value,
            password: passwordInput.value,
            rememberMe: rememberCheckbox.checked,
          },
        });

        if (result.requiresTwoFactor) {
          twoFactorChallenge = result.challengeToken;
          showTwoFactorForm();
          return;
        }

        actions.onAuthenticated(result.user);
        showToast('Welcome back to NEXUS AUTH.', 'success');
      } catch (err) {
        alertSlot.appendChild(createAlertBanner('error', err.message));
      } finally {
        setButtonLoading(submitBtn, false, 'Signing in...', 'Sign in');
      }
    });

    cardBody.appendChild(form);

    if (isWebAuthnSupported()) {
      const passkeyBtn = el(
        'button',
        {
          type: 'button',
          className: 'btn btn-secondary btn-block',
        },
        [svgIcon('fingerprint'), el('span', { text: 'Sign in with passkey' })]
      );

      const setPasskeyLoading = (loading) => {
        passkeyBtn.disabled = loading;
        clearEl(passkeyBtn);
        if (loading) {
          passkeyBtn.appendChild(el('span', { className: 'btn-spinner', 'aria-hidden': 'true' }));
          passkeyBtn.appendChild(el('span', { text: 'Waiting for passkey...' }));
        } else {
          passkeyBtn.appendChild(svgIcon('fingerprint'));
          passkeyBtn.appendChild(el('span', { text: 'Sign in with passkey' }));
        }
      };

      passkeyBtn.addEventListener('click', async () => {
        clearEl(alertSlot);
        const rawEmail = emailInput.value.trim();
        let emailToSend = undefined;
        if (rawEmail) {
          const emailCheck = validateEmail(rawEmail);
          if (!emailCheck.valid) {
            emailError.textContent = emailCheck.message;
            emailInput.classList.add('input-error');
            emailInput.focus();
            return;
          }
          emailToSend = emailCheck.value;
        }

        setPasskeyLoading(true);
        try {
          const optsRes = await apiRequest('/api/auth/passkey/login/options', {
            method: 'POST',
            body: {
              email: emailToSend,
              rememberMe: rememberCheckbox.checked,
            },
          });
          const assertion = await getPasskeyAssertion(optsRes.options);
          const verifyRes = await apiRequest('/api/auth/passkey/login/verify', {
            method: 'POST',
            body: {
              challengeToken: optsRes.challengeToken,
              response: assertion,
            },
          });
          actions.onAuthenticated(verifyRes.user);
          showToast(
            verifyRes.userVerified
              ? `Signed in with biometric passkey "${verifyRes.passkeyName}".`
              : `Signed in with passkey "${verifyRes.passkeyName}".`,
            'success'
          );
        } catch (err) {
          alertSlot.appendChild(createAlertBanner('error', err.message));
        } finally {
          setPasskeyLoading(false);
        }
      });

      cardBody.appendChild(
        el('div', {}, [
          el('div', { className: 'oauth-divider', text: 'or passwordless' }),
          passkeyBtn,
        ])
      );
    }

    const magicLinkToggleBtn = el('button', {
      type: 'button',
      className: 'btn btn-secondary btn-block',
      text: 'Sign in with email magic link',
      onClick: () => {
        clearEl(alertSlot);
        showMagicLinkForm();
      },
    });

    cardBody.appendChild(
      el('div', { style: 'margin-top: 12px;' }, [magicLinkToggleBtn])
    );

    const oauthSection = renderOAuthSection(state.providers);
    if (oauthSection) cardBody.appendChild(oauthSection);
  }

  function showMagicLinkForm() {
    clearEl(cardBody);
    clearEl(alertSlot);

    const mEmailInput = el('input', {
      id: 'magic-email',
      type: 'email',
      className: 'form-input',
      placeholder: 'you@company.com',
      autocomplete: 'email',
      required: true,
    });
    const mEmailError = el('span', { className: 'field-error' });
    const sendBtn = el('button', {
      type: 'submit',
      className: 'btn btn-primary btn-block',
      text: 'Send sign-in link',
    });

    const form = el('form', { className: 'form-stack', novalidate: true }, [
      createAlertBanner('info', 'Enter your email address to receive a secure single-use sign-in link valid for 15 minutes.'),
      el('div', { className: 'form-field' }, [
        el('label', { className: 'form-label', for: 'magic-email', text: 'Email address' }),
        mEmailInput,
        mEmailError,
      ]),
      sendBtn,
      el('button', {
        type: 'button',
        className: 'btn btn-ghost btn-block',
        text: 'Back to password sign in',
        onClick: () => {
          clearEl(alertSlot);
          showCredentialsForm();
        },
      }),
    ]);

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      clearEl(alertSlot);
      mEmailError.textContent = '';

      const emailCheck = validateEmail(mEmailInput.value);
      if (!emailCheck.valid) {
        mEmailError.textContent = emailCheck.message;
        mEmailInput.classList.add('input-error');
        return;
      }

      setButtonLoading(sendBtn, true, 'Sending link...', 'Send sign-in link');
      try {
        const result = await apiRequest('/api/auth/magic-link/request', {
          method: 'POST',
          body: { email: emailCheck.value },
        });
        alertSlot.appendChild(createAlertBanner('success', result.message));
        if (!state.providers?.smtpConfigured) {
          alertSlot.appendChild(
            createAlertBanner(
              'info',
              'Development email mode active: no SMTP configured. Check server console logs for the magic sign-in link.'
            )
          );
        }
      } catch (err) {
        alertSlot.appendChild(createAlertBanner('error', err.message));
      } finally {
        setButtonLoading(sendBtn, false, 'Sending link...', 'Send sign-in link');
      }
    });

    cardBody.appendChild(form);
    window.setTimeout(() => mEmailInput.focus(), 20);
  }

  function showTwoFactorForm() {
    clearEl(cardBody);
    clearEl(alertSlot);

    const codeInput = el('input', {
      id: 'two-factor-code',
      type: 'text',
      className: 'form-input mono',
      placeholder: '123456 or ABCD-EF12',
      autocomplete: 'one-time-code',
      required: true,
    });
    const codeError = el('span', { className: 'field-error' });
    const verifyBtn = el('button', {
      type: 'submit',
      className: 'btn btn-primary btn-block',
      text: 'Verify and sign in',
    });

    const form = el('form', { className: 'form-stack', novalidate: true }, [
      createAlertBanner(
        'info',
        'Two-factor authentication is enabled on this account. Enter your 6-digit authenticator code or an unused backup recovery code.'
      ),
      el('div', { className: 'form-field' }, [
        el('label', {
          className: 'form-label',
          for: 'two-factor-code',
          text: 'Verification code',
        }),
        codeInput,
        codeError,
      ]),
      verifyBtn,
      el('button', {
        type: 'button',
        className: 'btn btn-ghost btn-block',
        text: 'Back to sign in',
        onClick: () => {
          clearEl(alertSlot);
          showCredentialsForm();
        },
      }),
    ]);

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      clearEl(alertSlot);
      codeError.textContent = '';

      const cleanCode = codeInput.value.trim();
      if (!cleanCode) {
        codeError.textContent = 'Enter your 6-digit code or backup code.';
        codeInput.focus();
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
        showToast(
          result.usedBackupCode
            ? 'Signed in using backup recovery code.'
            : 'Two-factor verification complete.',
          'success'
        );
      } catch (err) {
        alertSlot.appendChild(createAlertBanner('error', err.message));
      } finally {
        setButtonLoading(verifyBtn, false, 'Verifying...', 'Verify and sign in');
      }
    });

    cardBody.appendChild(form);
    window.setTimeout(() => codeInput.focus(), 20);
  }

  showCredentialsForm();

  return el('div', { className: 'auth-card view-enter' }, [
    el('h1', { className: 'auth-heading', text: 'Welcome back' }),
    el('p', {
      className: 'auth-subheading',
      text: 'Sign in to access your NEXUS AUTH security console and active sessions.',
    }),
    alertSlot,
    cardBody,
    el('p', { className: 'auth-switch' }, [
      'New to NEXUS AUTH? ',
      el('a', {
        href: '/register',
        className: 'text-link',
        text: 'Create an account',
        onClick: (e) => {
          e.preventDefault();
          actions.navigate('/register');
        },
      }),
    ]),
  ]);
}

function buildRegisterCard(actions) {
  const alertSlot = el('div');

  const nameInput = el('input', {
    id: 'reg-name',
    name: 'fullName',
    type: 'text',
    className: 'form-input',
    placeholder: 'Alex Mercer',
    autocomplete: 'name',
    required: true,
  });
  const nameError = el('span', { className: 'field-error' });

  const emailInput = el('input', {
    id: 'reg-email',
    name: 'email',
    type: 'email',
    className: 'form-input',
    placeholder: 'alex@company.com',
    autocomplete: 'email',
    required: true,
  });
  const emailError = el('span', { className: 'field-error' });

  const strengthWidget = createStrengthWidget();

  const { wrap: pwWrap, input: pwInput } = createPasswordInput({
    id: 'reg-password',
    name: 'password',
    placeholder: 'Create a strong password',
    autocomplete: 'new-password',
    onInput: () => {
      strengthWidget.update(pwInput.value);
      if (confirmInput.value) {
        const match = pwInput.value === confirmInput.value;
        confirmError.textContent = match ? '' : 'Passwords do not match.';
        confirmInput.classList.toggle('input-error', !match);
      }
    },
  });
  const pwError = el('span', { className: 'field-error' });

  const { wrap: confirmWrap, input: confirmInput } = createPasswordInput({
    id: 'reg-confirm',
    name: 'confirmPassword',
    placeholder: 'Confirm your password',
    autocomplete: 'new-password',
    onInput: () => {
      if (!confirmInput.value) {
        confirmError.textContent = '';
        confirmInput.classList.remove('input-error');
        return;
      }
      const match = pwInput.value === confirmInput.value;
      confirmError.textContent = match ? '' : 'Passwords do not match.';
      confirmInput.classList.toggle('input-error', !match);
      confirmInput.classList.toggle('input-valid', match);
    },
  });
  const confirmError = el('span', { className: 'field-error' });

  const termsCheckbox = el('input', {
    id: 'reg-terms',
    type: 'checkbox',
    className: 'checkbox-input',
  });
  const termsError = el('span', { className: 'field-error' });

  const submitBtn = el('button', {
    type: 'submit',
    className: 'btn btn-primary btn-block',
    text: 'Create account',
  });

  nameInput.addEventListener('input', () => {
    const res = validateFullName(nameInput.value);
    if (res.valid) {
      nameError.textContent = '';
      nameInput.classList.remove('input-error');
      nameInput.classList.add('input-valid');
    }
  });
  nameInput.addEventListener('blur', () => {
    const res = validateFullName(nameInput.value);
    nameError.textContent = res.valid ? '' : res.message;
    nameInput.classList.toggle('input-error', !res.valid);
  });

  emailInput.addEventListener('input', () => {
    const res = validateEmail(emailInput.value);
    if (res.valid) {
      emailError.textContent = '';
      emailInput.classList.remove('input-error');
      emailInput.classList.add('input-valid');
    }
  });
  emailInput.addEventListener('blur', () => {
    const res = validateEmail(emailInput.value);
    emailError.textContent = res.valid ? '' : res.message;
    emailInput.classList.toggle('input-error', !res.valid);
  });

  const form = el('form', { className: 'form-stack', novalidate: true }, [
    el('div', { className: 'form-field' }, [
      el('label', { className: 'form-label', for: 'reg-name', text: 'Full name' }),
      nameInput,
      nameError,
    ]),
    el('div', { className: 'form-field' }, [
      el('label', { className: 'form-label', for: 'reg-email', text: 'Work or personal email' }),
      emailInput,
      emailError,
    ]),
    el('div', { className: 'form-field' }, [
      el('label', { className: 'form-label', for: 'reg-password', text: 'Password' }),
      pwWrap,
      pwError,
      strengthWidget.root,
    ]),
    el('div', { className: 'form-field' }, [
      el('label', { className: 'form-label', for: 'reg-confirm', text: 'Confirm password' }),
      confirmWrap,
      confirmError,
    ]),
    el('div', { className: 'form-field' }, [
      el('label', { className: 'checkbox-row', for: 'reg-terms' }, [
        termsCheckbox,
        el('span', {
          text: 'I agree to the NEXUS AUTH Terms of Service and Security Policy.',
        }),
      ]),
      termsError,
    ]),
    submitBtn,
  ]);

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    clearEl(alertSlot);
    nameError.textContent = '';
    emailError.textContent = '';
    pwError.textContent = '';
    confirmError.textContent = '';
    termsError.textContent = '';

    const nameRes = validateFullName(nameInput.value);
    const emailRes = validateEmail(emailInput.value);
    const pwRes = strengthWidget.update(pwInput.value);
    const matches = pwInput.value === confirmInput.value;

    let hasError = false;
    if (!nameRes.valid) {
      nameError.textContent = nameRes.message;
      nameInput.classList.add('input-error');
      hasError = true;
    }
    if (!emailRes.valid) {
      emailError.textContent = emailRes.message;
      emailInput.classList.add('input-error');
      hasError = true;
    }
    if (!pwRes.isAcceptable) {
      pwError.textContent = 'Meet all password requirements before continuing.';
      pwInput.classList.add('input-error');
      hasError = true;
    }
    if (!matches || !confirmInput.value) {
      confirmError.textContent = 'Passwords must match.';
      confirmInput.classList.add('input-error');
      hasError = true;
    }
    if (!termsCheckbox.checked) {
      termsError.textContent = 'You must accept the Terms of Service.';
      hasError = true;
    }
    if (hasError) return;

    setButtonLoading(submitBtn, true, 'Creating account...', 'Create account');
    try {
      const result = await apiRequest('/api/auth/register', {
        method: 'POST',
        body: {
          fullName: nameRes.value,
          email: emailRes.value,
          password: pwInput.value,
          acceptTerms: true,
        },
      });
      actions.onAuthenticated(result.user);
      showToast('Account created. Welcome to NEXUS AUTH.', 'success');
    } catch (err) {
      alertSlot.appendChild(createAlertBanner('error', err.message));
    } finally {
      setButtonLoading(submitBtn, false, 'Creating account...', 'Create account');
    }
  });

  return el('div', { className: 'auth-card view-enter' }, [
    el('h1', { className: 'auth-heading', text: 'Create your identity' }),
    el('p', {
      className: 'auth-subheading',
      text: 'Provision a secured NEXUS AUTH account with full session and 2FA control.',
    }),
    alertSlot,
    form,
    el('p', { className: 'auth-switch' }, [
      'Already have an account? ',
      el('a', {
        href: '/login',
        className: 'text-link',
        text: 'Sign in',
        onClick: (e) => {
          e.preventDefault();
          actions.navigate('/login');
        },
      }),
    ]),
  ]);
}

function buildForgotPasswordCard(state, actions) {
  const alertSlot = el('div');
  const emailInput = el('input', {
    id: 'forgot-email',
    type: 'email',
    className: 'form-input',
    placeholder: 'you@company.com',
    autocomplete: 'email',
    required: true,
  });
  const emailError = el('span', { className: 'field-error' });
  const submitBtn = el('button', {
    type: 'submit',
    className: 'btn btn-primary btn-block',
    text: 'Send recovery instructions',
  });

  const form = el('form', { className: 'form-stack', novalidate: true }, [
    el('div', { className: 'form-field' }, [
      el('label', { className: 'form-label', for: 'forgot-email', text: 'Account email address' }),
      emailInput,
      emailError,
    ]),
    submitBtn,
  ]);

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    clearEl(alertSlot);
    emailError.textContent = '';

    const emailRes = validateEmail(emailInput.value);
    if (!emailRes.valid) {
      emailError.textContent = emailRes.message;
      emailInput.classList.add('input-error');
      return;
    }

    setButtonLoading(submitBtn, true, 'Sending instructions...', 'Send recovery instructions');
    try {
      const result = await apiRequest('/api/auth/forgot-password', {
        method: 'POST',
        body: { email: emailRes.value },
      });
      alertSlot.appendChild(createAlertBanner('success', result.message));
      if (!state.providers?.smtpConfigured) {
        alertSlot.appendChild(
          createAlertBanner(
            'info',
            'Development email mode active: no SMTP provider is configured. Inspect the server console logs for the single-use recovery URL, or open Reset Password with your token.'
          )
        );
      }
      emailInput.value = '';
    } catch (err) {
      alertSlot.appendChild(createAlertBanner('error', err.message));
    } finally {
      setButtonLoading(submitBtn, false, 'Sending instructions...', 'Send recovery instructions');
    }
  });

  return el('div', { className: 'auth-card view-enter' }, [
    el('h1', { className: 'auth-heading', text: 'Recover access' }),
    el('p', {
      className: 'auth-subheading',
      text: 'Enter your email address. For your privacy, we never disclose whether an email is registered.',
    }),
    alertSlot,
    form,
    el('p', { className: 'auth-switch' }, [
      'Have a recovery token? ',
      el('a', {
        href: '/reset-password',
        className: 'text-link',
        text: 'Reset password',
        onClick: (e) => {
          e.preventDefault();
          actions.navigate('/reset-password');
        },
      }),
      ' · ',
      el('a', {
        href: '/login',
        className: 'text-link',
        text: 'Back to sign in',
        onClick: (e) => {
          e.preventDefault();
          actions.navigate('/login');
        },
      }),
    ]),
  ]);
}

function buildResetPasswordCard(actions) {
  const alertSlot = el('div');
  const params = new URLSearchParams(window.location.search);
  const initialToken = params.get('token') || '';

  const tokenInput = el('input', {
    id: 'reset-token',
    type: 'text',
    className: 'form-input mono',
    placeholder: 'Paste your single-use reset token',
    value: initialToken,
    required: true,
  });
  const tokenError = el('span', { className: 'field-error' });

  const strengthWidget = createStrengthWidget();
  const { wrap: pwWrap, input: pwInput } = createPasswordInput({
    id: 'reset-new-password',
    name: 'newPassword',
    placeholder: 'Enter new password',
    autocomplete: 'new-password',
    onInput: () => {
      strengthWidget.update(pwInput.value);
    },
  });
  const pwError = el('span', { className: 'field-error' });

  const { wrap: confirmWrap, input: confirmInput } = createPasswordInput({
    id: 'reset-confirm-password',
    name: 'confirmPassword',
    placeholder: 'Confirm new password',
    autocomplete: 'new-password',
  });
  const confirmError = el('span', { className: 'field-error' });

  const submitBtn = el('button', {
    type: 'submit',
    className: 'btn btn-primary btn-block',
    text: 'Update password',
  });

  const bodySlot = el('div');
  const form = el('form', { className: 'form-stack', novalidate: true }, [
    el('div', { className: 'form-field' }, [
      el('label', { className: 'form-label', for: 'reset-token', text: 'Recovery token' }),
      tokenInput,
      tokenError,
    ]),
    el('div', { className: 'form-field' }, [
      el('label', { className: 'form-label', for: 'reset-new-password', text: 'New password' }),
      pwWrap,
      pwError,
      strengthWidget.root,
    ]),
    el('div', { className: 'form-field' }, [
      el('label', {
        className: 'form-label',
        for: 'reset-confirm-password',
        text: 'Confirm new password',
      }),
      confirmWrap,
      confirmError,
    ]),
    submitBtn,
  ]);

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    clearEl(alertSlot);
    tokenError.textContent = '';
    pwError.textContent = '';
    confirmError.textContent = '';

    const token = tokenInput.value.trim();
    const pwRes = strengthWidget.update(pwInput.value);

    if (token.length < 16) {
      tokenError.textContent = 'Enter a valid single-use recovery token.';
      return;
    }
    if (!pwRes.isAcceptable) {
      pwError.textContent = 'Meet all password requirements before resetting.';
      return;
    }
    if (pwInput.value !== confirmInput.value) {
      confirmError.textContent = 'Passwords do not match.';
      return;
    }

    setButtonLoading(submitBtn, true, 'Resetting password...', 'Update password');
    try {
      const result = await apiRequest('/api/auth/reset-password', {
        method: 'POST',
        body: { token, newPassword: pwInput.value },
      });
      clearEl(bodySlot);
      alertSlot.appendChild(createAlertBanner('success', result.message));
      bodySlot.appendChild(
        el('button', {
          type: 'button',
          className: 'btn btn-primary btn-block',
          text: 'Sign in with new password',
          onClick: () => actions.navigate('/login'),
        })
      );
      showToast('Password reset complete.', 'success');
    } catch (err) {
      alertSlot.appendChild(createAlertBanner('error', err.message));
    } finally {
      setButtonLoading(submitBtn, false, 'Resetting password...', 'Update password');
    }
  });

  bodySlot.appendChild(form);

  return el('div', { className: 'auth-card view-enter' }, [
    el('h1', { className: 'auth-heading', text: 'Set a new password' }),
    el('p', {
      className: 'auth-subheading',
      text: 'Reset tokens are single-use and expire after 15 minutes. Completing a reset signs out all active sessions.',
    }),
    alertSlot,
    bodySlot,
    el('p', { className: 'auth-switch' }, [
      el('a', {
        href: '/login',
        className: 'text-link',
        text: 'Return to sign in',
        onClick: (e) => {
          e.preventDefault();
          actions.navigate('/login');
        },
      }),
    ]),
  ]);
}

function buildVerifyEmailCard(state, actions) {
  const params = new URLSearchParams(window.location.search);
  const initialToken = params.get('token') || '';
  const alertSlot = el('div');

  const tokenInput = el('input', {
    id: 'verify-email-token',
    type: 'text',
    className: 'form-input mono',
    placeholder: 'Verification token',
    value: initialToken,
    required: true,
  });

  const submitBtn = el('button', {
    type: 'submit',
    className: 'btn btn-primary btn-block',
    text: 'Verify email address',
  });

  async function runVerification(tokenValue) {
    clearEl(alertSlot);
    setButtonLoading(submitBtn, true, 'Verifying...', 'Verify email address');
    try {
      const result = await apiRequest('/api/auth/verify-email', {
        method: 'POST',
        body: { token: tokenValue },
      });
      alertSlot.appendChild(createAlertBanner('success', result.message));
      if (state.user) {
        await actions.refreshCurrentUser();
      }
      showToast('Email address verified.', 'success');
    } catch (err) {
      alertSlot.appendChild(createAlertBanner('error', err.message));
    } finally {
      setButtonLoading(submitBtn, false, 'Verifying...', 'Verify email address');
    }
  }

  const form = el('form', { className: 'form-stack', novalidate: true }, [
    el('div', { className: 'form-field' }, [
      el('label', { className: 'form-label', for: 'verify-email-token', text: 'Verification token' }),
      tokenInput,
    ]),
    submitBtn,
  ]);

  form.addEventListener('submit', (e) => {
    e.preventDefault();
    runVerification(tokenInput.value.trim());
  });

  if (initialToken) {
    window.setTimeout(() => runVerification(initialToken), 50);
  }

  return el('div', { className: 'auth-card view-enter' }, [
    el('h1', { className: 'auth-heading', text: 'Email verification' }),
    el('p', {
      className: 'auth-subheading',
      text: 'Confirm your email address ownership to complete verification.',
    }),
    alertSlot,
    form,
    el('p', { className: 'auth-switch' }, [
      el('a', {
        href: state.user ? '/dashboard' : '/login',
        className: 'text-link',
        text: state.user ? 'Return to dashboard' : 'Back to sign in',
        onClick: (e) => {
          e.preventDefault();
          actions.navigate(state.user ? '/dashboard' : '/login');
        },
      }),
    ]),
  ]);
}

export function renderAuthView(root, route, state, actions) {
  clearEl(root);

  let card;
  if (route === '/register') card = buildRegisterCard(actions);
  else if (route === '/forgot-password') card = buildForgotPasswordCard(state, actions);
  else if (route === '/reset-password') card = buildResetPasswordCard(actions);
  else if (route === '/verify-email') card = buildVerifyEmailCard(state, actions);
  else if (route === '/magic-login') card = buildMagicLoginCard(actions);
  else card = buildLoginCard(state, actions);

  const headerActionHref = route === '/register' ? '/login' : '/register';
  const headerActionLabel = route === '/register' ? 'Sign in' : 'Create account';

  const mainCol = el('main', { className: 'auth-main' }, [
    el('header', { className: 'auth-header' }, [
      el(
        'a',
        {
          href: '/login',
          onClick: (e) => {
            e.preventDefault();
            actions.navigate('/login');
          },
        },
        [createBrandLockup()]
      ),
      el('a', {
        href: headerActionHref,
        className: 'auth-header-link',
        text: headerActionLabel,
        onClick: (e) => {
          e.preventDefault();
          actions.navigate(headerActionHref);
        },
      }),
    ]),
    el('div', { className: 'auth-card-wrap' }, [card]),
    el('footer', { className: 'auth-footer-meta' }, [
      el('span', { text: 'NEXUS AUTH · Enterprise Identity Platform' }),
      el('span', { text: 'Encrypted transport · HTTP-only sessions' }),
    ]),
  ]);

  const layout = el('div', { className: 'auth-layout' }, [mainCol, createAuthShowcase()]);
  root.appendChild(layout);
}
