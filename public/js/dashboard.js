import { apiRequest } from './api.js';
import {
  clearEl,
  confirmDialog,
  createAlertBanner,
  createBrandLockup,
  createCopyButton,
  createPasswordInput,
  createStrengthWidget,
  el,
  renderAvatar,
  setButtonLoading,
  showToast,
  svgIcon,
  triggerBlobDownload,
} from './ui.js';
import { formatDateOnly, formatDateTime, validateEmail, validateFullName } from './validation.js';

const NAV_ITEMS = [
  { path: '/dashboard', label: 'Overview', icon: 'overview' },
  { path: '/profile', label: 'Profile', icon: 'profile' },
  { path: '/security', label: 'Security', icon: 'security' },
  { path: '/dashboard/sessions', label: 'Sessions', icon: 'sessions' },
  { path: '/dashboard/activity', label: 'Activity', icon: 'activity' },
  { path: '/dashboard/settings', label: 'Settings', icon: 'settings' },
];

const AVATAR_PRESETS = [
  { id: 'violet', label: 'Violet', className: 'avatar-preset-violet' },
  { id: 'cyan', label: 'Cyan', className: 'avatar-preset-cyan' },
  { id: 'emerald', label: 'Emerald', className: 'avatar-preset-emerald' },
  { id: 'slate', label: 'Slate', className: 'avatar-preset-slate' },
  { id: 'amber', label: 'Amber', className: 'avatar-preset-amber' },
];

const STRENGTH_LABELS = ['Unset', 'Weak', 'Fair', 'Strong', 'Very Strong'];

function renderSkeletonWorkspace() {
  return el('div', { className: 'stack-lg view-enter' }, [
    el('div', { className: 'metrics-grid' }, [
      el('div', { className: 'surface-card' }, [el('div', { className: 'skeleton-line' })]),
      el('div', { className: 'surface-card' }, [el('div', { className: 'skeleton-line' })]),
      el('div', { className: 'surface-card' }, [el('div', { className: 'skeleton-line' })]),
      el('div', { className: 'surface-card' }, [el('div', { className: 'skeleton-line' })]),
    ]),
    el('div', { className: 'surface-card' }, [
      el('div', { className: 'skeleton-line', style: 'width: 40%; margin-bottom: 14px;' }),
      el('div', { className: 'skeleton-line', style: 'width: 85%; margin-bottom: 10px;' }),
      el('div', { className: 'skeleton-line', style: 'width: 72%;' }),
    ]),
  ]);
}

function buildStatusIndicator(ok, okText, warnText) {
  return el('span', { className: `status-inline ${ok ? 'status-ok' : 'status-warn'}` }, [
    svgIcon(ok ? 'check' : 'alert'),
    el('span', { text: ok ? okText : warnText }),
  ]);
}

function buildOverviewSection(overview, actions) {
  const { user, sessions, recentActivity, stats } = overview;

  const metricCards = el('div', { className: 'metrics-grid' }, [
    el('div', { className: 'surface-card' }, [
      el('div', { className: 'metric-label', text: 'Account status' }),
      el('div', { className: 'metric-value', text: user.accountStatus === 'active' ? 'Active' : user.accountStatus }),
      el('div', { className: 'metric-meta' }, [
        buildStatusIndicator(user.emailVerified, 'Email verified', 'Verification pending'),
      ]),
    ]),
    el('div', { className: 'surface-card' }, [
      el('div', { className: 'metric-label', text: 'Active sessions' }),
      el('div', { className: 'metric-value tabular', text: String(stats.activeSessionsCount) }),
      el('div', { className: 'metric-meta', text: 'Authenticated devices' }),
    ]),
    el('div', { className: 'surface-card' }, [
      el('div', { className: 'metric-label', text: 'Two-factor auth' }),
      el('div', { className: 'metric-value', text: user.twoFactorEnabled ? 'Enabled' : 'Disabled' }),
      el('div', { className: 'metric-meta' }, [
        buildStatusIndicator(user.twoFactorEnabled, 'TOTP active', 'Recommended in Security'),
      ]),
    ]),
    el('div', { className: 'surface-card' }, [
      el('div', { className: 'metric-label', text: 'Password health' }),
      el('div', {
        className: 'metric-value',
        text: stats.hasPassword ? STRENGTH_LABELS[user.passwordStrengthScore] || 'Configured' : 'OAuth Only',
      }),
      el('div', {
        className: 'metric-meta tabular',
        text: user.passwordUpdatedAt ? `Updated ${formatDateOnly(user.passwordUpdatedAt)}` : 'No local password set',
      }),
    ]),
  ]);

  const identityCard = el('section', { className: 'surface-card' }, [
    el('div', { className: 'section-header' }, [
      el('div', {}, [
        el('h2', { className: 'section-title', text: 'Identity summary' }),
        el('p', { className: 'section-subtitle', text: 'Account registration and authentication metadata' }),
      ]),
      el('button', {
        type: 'button',
        className: 'btn btn-secondary btn-sm',
        text: 'Edit profile',
        onClick: () => actions.navigate('/profile'),
      }),
    ]),
    el('div', { className: 'kv-list' }, [
      el('div', { className: 'kv-row' }, [
        el('span', { className: 'kv-key', text: 'Full name' }),
        el('span', { className: 'kv-val', text: user.fullName }),
      ]),
      el('div', { className: 'kv-row' }, [
        el('span', { className: 'kv-key', text: 'Primary email' }),
        el('span', { className: 'kv-val', text: user.email }),
      ]),
      el('div', { className: 'kv-row' }, [
        el('span', { className: 'kv-key', text: 'Account ID' }),
        el('span', { className: 'kv-val kv-val-inline' }, [
          el('span', { className: 'mono', title: user.id, text: user.id.slice(0, 18) + '…' }),
          createCopyButton(user.id, {
            label: 'Copy account ID',
            compact: true,
            successMessage: 'Account ID copied.',
          }),
        ]),
      ]),
      el('div', { className: 'kv-row' }, [
        el('span', { className: 'kv-key', text: 'Member since' }),
        el('span', { className: 'kv-val tabular', text: formatDateOnly(user.createdAt) }),
      ]),
      el('div', { className: 'kv-row' }, [
        el('span', { className: 'kv-key', text: 'Last sign-in' }),
        el('span', { className: 'kv-val tabular', text: formatDateTime(user.lastLoginAt) }),
      ]),
    ]),
  ]);

  const sessionsCard = el('section', { className: 'surface-card' }, [
    el('div', { className: 'section-header' }, [
      el('div', {}, [
        el('h2', { className: 'section-title', text: 'Active sessions' }),
        el('p', { className: 'section-subtitle', text: 'Currently authenticated browsers and clients' }),
      ]),
      el('button', {
        type: 'button',
        className: 'btn btn-secondary btn-sm',
        text: 'Manage all',
        onClick: () => actions.navigate('/dashboard/sessions'),
      }),
    ]),
    sessions.length === 0
      ? el('div', { className: 'empty-state', text: 'No active sessions recorded.' })
      : el(
          'div',
          { className: 'session-list' },
          sessions.slice(0, 4).map((s) =>
            el('div', { className: 'session-row' }, [
              el('div', {}, [
                el('div', { className: 'session-device' }, [
                  el('span', { text: s.deviceLabel }),
                  s.isCurrent ? el('span', { className: 'status-ok', text: ' · Current session' }) : null,
                ]),
                el('div', {
                  className: 'session-meta',
                  text: `IP ${s.ipAddress} · Active ${formatDateTime(s.lastActiveAt)}`,
                }),
              ]),
            ])
          )
        ),
  ]);

  const activityCard = el('section', { className: 'surface-card' }, [
    el('div', { className: 'section-header' }, [
      el('div', {}, [
        el('h2', { className: 'section-title', text: 'Recent account activity' }),
        el('p', { className: 'section-subtitle', text: 'Chronological record of security and identity events' }),
      ]),
      el('button', {
        type: 'button',
        className: 'btn btn-secondary btn-sm',
        text: 'Full audit log',
        onClick: () => actions.navigate('/dashboard/activity'),
      }),
    ]),
    recentActivity.length === 0
      ? el('div', { className: 'empty-state', text: 'No account activity recorded yet.' })
      : el('div', { className: 'data-table-wrap' }, [
          el('table', { className: 'data-table' }, [
            el('thead', {}, [
              el('tr', {}, [
                el('th', { text: 'Event' }),
                el('th', { text: 'Outcome' }),
                el('th', { text: 'IP Address' }),
                el('th', { text: 'Timestamp' }),
              ]),
            ]),
            el(
              'tbody',
              {},
              recentActivity.slice(0, 6).map((item) =>
                el('tr', {}, [
                  el('td', { text: item.description }),
                  el('td', {}, [
                    el('span', {
                      className: `status-inline ${item.status === 'error' ? 'status-err' : 'status-ok'}`,
                      text: item.status === 'error' ? 'Blocked' : 'Recorded',
                    }),
                  ]),
                  el('td', { className: 'mono', text: item.ipAddress }),
                  el('td', { className: 'tabular', text: formatDateTime(item.createdAt) }),
                ])
              )
            ),
          ]),
        ]),
  ]);

  return el('div', { className: 'stack-lg view-enter' }, [
    el('div', { className: 'page-header' }, [
      el('div', {}, [
        el('h1', { className: 'page-title', text: `Welcome back, ${user.fullName}` }),
        el('p', {
          className: 'page-subtitle',
          text: 'Monitor authentication health, active sessions, and identity controls from one workspace.',
        }),
      ]),
      el('button', {
        type: 'button',
        className: 'btn btn-primary btn-sm',
        text: 'Security Center',
        onClick: () => actions.navigate('/security'),
      }),
    ]),
    metricCards,
    el('div', { className: 'dashboard-split' }, [identityCard, sessionsCard]),
    activityCard,
  ]);
}

function resizeImageToPngDataUrl(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => reject(new Error('Could not read the selected image file.'));
    reader.onload = () => {
      const img = new Image();
      img.onerror = () => reject(new Error('Selected file is not a valid image.'));
      img.onload = () => {
        const size = 256;
        const canvas = document.createElement('canvas');
        canvas.width = size;
        canvas.height = size;
        const ctx = canvas.getContext('2d');
        if (!ctx) {
          reject(new Error('Image processing unavailable.'));
          return;
        }
        const minSide = Math.min(img.width, img.height);
        const sx = (img.width - minSide) / 2;
        const sy = (img.height - minSide) / 2;
        ctx.drawImage(img, sx, sy, minSide, minSide, 0, 0, size, size);
        resolve(canvas.toDataURL('image/png', 0.9));
      };
      img.src = String(reader.result);
    };
    reader.readAsDataURL(file);
  });
}

function buildProfileSection(overview, actions) {
  const user = overview.user;
  const alertSlot = el('div');

  let draftAvatarType = user.avatarType;
  let draftAvatarValue = user.avatarValue;

  const avatarPreviewWrap = el('div', {}, [renderAvatar(user, 'avatar-lg')]);

  function refreshPreview() {
    clearEl(avatarPreviewWrap);
    avatarPreviewWrap.appendChild(
      renderAvatar({ ...user, avatarType: draftAvatarType, avatarValue: draftAvatarValue }, 'avatar-lg')
    );
  }

  const presetButtons = AVATAR_PRESETS.map((preset) => {
    const btn = el('button', {
      type: 'button',
      className: `preset-btn ${preset.className} ${
        draftAvatarType === 'monogram' && draftAvatarValue === preset.id ? 'selected' : ''
      }`,
      'aria-label': `Use ${preset.label} monogram avatar`,
      onClick: () => {
        draftAvatarType = 'monogram';
        draftAvatarValue = preset.id;
        presetButtons.forEach((b, idx) => b.classList.toggle('selected', AVATAR_PRESETS[idx].id === preset.id));
        refreshPreview();
      },
    });
    return btn;
  });

  const fileInput = el('input', {
    id: 'avatar-upload-input',
    type: 'file',
    accept: 'image/png,image/jpeg,image/webp',
    className: 'file-input-hidden',
  });

  fileInput.addEventListener('change', async () => {
    const file = fileInput.files?.[0];
    if (!file) return;
    if (file.size > 5 * 1024 * 1024) {
      showToast('Please select an image smaller than 5 MB.', 'error');
      return;
    }
    try {
      const dataUrl = await resizeImageToPngDataUrl(file);
      draftAvatarType = 'image';
      draftAvatarValue = dataUrl;
      presetButtons.forEach((b) => b.classList.remove('selected'));
      refreshPreview();
      showToast('Avatar image ready. Save profile changes to apply.', 'info');
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  const nameInput = el('input', {
    id: 'profile-name',
    type: 'text',
    className: 'form-input',
    value: user.fullName,
    required: true,
  });
  const nameError = el('span', { className: 'field-error' });

  const emailInput = el('input', {
    id: 'profile-email',
    type: 'email',
    className: 'form-input',
    value: user.email,
    required: true,
  });
  const emailError = el('span', { className: 'field-error' });

  const saveBtn = el('button', {
    type: 'submit',
    className: 'btn btn-primary',
    text: 'Save profile changes',
  });

  const resendBtn = el('button', {
    type: 'button',
    className: 'btn btn-secondary btn-sm',
    text: 'Resend verification link',
    onClick: async () => {
      setButtonLoading(resendBtn, true, 'Sending...', 'Resend verification link');
      try {
        const res = await apiRequest('/api/user/email/resend-verification', { method: 'POST' });
        showToast(res.message, 'success');
      } catch (err) {
        showToast(err.message, 'error');
      } finally {
        setButtonLoading(resendBtn, false, 'Sending...', 'Resend verification link');
      }
    },
  });

  const form = el('form', { className: 'form-stack', novalidate: true }, [
    el('div', { className: 'avatar-editor' }, [
      avatarPreviewWrap,
      el('div', { className: 'stack-lg', style: 'gap: 10px;' }, [
        el('div', { className: 'form-label', text: 'Profile avatar' }),
        el('div', { className: 'avatar-presets' }, [
          ...presetButtons,
          el('label', {
            for: 'avatar-upload-input',
            className: 'btn btn-secondary btn-sm',
            text: 'Upload image',
            style: 'cursor: pointer;',
          }),
          fileInput,
        ]),
      ]),
    ]),
    el('div', { className: 'form-field' }, [
      el('label', { className: 'form-label', for: 'profile-name', text: 'Full name' }),
      nameInput,
      nameError,
    ]),
    el('div', { className: 'form-field' }, [
      el('div', { className: 'form-label-row' }, [
        el('label', { className: 'form-label', for: 'profile-email', text: 'Email address' }),
        buildStatusIndicator(user.emailVerified, 'Verified', 'Unverified'),
      ]),
      emailInput,
      emailError,
      user.pendingEmail
        ? el('span', {
            className: 'field-hint',
            text: `Pending email verification for: ${user.pendingEmail}. Your primary email stays ${user.email} until verified.`,
          })
        : el('span', {
            className: 'field-hint',
            text: 'Changing your email triggers a single-use verification link before updating.',
          }),
    ]),
    el('div', { className: 'form-between', style: 'flex-wrap: wrap;' }, [
      saveBtn,
      !user.emailVerified || user.pendingEmail ? resendBtn : null,
    ]),
  ]);

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    clearEl(alertSlot);
    nameError.textContent = '';
    emailError.textContent = '';

    const nameRes = validateFullName(nameInput.value);
    const emailRes = validateEmail(emailInput.value);

    if (!nameRes.valid) {
      nameError.textContent = nameRes.message;
      return;
    }
    if (!emailRes.valid) {
      emailError.textContent = emailRes.message;
      return;
    }

    setButtonLoading(saveBtn, true, 'Saving...', 'Save profile changes');
    try {
      const result = await apiRequest('/api/user/profile', {
        method: 'PUT',
        body: {
          fullName: nameRes.value,
          email: emailRes.value,
          avatarType: draftAvatarType,
          avatarValue: draftAvatarValue,
        },
      });
      actions.onUserUpdated(result.user);
      alertSlot.appendChild(createAlertBanner('success', result.message));
      showToast('Profile updated.', 'success');
      await actions.reloadOverview();
    } catch (err) {
      alertSlot.appendChild(createAlertBanner('error', err.message));
    } finally {
      setButtonLoading(saveBtn, false, 'Saving...', 'Save profile changes');
    }
  });

  return el('div', { className: 'stack-lg view-enter' }, [
    el('div', { className: 'page-header' }, [
      el('div', {}, [
        el('h1', { className: 'page-title', text: 'Profile' }),
        el('p', {
          className: 'page-subtitle',
          text: 'Manage your public display name, verified email address, and profile avatar.',
        }),
      ]),
    ]),
    el('section', { className: 'surface-card' }, [alertSlot, form]),
  ]);
}

function buildSessionsList(sessions, actions, allowRevokeAll = false) {
  const otherSessions = sessions.filter((s) => !s.isCurrent);

  const revokeAllBtn = allowRevokeAll && otherSessions.length > 0
    ? el('button', {
        type: 'button',
        className: 'btn btn-danger btn-sm',
        text: 'Sign out other sessions',
        onClick: async () => {
          const confirmed = await confirmDialog({
            title: 'Terminate all other sessions?',
            message: `This will immediately sign out ${otherSessions.length} other authenticated session(s). Your current session will stay active.`,
            confirmLabel: 'Sign out others',
            danger: true,
          });
          if (!confirmed) return;
          try {
            const res = await apiRequest('/api/user/sessions', { method: 'DELETE' });
            showToast(res.message, 'success');
            await actions.reloadOverview();
          } catch (err) {
            showToast(err.message, 'error');
          }
        },
      })
    : null;

  return el('section', { className: 'surface-card' }, [
    el('div', { className: 'section-header' }, [
      el('div', {}, [
        el('h2', { className: 'section-title', text: 'Active sessions' }),
        el('p', {
          className: 'section-subtitle',
          text: 'Inspect devices currently holding valid session tokens and revoke unrecognized access.',
        }),
      ]),
      revokeAllBtn,
    ]),
    sessions.length === 0
      ? el('div', { className: 'empty-state', text: 'No active sessions found.' })
      : el(
          'div',
          { className: 'session-list' },
          sessions.map((s) => {
            const revokeBtn = el('button', {
              type: 'button',
              className: 'btn btn-danger btn-sm',
              text: s.isCurrent ? 'Sign out' : 'Revoke',
              onClick: async () => {
                const confirmed = await confirmDialog({
                  title: s.isCurrent ? 'End your current session?' : 'Revoke device session?',
                  message: s.isCurrent
                    ? 'You will be signed out and returned to the login screen.'
                    : `Revoking "${s.deviceLabel}" (${s.ipAddress}) will immediately invalidate its session cookie.`,
                  confirmLabel: s.isCurrent ? 'Sign out' : 'Revoke session',
                  danger: true,
                });
                if (!confirmed) return;
                try {
                  const res = await apiRequest(`/api/user/sessions/${encodeURIComponent(s.id)}`, {
                    method: 'DELETE',
                  });
                  showToast(res.message, 'success');
                  if (res.revokedCurrentSession) {
                    actions.onLoggedOut();
                  } else {
                    await actions.reloadOverview();
                  }
                } catch (err) {
                  showToast(err.message, 'error');
                }
              },
            });

            return el('div', { className: 'session-row' }, [
              el('div', {}, [
                el('div', { className: 'session-device' }, [
                  el('span', { text: s.deviceLabel }),
                  s.isCurrent ? el('span', { className: 'status-ok', text: ' · Current session' }) : null,
                ]),
                el('div', {
                  className: 'session-meta',
                  text: `IP ${s.ipAddress} · Signed in ${formatDateTime(s.createdAt)} · Expires ${formatDateOnly(s.expiresAt)}`,
                }),
              ]),
              revokeBtn,
            ]);
          })
        ),
  ]);
}

function buildSecuritySection(overview, actions) {
  const { user, sessions, recentActivity, stats } = overview;

  // Password Change Card
  const pwAlertSlot = el('div');
  const strengthWidget = createStrengthWidget();

  const currentPwPair = stats.hasPassword
    ? createPasswordInput({
        id: 'sec-current-pw',
        name: 'currentPassword',
        placeholder: 'Enter current password',
        autocomplete: 'current-password',
      })
    : null;

  const newPwPair = createPasswordInput({
    id: 'sec-new-pw',
    name: 'newPassword',
    placeholder: 'Create strong new password',
    autocomplete: 'new-password',
    onInput: () => strengthWidget.update(newPwPair.input.value),
  });

  const confirmPwPair = createPasswordInput({
    id: 'sec-confirm-pw',
    name: 'confirmNewPassword',
    placeholder: 'Confirm new password',
    autocomplete: 'new-password',
  });

  const pwSubmitBtn = el('button', {
    type: 'submit',
    className: 'btn btn-primary',
    text: stats.hasPassword ? 'Update password' : 'Set account password',
  });

  const pwForm = el('form', { className: 'form-stack', novalidate: true }, [
    currentPwPair
      ? el('div', { className: 'form-field' }, [
          el('label', { className: 'form-label', for: 'sec-current-pw', text: 'Current password' }),
          currentPwPair.wrap,
        ])
      : null,
    el('div', { className: 'form-field' }, [
      el('label', { className: 'form-label', for: 'sec-new-pw', text: 'New password' }),
      newPwPair.wrap,
      strengthWidget.root,
    ]),
    el('div', { className: 'form-field' }, [
      el('label', { className: 'form-label', for: 'sec-confirm-pw', text: 'Confirm new password' }),
      confirmPwPair.wrap,
    ]),
    el('div', {}, [pwSubmitBtn]),
  ]);

  pwForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    clearEl(pwAlertSlot);

    const pwRes = strengthWidget.update(newPwPair.input.value);
    if (!pwRes.isAcceptable) {
      pwAlertSlot.appendChild(
        createAlertBanner('error', 'New password must meet all complexity requirements.')
      );
      return;
    }
    if (newPwPair.input.value !== confirmPwPair.input.value) {
      pwAlertSlot.appendChild(createAlertBanner('error', 'New password confirmation does not match.'));
      return;
    }

    setButtonLoading(pwSubmitBtn, true, 'Updating...', stats.hasPassword ? 'Update password' : 'Set account password');
    try {
      const res = await apiRequest('/api/user/password', {
        method: 'PUT',
        body: {
          currentPassword: currentPwPair ? currentPwPair.input.value : undefined,
          newPassword: newPwPair.input.value,
        },
      });
      actions.onUserUpdated(res.user);
      pwAlertSlot.appendChild(createAlertBanner('success', res.message));
      if (currentPwPair) currentPwPair.input.value = '';
      newPwPair.input.value = '';
      confirmPwPair.input.value = '';
      strengthWidget.update('');
      showToast('Password updated.', 'success');
      await actions.reloadOverview();
    } catch (err) {
      pwAlertSlot.appendChild(createAlertBanner('error', err.message));
    } finally {
      setButtonLoading(pwSubmitBtn, false, 'Updating...', stats.hasPassword ? 'Update password' : 'Set account password');
    }
  });

  const passwordCard = el('section', { className: 'surface-card' }, [
    el('div', { className: 'section-header' }, [
      el('div', {}, [
        el('h2', { className: 'section-title', text: 'Password & strength' }),
        el('p', {
          className: 'section-subtitle tabular',
          text: stats.hasPassword
            ? `Current strength: ${STRENGTH_LABELS[user.passwordStrengthScore] || 'Configured'} · Last updated ${formatDateOnly(user.passwordUpdatedAt)}`
            : 'No local password configured yet.',
        }),
      ]),
    ]),
    pwAlertSlot,
    pwForm,
  ]);

  // Two-Factor Authentication Card (Real RFC 6238 TOTP)
  const twoFactorSlot = el('div');

  function renderTwoFactorDisabled() {
    clearEl(twoFactorSlot);
    const setupContainer = el('div');

    const startBtn = el('button', {
      type: 'button',
      className: 'btn btn-primary btn-sm',
      text: 'Set up 2FA authenticator',
      onClick: async () => {
        setButtonLoading(startBtn, true, 'Generating secret...', 'Set up 2FA authenticator');
        try {
          const setup = await apiRequest('/api/user/2fa/setup', { method: 'POST' });
          clearEl(setupContainer);

          const codeInput = el('input', {
            id: 'totp-confirm-code',
            type: 'text',
            className: 'form-input mono',
            placeholder: 'Enter 6-digit code from authenticator app',
            maxlength: '6',
          });
          const confirmBtn = el('button', {
            type: 'submit',
            className: 'btn btn-primary btn-sm',
            text: 'Verify & activate 2FA',
          });
          const errSlot = el('div');

          const qrBlock = setup.qrCodeDataUrl
            ? el('div', { className: 'totp-qr-frame' }, [
                el('img', {
                  src: setup.qrCodeDataUrl,
                  alt: 'Scan this QR code with your authenticator app',
                  referrerpolicy: 'no-referrer',
                }),
              ])
            : null;

          const confirmForm = el('form', { className: 'totp-setup-box' }, [
            errSlot,
            el('p', {
              className: 'section-subtitle',
              text: 'Scan this QR code with Google Authenticator, Authy, or 1Password, or enter the manual secret key below (30s, SHA-1).',
            }),
            el('div', { className: 'totp-qr-layout' }, [
              qrBlock,
              el('div', { className: 'totp-secret-details' }, [
                el('span', { className: 'form-label', text: 'Manual setup key' }),
                el('div', { className: 'secret-key-row' }, [
                  el('div', { className: 'secret-key-box', text: setup.secret }),
                  createCopyButton(setup.secret, {
                    label: 'Copy setup secret',
                    compact: true,
                    successMessage: '2FA secret key copied.',
                  }),
                ]),
                el('div', { className: 'form-label-row' }, [
                  el('span', { className: 'field-hint', text: 'Provisioning URI' }),
                  createCopyButton(setup.otpAuthUri, {
                    label: 'Copy URI',
                    compact: true,
                    successMessage: 'Provisioning URI copied.',
                  }),
                ]),
                el('div', {
                  className: 'field-hint mono',
                  style: 'word-break: break-all;',
                  text: setup.otpAuthUri,
                }),
              ]),
            ]),
            el('div', { className: 'form-field' }, [
              el('label', {
                className: 'form-label',
                for: 'totp-confirm-code',
                text: 'Confirm 6-digit authenticator code',
              }),
              codeInput,
            ]),
            el('div', {}, [confirmBtn]),
          ]);

          confirmForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            clearEl(errSlot);
            setButtonLoading(confirmBtn, true, 'Activating...', 'Verify & activate 2FA');
            try {
              const res = await apiRequest('/api/user/2fa/enable', {
                method: 'POST',
                body: { code: codeInput.value.trim() },
              });
              actions.onUserUpdated(res.user);
              showToast('Two-factor authentication is now active.', 'success');
              clearEl(twoFactorSlot);
              twoFactorSlot.appendChild(
                createAlertBanner(
                  'success',
                  'Two-factor authentication enabled. Save these single-use backup recovery codes in a secure password manager — they are shown only once:'
                )
              );
              twoFactorSlot.appendChild(
                el(
                  'div',
                  { className: 'backup-codes-grid', style: 'margin-bottom: 16px;' },
                  res.backupCodes.map((c) =>
                    el('div', { className: 'backup-code-item' }, [
                      el('span', { className: 'backup-code', text: c }),
                      createCopyButton(c, {
                        label: `Copy code ${c}`,
                        compact: true,
                        successMessage: 'Recovery code copied.',
                      }),
                    ])
                  )
                )
              );
              const downloadCodesBtn = el(
                'button',
                {
                  type: 'button',
                  className: 'btn btn-secondary btn-sm',
                  onClick: () => {
                    const text = [
                      'NEXUS AUTH — Two-Factor Recovery Codes',
                      `Account: ${user.email}`,
                      `Generated: ${new Date().toISOString()}`,
                      '',
                      'Each code can be used only once. Store securely.',
                      '',
                      ...res.backupCodes,
                      '',
                    ].join('\n');
                    triggerBlobDownload(
                      new Blob([text], { type: 'text/plain;charset=utf-8' }),
                      'nexus-auth-recovery-codes.txt'
                    );
                    showToast('Recovery codes downloaded.', 'success');
                  },
                },
                [svgIcon('download'), el('span', { text: 'Download (.txt)' })]
              );
              twoFactorSlot.appendChild(
                el('div', { className: 'backup-actions-row' }, [
                  createCopyButton(res.backupCodes.join('\n'), {
                    label: 'Copy all codes',
                    successMessage: 'All recovery codes copied.',
                  }),
                  downloadCodesBtn,
                  el('button', {
                    type: 'button',
                    className: 'btn btn-primary btn-sm',
                    text: 'Done',
                    onClick: () => actions.reloadOverview(),
                  }),
                ])
              );
            } catch (err) {
              errSlot.appendChild(createAlertBanner('error', err.message));
            } finally {
              setButtonLoading(confirmBtn, false, 'Activating...', 'Verify & activate 2FA');
            }
          });

          setupContainer.appendChild(confirmForm);
        } catch (err) {
          showToast(err.message, 'error');
        } finally {
          setButtonLoading(startBtn, false, 'Generating secret...', 'Set up 2FA authenticator');
        }
      },
    });

    twoFactorSlot.appendChild(
      el('div', { className: 'form-between', style: 'flex-wrap: wrap;' }, [
        buildStatusIndicator(false, 'Active', 'Not enabled'),
        startBtn,
      ])
    );
    twoFactorSlot.appendChild(setupContainer);
  }

  function renderTwoFactorEnabled() {
    clearEl(twoFactorSlot);
    const errSlot = el('div');
    const pwPair = stats.hasPassword
      ? createPasswordInput({
          id: 'disable-2fa-pw',
          name: 'currentPassword',
          placeholder: 'Current password',
          autocomplete: 'current-password',
        })
      : null;

    const codeInput = el('input', {
      id: 'disable-2fa-code',
      type: 'text',
      className: 'form-input mono',
      placeholder: 'Current 6-digit authenticator code',
      maxlength: '6',
    });

    const disableBtn = el('button', {
      type: 'submit',
      className: 'btn btn-danger btn-sm',
      text: 'Disable 2FA',
    });

    const form = el('form', { className: 'totp-setup-box' }, [
      errSlot,
      pwPair
        ? el('div', { className: 'form-field' }, [
            el('label', { className: 'form-label', for: 'disable-2fa-pw', text: 'Current password' }),
            pwPair.wrap,
          ])
        : null,
      el('div', { className: 'form-field' }, [
        el('label', { className: 'form-label', for: 'disable-2fa-code', text: 'Authenticator code' }),
        codeInput,
      ]),
      el('div', {}, [disableBtn]),
    ]);

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      clearEl(errSlot);
      const confirmed = await confirmDialog({
        title: 'Disable two-factor authentication?',
        message: 'Disabling 2FA lowers account protection to password-only verification.',
        confirmLabel: 'Disable 2FA',
        danger: true,
      });
      if (!confirmed) return;

      setButtonLoading(disableBtn, true, 'Disabling...', 'Disable 2FA');
      try {
        const res = await apiRequest('/api/user/2fa/disable', {
          method: 'POST',
          body: {
            currentPassword: pwPair ? pwPair.input.value : undefined,
            code: codeInput.value.trim(),
          },
        });
        actions.onUserUpdated(res.user);
        showToast('Two-factor authentication disabled.', 'info');
        await actions.reloadOverview();
      } catch (err) {
        errSlot.appendChild(createAlertBanner('error', err.message));
      } finally {
        setButtonLoading(disableBtn, false, 'Disabling...', 'Disable 2FA');
      }
    });

    twoFactorSlot.appendChild(
      el('div', { className: 'form-between', style: 'flex-wrap: wrap;' }, [
        buildStatusIndicator(true, 'TOTP 2FA is active', 'Disabled'),
        el('span', {
          className: 'field-hint tabular',
          text: `${stats.backupCodesRemaining ?? 0} backup code(s) remaining`,
        }),
      ])
    );
    twoFactorSlot.appendChild(form);
  }

  if (user.twoFactorEnabled) renderTwoFactorEnabled();
  else renderTwoFactorDisabled();

  const twoFactorCard = el('section', { className: 'surface-card' }, [
    el('div', { className: 'section-header' }, [
      el('div', {}, [
        el('h2', { className: 'section-title', text: 'Two-factor authentication (TOTP)' }),
        el('p', {
          className: 'section-subtitle',
          text: 'Require a time-based 6-digit authenticator code alongside your password when signing in.',
        }),
      ]),
    ]),
    twoFactorSlot,
  ]);

  const loginHistory = recentActivity.filter(
    (a) => a.category === 'auth' || a.eventType.includes('login') || a.eventType.includes('2fa')
  );

  const historyCard = el('section', { className: 'surface-card' }, [
    el('div', { className: 'section-header' }, [
      el('div', {}, [
        el('h2', { className: 'section-title', text: 'Login & security history' }),
        el('p', { className: 'section-subtitle', text: 'Recent authentication attempts and verification events' }),
      ]),
    ]),
    loginHistory.length === 0
      ? el('div', { className: 'empty-state', text: 'No authentication events recorded.' })
      : el('div', { className: 'data-table-wrap' }, [
          el('table', { className: 'data-table' }, [
            el('thead', {}, [
              el('tr', {}, [
                el('th', { text: 'Event' }),
                el('th', { text: 'Status' }),
                el('th', { text: 'IP Address' }),
                el('th', { text: 'Time' }),
              ]),
            ]),
            el(
              'tbody',
              {},
              loginHistory.map((item) =>
                el('tr', {}, [
                  el('td', { text: item.description }),
                  el('td', {}, [
                    el('span', {
                      className: `status-inline ${item.status === 'error' ? 'status-err' : 'status-ok'}`,
                      text: item.status === 'error' ? 'Failed' : 'Success',
                    }),
                  ]),
                  el('td', { className: 'mono', text: item.ipAddress }),
                  el('td', { className: 'tabular', text: formatDateTime(item.createdAt) }),
                ])
              )
            ),
          ]),
        ]),
  ]);

  return el('div', { className: 'stack-lg view-enter' }, [
    el('div', { className: 'page-header' }, [
      el('div', {}, [
        el('h1', { className: 'page-title', text: 'Security Center' }),
        el('p', {
          className: 'page-subtitle',
          text: 'Manage credentials, two-factor protection, active sessions, and authentication logs.',
        }),
      ]),
    ]),
    el('div', { className: 'dashboard-split' }, [passwordCard, twoFactorCard]),
    buildSessionsList(sessions, actions, true),
    historyCard,
  ]);
}

function buildSessionsSection(overview, actions) {
  return el('div', { className: 'stack-lg view-enter' }, [
    el('div', { className: 'page-header' }, [
      el('div', {}, [
        el('h1', { className: 'page-title', text: 'Active Sessions' }),
        el('p', {
          className: 'page-subtitle',
          text: 'Review every browser and device currently signed in to your account.',
        }),
      ]),
    ]),
    buildSessionsList(overview.sessions, actions, true),
  ]);
}

function buildActivitySection() {
  let activeFilter = 'all';
  let searchQuery = '';
  let searchDebounce = null;
  let activeRequestId = 0;

  const tableContainer = el('div');
  const countLabel = el('span', { className: 'result-count', text: '' });

  const searchInput = el('input', {
    id: 'activity-search-input',
    type: 'search',
    className: 'search-input',
    placeholder: 'Search event, IP address, or client…',
    'aria-label': 'Search activity log',
  });

  const clearSearchBtn = el(
    'button',
    {
      type: 'button',
      className: 'search-clear-btn',
      'aria-label': 'Clear search',
      style: 'display: none;',
    },
    [svgIcon('close')]
  );

  function updateClearVisibility() {
    clearSearchBtn.style.display = searchInput.value ? 'inline-flex' : 'none';
  }

  searchInput.addEventListener('input', () => {
    updateClearVisibility();
    if (searchDebounce) window.clearTimeout(searchDebounce);
    searchDebounce = window.setTimeout(() => {
      searchQuery = searchInput.value.trim();
      loadRows();
    }, 220);
  });

  clearSearchBtn.addEventListener('click', () => {
    searchInput.value = '';
    searchQuery = '';
    updateClearVisibility();
    loadRows();
    searchInput.focus();
  });

  const exportCsvBtn = el(
    'button',
    {
      type: 'button',
      className: 'btn btn-secondary btn-sm',
      onClick: async () => {
        exportCsvBtn.disabled = true;
        try {
          const qs = new URLSearchParams({ category: activeFilter });
          if (searchQuery) qs.set('search', searchQuery);
          const response = await fetch(`/api/user/activity/export?${qs.toString()}`, {
            credentials: 'same-origin',
          });
          if (!response.ok) {
            throw new Error('Could not export activity log.');
          }
          const blob = await response.blob();
          const dateTag = new Date().toISOString().slice(0, 10);
          triggerBlobDownload(blob, `nexus-auth-activity-${dateTag}.csv`);
          showToast('Activity log exported as CSV.', 'success');
        } catch (err) {
          showToast(err.message, 'error');
        } finally {
          exportCsvBtn.disabled = false;
        }
      },
    },
    [svgIcon('download'), el('span', { text: 'Export CSV' })]
  );

  const filterKeys = ['all', 'auth', 'security', 'account'];
  const filterButtons = [
    { key: 'all', label: 'All events' },
    { key: 'auth', label: 'Sign-ins' },
    { key: 'security', label: 'Security' },
    { key: 'account', label: 'Account' },
  ].map((tab) => {
    const btn = el('button', {
      type: 'button',
      className: `filter-tab ${tab.key === activeFilter ? 'active' : ''}`,
      text: tab.label,
      onClick: () => {
        activeFilter = tab.key;
        filterButtons.forEach((b, idx) => b.classList.toggle('active', filterKeys[idx] === activeFilter));
        loadRows();
      },
    });
    return btn;
  });

  async function loadRows() {
    const reqId = ++activeRequestId;
    clearEl(tableContainer);
    tableContainer.appendChild(el('div', { className: 'skeleton-line', style: 'width: 65%; margin: 18px 0;' }));
    try {
      const qs = new URLSearchParams({ category: activeFilter, limit: '100' });
      if (searchQuery) qs.set('search', searchQuery);
      const res = await apiRequest(`/api/user/activity?${qs.toString()}`);
      if (reqId !== activeRequestId) return;

      clearEl(tableContainer);
      const rows = res.activity || [];
      countLabel.textContent = `${rows.length} ${rows.length === 1 ? 'event' : 'events'}`;

      if (rows.length === 0) {
        tableContainer.appendChild(
          el('div', { className: 'empty-state' }, [
            el('p', {
              text: searchQuery
                ? `No events matched "${searchQuery}".`
                : 'No events match this filter yet.',
              style: 'margin: 0 0 12px 0;',
            }),
            searchQuery
              ? el('button', {
                  type: 'button',
                  className: 'btn btn-secondary btn-sm',
                  text: 'Clear search',
                  onClick: () => {
                    searchInput.value = '';
                    searchQuery = '';
                    updateClearVisibility();
                    loadRows();
                  },
                })
              : null,
          ])
        );
        return;
      }

      tableContainer.appendChild(
        el('div', { className: 'data-table-wrap' }, [
          el('table', { className: 'data-table' }, [
            el('thead', {}, [
              el('tr', {}, [
                el('th', { text: 'Description' }),
                el('th', { text: 'Category' }),
                el('th', { text: 'Status' }),
                el('th', { text: 'IP Address' }),
                el('th', { text: 'Timestamp' }),
              ]),
            ]),
            el(
              'tbody',
              {},
              rows.map((item) =>
                el('tr', {}, [
                  el('td', { text: item.description }),
                  el('td', { text: item.category }),
                  el('td', {}, [
                    el('span', {
                      className: `status-inline ${item.status === 'error' ? 'status-err' : 'status-ok'}`,
                      text: item.status === 'error' ? 'Blocked' : 'Completed',
                    }),
                  ]),
                  el('td', { className: 'mono', text: item.ipAddress }),
                  el('td', { className: 'tabular', text: formatDateTime(item.createdAt) }),
                ])
              )
            ),
          ]),
        ])
      );
    } catch (err) {
      if (reqId !== activeRequestId) return;
      clearEl(tableContainer);
      countLabel.textContent = '';
      tableContainer.appendChild(createAlertBanner('error', err.message));
    }
  }

  loadRows();

  return el('div', { className: 'stack-lg view-enter' }, [
    el('div', { className: 'page-header' }, [
      el('div', {}, [
        el('h1', { className: 'page-title', text: 'Activity Log' }),
        el('p', {
          className: 'page-subtitle',
          text: 'Search authentication events, profile updates, and security actions, or export them to CSV.',
        }),
      ]),
      exportCsvBtn,
    ]),
    el('section', { className: 'surface-card' }, [
      el('div', { className: 'activity-toolbar' }, [
        el('div', { className: 'search-input-wrap' }, [
          svgIcon('search', 'search-icon'),
          searchInput,
          clearSearchBtn,
        ]),
        el('div', { className: 'activity-toolbar-right' }, [
          countLabel,
          el('div', { className: 'filter-tabs' }, filterButtons),
        ]),
      ]),
      tableContainer,
    ]),
  ]);
}

function buildSettingsSection(overview, actions) {
  const settings = overview.user.settings || {};
  const toggles = [
    {
      key: 'notifyNewLogin',
      title: 'New sign-in notifications',
      desc: 'Record and notify when a session starts from a new browser or device.',
    },
    {
      key: 'notifyPasswordChange',
      title: 'Password change alerts',
      desc: 'Alert immediately whenever your password or recovery settings change.',
    },
    {
      key: 'notifyEmailChange',
      title: 'Email modification alerts',
      desc: 'Require verification and log alerts when your account email is updated.',
    },
    {
      key: 'defaultRememberMe',
      title: 'Prefer extended sessions',
      desc: 'Remember preferred 30-day session persistence setting across visits.',
    },
    {
      key: 'reducedMotion',
      title: 'Reduce interface animations',
      desc: 'Disable background particle drift and orbital animations.',
    },
  ];

  const inputs = {};
  const saveBtn = el('button', {
    type: 'button',
    className: 'btn btn-primary',
    text: 'Save preferences',
  });

  const rows = toggles.map((item) => {
    const checkbox = el('input', {
      id: `setting-${item.key}`,
      type: 'checkbox',
      className: 'checkbox-input',
      checked: Boolean(settings[item.key]),
    });
    inputs[item.key] = checkbox;

    return el('label', { className: 'setting-row', for: `setting-${item.key}`, style: 'cursor: pointer;' }, [
      el('div', {}, [
        el('div', { className: 'setting-title', text: item.title }),
        el('div', { className: 'setting-desc', text: item.desc }),
      ]),
      checkbox,
    ]);
  });

  saveBtn.addEventListener('click', async () => {
    const payload = {};
    for (const item of toggles) {
      payload[item.key] = inputs[item.key].checked;
    }

    setButtonLoading(saveBtn, true, 'Saving...', 'Save preferences');
    try {
      const res = await apiRequest('/api/user/settings', {
        method: 'PUT',
        body: payload,
      });
      actions.onUserUpdated(res.user);
      document.body.classList.toggle('reduced-motion', Boolean(res.user.settings?.reducedMotion));
      showToast('Account settings saved.', 'success');
    } catch (err) {
      showToast(err.message, 'error');
    } finally {
      setButtonLoading(saveBtn, false, 'Saving...', 'Save preferences');
    }
  });

  const user = overview.user;
  const hasPassword = Boolean(overview.stats?.hasPassword);

  const exportDataBtn = el(
    'button',
    {
      type: 'button',
      className: 'btn btn-secondary btn-sm',
      onClick: async () => {
        exportDataBtn.disabled = true;
        try {
          const response = await fetch('/api/user/export', { credentials: 'same-origin' });
          if (!response.ok) {
            throw new Error('Could not export account data.');
          }
          const blob = await response.blob();
          const dateTag = new Date().toISOString().slice(0, 10);
          triggerBlobDownload(blob, `nexus-auth-account-data-${dateTag}.json`);
          showToast('Account data archive downloaded.', 'success');
        } catch (err) {
          showToast(err.message, 'error');
        } finally {
          exportDataBtn.disabled = false;
        }
      },
    },
    [svgIcon('download'), el('span', { text: 'Export data (JSON)' })]
  );

  const dataPrivacyCard = el('section', { className: 'surface-card' }, [
    el('div', { className: 'action-row' }, [
      el('div', {}, [
        el('h2', { className: 'section-title', text: 'Data & privacy' }),
        el('p', {
          className: 'section-subtitle',
          text: 'Download a portable JSON archive of your profile, settings, sessions, and activity logs (excludes password hashes and secrets).',
        }),
      ]),
      exportDataBtn,
    ]),
  ]);

  const deleteAlertSlot = el('div');
  const confirmEmailInput = el('input', {
    id: 'delete-confirm-email',
    type: 'email',
    className: 'form-input',
    placeholder: user.email,
    autocomplete: 'off',
    required: true,
  });

  const deletePwPair = hasPassword
    ? createPasswordInput({
        id: 'delete-current-pw',
        name: 'currentPassword',
        placeholder: 'Enter current password to confirm',
        autocomplete: 'current-password',
      })
    : null;

  const deleteAccountBtn = el(
    'button',
    {
      type: 'submit',
      className: 'btn btn-danger btn-sm',
    },
    [svgIcon('trash'), el('span', { text: 'Delete account permanently' })]
  );

  const deleteForm = el('form', { className: 'danger-form', novalidate: true }, [
    deleteAlertSlot,
    el('div', { className: 'form-field' }, [
      el('label', {
        className: 'form-label',
        for: 'delete-confirm-email',
        text: `Type "${user.email}" to confirm`,
      }),
      confirmEmailInput,
    ]),
    deletePwPair
      ? el('div', { className: 'form-field' }, [
          el('label', {
            className: 'form-label',
            for: 'delete-current-pw',
            text: 'Current password',
          }),
          deletePwPair.wrap,
        ])
      : null,
    el('div', {}, [deleteAccountBtn]),
  ]);

  deleteForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    clearEl(deleteAlertSlot);

    const typedEmail = confirmEmailInput.value.trim().toLowerCase();
    if (typedEmail !== user.email.toLowerCase()) {
      deleteAlertSlot.appendChild(
        createAlertBanner('error', `Please enter your exact email address (${user.email}) to proceed.`)
      );
      confirmEmailInput.focus();
      return;
    }
    if (deletePwPair && !deletePwPair.input.value) {
      deleteAlertSlot.appendChild(
        createAlertBanner('error', 'Enter your current password to verify account deletion.')
      );
      deletePwPair.input.focus();
      return;
    }

    const confirmed = await confirmDialog({
      title: 'Permanently delete your account?',
      message:
        'This action cannot be undone. Your profile, active sessions, recovery tokens, and activity history will be erased immediately.',
      confirmLabel: 'Delete forever',
      danger: true,
    });
    if (!confirmed) return;

    setButtonLoading(deleteAccountBtn, true, 'Deleting account...', 'Delete account permanently');
    try {
      await apiRequest('/api/user/account', {
        method: 'DELETE',
        body: {
          confirmEmail: typedEmail,
          currentPassword: deletePwPair ? deletePwPair.input.value : undefined,
        },
      });
      showToast('Your account has been permanently deleted.', 'info');
      actions.onLoggedOut();
    } catch (err) {
      deleteAlertSlot.appendChild(createAlertBanner('error', err.message));
      setButtonLoading(deleteAccountBtn, false, 'Deleting account...', 'Delete account permanently');
    }
  });

  const dangerCard = el('section', { className: 'surface-card danger-surface' }, [
    el('div', {}, [
      el('h2', { className: 'section-title danger-title', text: 'Danger zone' }),
      el('p', {
        className: 'section-subtitle',
        text: 'Permanently delete your NEXUS AUTH account and all associated sessions, tokens, and audit records.',
      }),
    ]),
    deleteForm,
  ]);

  return el('div', { className: 'stack-lg view-enter' }, [
    el('div', { className: 'page-header' }, [
      el('div', {}, [
        el('h1', { className: 'page-title', text: 'Settings' }),
        el('p', {
          className: 'page-subtitle',
          text: 'Configure security notification preferences, export your data, or remove your account.',
        }),
      ]),
    ]),
    el('section', { className: 'surface-card' }, [
      el('div', { className: 'stack-lg' }, [
        el('div', {}, rows),
        el('div', {}, [saveBtn]),
      ]),
    ]),
    dataPrivacyCard,
    dangerCard,
  ]);
}

export function renderDashboardView(root, route, state, actions) {
  clearEl(root);

  let sidebarOpen = false;
  const currentUser = state.user;
  const activeNav = NAV_ITEMS.find((item) => item.path === route) || NAV_ITEMS[0];

  const sidebar = el('aside', { className: 'sidebar', 'aria-label': 'Workspace navigation' });
  const backdrop = el('div', { className: 'sidebar-backdrop' });

  function setSidebar(open) {
    sidebarOpen = open;
    sidebar.classList.toggle('open', open);
    backdrop.classList.toggle('open', open);
  }

  backdrop.addEventListener('click', () => setSidebar(false));

  const navButtons = NAV_ITEMS.map((item) =>
    el(
      'button',
      {
        type: 'button',
        className: `nav-item ${item.path === activeNav.path ? 'active' : ''}`,
        onClick: () => {
          setSidebar(false);
          actions.navigate(item.path);
        },
      },
      [svgIcon(item.icon), el('span', { text: item.label })]
    )
  );

  const sidebarLogoutBtn = el(
    'button',
    {
      type: 'button',
      className: 'btn btn-secondary btn-sm btn-block',
      onClick: () => actions.logout(),
    },
    [svgIcon('logout'), el('span', { text: 'Sign out' })]
  );

  sidebar.appendChild(
    el('div', { className: 'sidebar-top' }, [
      el('div', { className: 'sidebar-brand-row' }, [
        createBrandLockup(),
        el(
          'button',
          {
            type: 'button',
            className: 'password-toggle close-sidebar-btn',
            'aria-label': 'Close navigation menu',
            style: 'position: static; transform: none;',
            onClick: () => setSidebar(false),
          },
          [svgIcon('close')]
        ),
      ]),
      el('nav', { className: 'sidebar-nav' }, navButtons),
    ])
  );

  sidebar.appendChild(
    el('div', { className: 'sidebar-footer' }, [
      el('div', { className: 'sidebar-user-card' }, [
        renderAvatar(currentUser, 'avatar-sm'),
        el('div', { className: 'sidebar-user-meta' }, [
          el('div', { className: 'sidebar-user-name', text: currentUser.fullName }),
          el('div', { className: 'sidebar-user-email', text: currentUser.email }),
        ]),
      ]),
      sidebarLogoutBtn,
    ])
  );

  const contentArea = el('div', { className: 'workspace-content' });

  const topbar = el('header', { className: 'workspace-topbar' }, [
    el('div', { className: 'topbar-left' }, [
      el(
        'button',
        {
          type: 'button',
          className: 'mobile-menu-btn',
          'aria-label': 'Open navigation menu',
          onClick: () => setSidebar(!sidebarOpen),
        },
        [svgIcon('menu')]
      ),
      el('div', { className: 'breadcrumb' }, [
        el('span', { text: 'NEXUS AUTH' }),
        el('span', { text: '/' }),
        el('span', { className: 'breadcrumb-current', text: activeNav.label }),
      ]),
    ]),
    el('button', {
      type: 'button',
      className: 'btn btn-secondary btn-sm',
      text: 'Sign out',
      onClick: () => actions.logout(),
    }),
  ]);

  const mainViewport = el('main', { className: 'workspace-main' }, [topbar, contentArea]);
  const shell = el('div', { className: 'workspace-shell' }, [backdrop, sidebar, mainViewport]);
  root.appendChild(shell);

  function renderSectionContent(overview) {
    clearEl(contentArea);
    if (route === '/profile') {
      contentArea.appendChild(buildProfileSection(overview, actions));
    } else if (route === '/security') {
      contentArea.appendChild(buildSecuritySection(overview, actions));
    } else if (route === '/dashboard/sessions') {
      contentArea.appendChild(buildSessionsSection(overview, actions));
    } else if (route === '/dashboard/activity') {
      contentArea.appendChild(buildActivitySection());
    } else if (route === '/dashboard/settings') {
      contentArea.appendChild(buildSettingsSection(overview, actions));
    } else {
      contentArea.appendChild(buildOverviewSection(overview, actions));
    }
  }

  if (state.overview) {
    renderSectionContent(state.overview);
  } else {
    contentArea.appendChild(renderSkeletonWorkspace());
    actions.reloadOverview().then((fresh) => {
      if (fresh) renderSectionContent(fresh);
    });
  }
}
