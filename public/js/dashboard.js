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
import { openCommandPalette } from './commandPalette.js';
import { formatDateOnly, formatDateTime, validateEmail, validateFullName } from './validation.js';
import { createPasskeyCredential, isWebAuthnSupported } from './webauthn.js';

const NAV_ITEMS = [
  { path: '/dashboard', label: 'Overview', icon: 'overview' },
  { path: '/profile', label: 'Profile', icon: 'profile' },
  { path: '/security', label: 'Security', icon: 'security' },
  { path: '/dashboard/sessions', label: 'Sessions', icon: 'sessions' },
  { path: '/dashboard/activity', label: 'Activity', icon: 'activity' },
  { path: '/dashboard/tokens', label: 'API Tokens', icon: 'key' },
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
      el('div', { className: 'metric-label', text: 'Multi-factor & passkeys' }),
      el('div', {
        className: 'metric-value',
        text: user.twoFactorEnabled && (stats.passkeysCount || 0) > 0
          ? 'TOTP + Passkey'
          : (stats.passkeysCount || 0) > 0
            ? `${stats.passkeysCount} ${stats.passkeysCount === 1 ? 'Passkey' : 'Passkeys'}`
            : user.twoFactorEnabled
              ? 'TOTP Active'
              : 'Password Only',
      }),
      el('div', { className: 'metric-meta' }, [
        buildStatusIndicator(
          user.twoFactorEnabled || (stats.passkeysCount || 0) > 0,
          user.twoFactorEnabled && (stats.passkeysCount || 0) > 0
            ? 'Biometric & TOTP active'
            : (stats.passkeysCount || 0) > 0
              ? 'Biometric sign-in ready'
              : 'TOTP active',
          'Recommended in Security'
        ),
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
        el('span', { className: 'kv-key', text: 'Active API tokens' }),
        el('span', { className: 'kv-val kv-val-inline' }, [
          el('span', { className: 'tabular', text: String(stats.activeTokensCount || 0) }),
          el('button', {
            type: 'button',
            className: 'btn btn-ghost btn-sm',
            text: 'Manage',
            style: 'min-height: 28px; padding: 2px 8px;',
            onClick: () => actions.navigate('/dashboard/tokens'),
          }),
        ]),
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

  const passkeysCard = buildPasskeysCard(overview, actions);

  const loginHistory = recentActivity.filter(
    (a) =>
      a.category === 'auth' ||
      a.eventType.includes('login') ||
      a.eventType.includes('2fa') ||
      a.eventType.includes('passkey')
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
          text: 'Manage passwords, passkeys, two-factor protection, active sessions, and authentication logs.',
        }),
      ]),
    ]),
    passkeysCard,
    el('div', { className: 'dashboard-split' }, [passwordCard, twoFactorCard]),
    buildSessionsList(sessions, actions, true),
    historyCard,
  ]);
}

function buildPasskeysCard(overview, actions) {
  const passkeys = overview.passkeys || [];
  const supported = isWebAuthnSupported();
  const alertSlot = el('div');

  const nameInput = el('input', {
    id: 'passkey-name-input',
    type: 'text',
    className: 'form-input',
    placeholder: 'e.g. MacBook Touch ID, iPhone Face ID, YubiKey 5',
    maxlength: '60',
    disabled: !supported,
  });

  const registerBtn = el(
    'button',
    {
      type: 'submit',
      className: 'btn btn-primary btn-sm',
      disabled: !supported,
    },
    [svgIcon('fingerprint'), el('span', { text: 'Register passkey' })]
  );

  const setRegisterLoading = (loading) => {
    registerBtn.disabled = loading || !supported;
    clearEl(registerBtn);
    if (loading) {
      registerBtn.appendChild(el('span', { className: 'btn-spinner', 'aria-hidden': 'true' }));
      registerBtn.appendChild(el('span', { text: 'Waiting for device...' }));
    } else {
      registerBtn.appendChild(svgIcon('fingerprint'));
      registerBtn.appendChild(el('span', { text: 'Register passkey' }));
    }
  };

  const addForm = el('form', { className: 'passkey-register-form', novalidate: true }, [
    el('div', { className: 'passkey-name-field' }, [
      el('label', { className: 'form-label', for: 'passkey-name-input', text: 'Passkey label' }),
      nameInput,
    ]),
    registerBtn,
  ]);

  addForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    clearEl(alertSlot);
    if (!supported) {
      alertSlot.appendChild(
        createAlertBanner('info', 'Passkeys require a modern browser on HTTPS or localhost.')
      );
      return;
    }

    const label = nameInput.value.trim() || 'My Passkey';
    if (label.length > 60 || /[<>]/.test(label)) {
      alertSlot.appendChild(
        createAlertBanner('error', 'Passkey name must be 60 characters or fewer without angle brackets.')
      );
      return;
    }

    setRegisterLoading(true);
    try {
      const optsRes = await apiRequest('/api/user/passkeys/register/options', {
        method: 'POST',
        body: { name: label },
      });
      const attestation = await createPasskeyCredential(optsRes.options);
      const savedRes = await apiRequest('/api/user/passkeys/register/verify', {
        method: 'POST',
        body: {
          challengeToken: optsRes.challengeToken,
          response: attestation,
          name: label,
        },
      });
      nameInput.value = '';
      showToast(savedRes.message, 'success');
      await actions.reloadOverview();
    } catch (err) {
      alertSlot.appendChild(createAlertBanner('error', err.message));
    } finally {
      setRegisterLoading(false);
    }
  });

  const listNode = passkeys.length === 0
    ? el('div', {
        className: 'empty-state',
        text: 'No passkeys registered yet. Add Face ID, Touch ID, Windows Hello, or a hardware key for fast biometric sign-in.',
      })
    : el(
        'div',
        { className: 'passkey-list' },
        passkeys.map((pk) => {
          const rowSlot = el('div', { className: 'passkey-row' });
          const syncLabel = pk.deviceType === 'multiDevice'
            ? pk.backedUp ? 'Synced passkey' : 'Multi-device passkey'
            : 'Device-bound security key';

          function renderDisplayRow() {
            clearEl(rowSlot);
            const metaText = `${syncLabel} · Added ${formatDateOnly(pk.createdAt)}${
              pk.lastUsedAt ? ` · Last used ${formatDateTime(pk.lastUsedAt)}` : ' · Never used'
            }`;

            const renameBtn = el(
              'button',
              {
                type: 'button',
                className: 'btn btn-secondary btn-sm',
                onClick: renderRenameRow,
              },
              [svgIcon('edit'), el('span', { text: 'Rename' })]
            );

            const removeBtn = el('button', {
              type: 'button',
              className: 'btn btn-danger btn-sm',
              text: 'Remove',
              onClick: async () => {
                const confirmed = await confirmDialog({
                  title: `Remove passkey "${pk.name}"?`,
                  message: 'This device will no longer be able to sign in with this passkey. Your password and TOTP authenticator remain active.',
                  confirmLabel: 'Remove passkey',
                  danger: true,
                });
                if (!confirmed) return;
                try {
                  const res = await apiRequest(`/api/user/passkeys/${encodeURIComponent(pk.id)}`, {
                    method: 'DELETE',
                  });
                  showToast(res.message, 'info');
                  await actions.reloadOverview();
                } catch (err) {
                  showToast(err.message, 'error');
                }
              },
            });

            rowSlot.appendChild(
              el('div', { className: 'passkey-info' }, [
                el('div', { className: 'passkey-title-row' }, [
                  svgIcon('fingerprint', 'passkey-row-icon'),
                  el('span', { className: 'session-device', text: pk.name }),
                ]),
                el('div', { className: 'session-meta', text: metaText }),
                el('div', { className: 'passkey-id-row' }, [
                  el('span', {
                    className: 'mono field-hint',
                    title: pk.credentialId,
                    text: `ID: ${pk.credentialId.slice(0, 20)}…`,
                  }),
                  createCopyButton(pk.credentialId, {
                    label: `Copy credential ID for ${pk.name}`,
                    compact: true,
                    successMessage: 'Credential ID copied.',
                  }),
                ]),
              ])
            );
            rowSlot.appendChild(
              el('div', { className: 'passkey-actions' }, [renameBtn, removeBtn])
            );
          }

          function renderRenameRow() {
            clearEl(rowSlot);
            const editInput = el('input', {
              type: 'text',
              className: 'form-input',
              value: pk.name,
              maxlength: '60',
              'aria-label': 'New passkey name',
            });
            const saveBtn = el('button', {
              type: 'submit',
              className: 'btn btn-primary btn-sm',
              text: 'Save',
            });
            const cancelBtn = el('button', {
              type: 'button',
              className: 'btn btn-secondary btn-sm',
              text: 'Cancel',
              onClick: renderDisplayRow,
            });
            const editForm = el('form', { className: 'passkey-rename-form' }, [
              editInput,
              el('div', { className: 'passkey-actions' }, [cancelBtn, saveBtn]),
            ]);
            editForm.addEventListener('submit', async (e) => {
              e.preventDefault();
              const nextName = editInput.value.trim();
              if (!nextName) return;
              setButtonLoading(saveBtn, true, 'Saving...', 'Save');
              try {
                const res = await apiRequest(`/api/user/passkeys/${encodeURIComponent(pk.id)}`, {
                  method: 'PATCH',
                  body: { name: nextName },
                });
                showToast(res.message, 'success');
                await actions.reloadOverview();
              } catch (err) {
                showToast(err.message, 'error');
              } finally {
                setButtonLoading(saveBtn, false, 'Saving...', 'Save');
              }
            });
            rowSlot.appendChild(editForm);
            window.setTimeout(() => editInput.focus(), 10);
          }

          renderDisplayRow();
          return rowSlot;
        })
      );

  return el('section', { className: 'surface-card' }, [
    el('div', { className: 'section-header' }, [
      el('div', {}, [
        el('h2', { className: 'section-title', text: 'Passkeys & biometric sign-in' }),
        el('p', {
          className: 'section-subtitle',
          text: 'Use Face ID, Touch ID, Windows Hello, or a FIDO2 security key to sign in without typing your password.',
        }),
      ]),
      buildStatusIndicator(
        passkeys.length > 0,
        `${passkeys.length} registered`,
        'None registered'
      ),
    ]),
    !supported
      ? createAlertBanner(
          'info',
          'Passkeys are unavailable in this browser context. Open NEXUS AUTH over HTTPS or localhost in a WebAuthn-capable browser to enroll a device.'
        )
      : null,
    alertSlot,
    addForm,
    el('div', { className: 'passkey-list-wrap' }, [listNode]),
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

function buildTokensSection() {
  const params = new URLSearchParams(window.location.search);
  let formVisible = params.get('create') === '1';

  const revealSlot = el('div');
  const formSlot = el('div');
  const listSlot = el('div');
  const countLabel = el('span', { className: 'result-count', text: '' });

  let availableScopes = [
    { id: 'profile:read', label: 'Read profile', description: 'View account profile details and overview summary.' },
    { id: 'sessions:read', label: 'Read sessions', description: 'List active authenticated browsers and devices.' },
    { id: 'sessions:revoke', label: 'Revoke sessions', description: 'Terminate active device sessions remotely.' },
    { id: 'activity:read', label: 'Read activity logs', description: 'Query and export account audit events.' },
    { id: 'passkeys:read', label: 'Read passkeys', description: 'List registered passkey metadata (never exposes keys).' },
    { id: 'account:export', label: 'Export account data', description: 'Download the portable JSON account archive.' },
  ];

  const toggleCreateBtn = el(
    'button',
    {
      type: 'button',
      className: 'btn btn-primary btn-sm',
      onClick: () => {
        formVisible = !formVisible;
        renderCreateForm();
      },
    },
    [svgIcon('plus'), el('span', { text: 'New API token' })]
  );

  function renderOneTimeReveal(createdToken, plainToken) {
    clearEl(revealSlot);
    const sampleEndpoint = createdToken.scopes.includes('profile:read')
      ? '/api/auth/me'
      : createdToken.scopes.includes('sessions:read')
        ? '/api/user/sessions'
        : createdToken.scopes.includes('activity:read')
          ? '/api/user/activity'
          : createdToken.scopes.includes('passkeys:read')
            ? '/api/user/passkeys'
            : createdToken.scopes.includes('account:export')
              ? '/api/user/export'
              : '/api/auth/me';

    const curlSnippet = `curl -H "Authorization: Bearer ${plainToken}" \\\n  ${window.location.origin}${sampleEndpoint}`;

    const dismissBtn = el('button', {
      type: 'button',
      className: 'btn btn-secondary btn-sm',
      text: 'Done',
      onClick: () => clearEl(revealSlot),
    });

    revealSlot.appendChild(
      el('section', { className: 'surface-card token-reveal-card' }, [
        createAlertBanner(
          'success',
          `Token "${createdToken.name}" created. Copy it now — for your security, this secret is stored only as a SHA-256 hash and cannot be shown again.`
        ),
        el('div', { className: 'stack-lg', style: 'gap: 14px;' }, [
          el('div', { className: 'form-field' }, [
            el('div', { className: 'form-label-row' }, [
              el('span', { className: 'form-label', text: 'Personal access token' }),
              createCopyButton(plainToken, {
                label: 'Copy token',
                successMessage: 'API token copied to clipboard.',
              }),
            ]),
            el('div', { className: 'secret-key-box', text: plainToken }),
          ]),
          el('div', { className: 'form-field' }, [
            el('div', { className: 'form-label-row' }, [
              el('span', { className: 'form-label', text: 'Quick start example' }),
              createCopyButton(curlSnippet, {
                label: 'Copy curl command',
                compact: true,
                successMessage: 'cURL snippet copied.',
              }),
            ]),
            el('pre', { className: 'code-snippet mono', text: curlSnippet }),
          ]),
          el('div', { className: 'backup-actions-row' }, [dismissBtn]),
        ]),
      ])
    );
  }

  function renderCreateForm() {
    clearEl(formSlot);
    if (!formVisible) return;

    const alertSlot = el('div');
    const nameInput = el('input', {
      id: 'token-name-input',
      type: 'text',
      className: 'form-input',
      placeholder: 'e.g. CI Audit Collector, Monitoring Script',
      maxlength: '60',
      required: true,
    });

    const expirySelect = el(
      'select',
      { id: 'token-expiry-select', className: 'form-input' },
      [
        el('option', { value: '7', text: '7 days' }),
        el('option', { value: '30', text: '30 days (recommended)', selected: 'selected' }),
        el('option', { value: '90', text: '90 days' }),
        el('option', { value: '365', text: '1 year' }),
        el('option', { value: 'never', text: 'No expiration' }),
      ]
    );
    expirySelect.value = '30';

    const scopeCheckboxes = availableScopes.map((scope) => {
      const cb = el('input', {
        type: 'checkbox',
        id: `scope-${scope.id}`,
        className: 'checkbox-input',
        value: scope.id,
        checked: scope.id === 'profile:read',
      });
      return {
        scope,
        cb,
        row: el('label', { className: 'scope-option', for: `scope-${scope.id}` }, [
          cb,
          el('div', { className: 'scope-copy' }, [
            el('span', { className: 'scope-id mono', text: scope.id }),
            el('span', { className: 'scope-desc', text: scope.description }),
          ]),
        ]),
      };
    });

    const submitBtn = el('button', {
      type: 'submit',
      className: 'btn btn-primary btn-sm',
      text: 'Generate token',
    });

    const cancelBtn = el('button', {
      type: 'button',
      className: 'btn btn-secondary btn-sm',
      text: 'Cancel',
      onClick: () => {
        formVisible = false;
        renderCreateForm();
      },
    });

    const form = el('form', { className: 'form-stack', novalidate: true }, [
      alertSlot,
      el('div', { className: 'token-form-grid' }, [
        el('div', { className: 'form-field' }, [
          el('label', { className: 'form-label', for: 'token-name-input', text: 'Token name' }),
          nameInput,
        ]),
        el('div', { className: 'form-field' }, [
          el('label', { className: 'form-label', for: 'token-expiry-select', text: 'Expiration' }),
          expirySelect,
        ]),
      ]),
      el('div', { className: 'form-field' }, [
        el('span', { className: 'form-label', text: 'Permission scopes' }),
        el('div', { className: 'scope-grid' }, scopeCheckboxes.map((item) => item.row)),
        el('span', {
          className: 'field-hint',
          text: 'API tokens cannot change passwords, manage 2FA/passkeys, create other tokens, or delete your account.',
        }),
      ]),
      el('div', { className: 'backup-actions-row' }, [submitBtn, cancelBtn]),
    ]);

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      clearEl(alertSlot);

      const selectedScopes = scopeCheckboxes.filter((s) => s.cb.checked).map((s) => s.scope.id);
      if (!nameInput.value.trim()) {
        alertSlot.appendChild(createAlertBanner('error', 'Enter a descriptive name for this token.'));
        nameInput.focus();
        return;
      }
      if (selectedScopes.length === 0) {
        alertSlot.appendChild(createAlertBanner('error', 'Select at least one permission scope.'));
        return;
      }

      setButtonLoading(submitBtn, true, 'Generating...', 'Generate token');
      try {
        const expiryVal = expirySelect.value === 'never' ? null : Number(expirySelect.value);
        const res = await apiRequest('/api/user/tokens', {
          method: 'POST',
          body: {
            name: nameInput.value.trim(),
            scopes: selectedScopes,
            expiresInDays: expiryVal,
          },
        });
        formVisible = false;
        renderCreateForm();
        renderOneTimeReveal(res.token, res.plainToken);
        showToast('API token created.', 'success');
        await loadTokens();
      } catch (err) {
        alertSlot.appendChild(createAlertBanner('error', err.message));
      } finally {
        setButtonLoading(submitBtn, false, 'Generating...', 'Generate token');
      }
    });

    formSlot.appendChild(
      el('section', { className: 'surface-card' }, [
        el('div', { className: 'section-header' }, [
          el('div', {}, [
            el('h2', { className: 'section-title', text: 'Create scoped API token' }),
            el('p', {
              className: 'section-subtitle',
              text: 'Grant least-privilege Bearer access to specific NEXUS AUTH endpoints.',
            }),
          ]),
        ]),
        form,
      ])
    );
    window.setTimeout(() => nameInput.focus(), 10);
  }

  async function loadTokens() {
    clearEl(listSlot);
    listSlot.appendChild(el('div', { className: 'skeleton-line', style: 'width: 60%; margin: 18px 0;' }));
    try {
      const res = await apiRequest('/api/user/tokens');
      if (Array.isArray(res.availableScopes) && res.availableScopes.length > 0) {
        availableScopes = res.availableScopes;
      }
      const tokens = res.tokens || [];
      const activeCount = tokens.filter((t) => t.status === 'active').length;
      countLabel.textContent = `${activeCount} active · ${tokens.length} total`;

      clearEl(listSlot);
      if (tokens.length === 0) {
        listSlot.appendChild(
          el('div', {
            className: 'empty-state',
            text: 'No API tokens issued yet. Create a scoped personal access token to automate session auditing or profile lookups.',
          })
        );
        return;
      }

      listSlot.appendChild(
        el(
          'div',
          { className: 'token-list' },
          tokens.map((tok) => {
            const statusClass =
              tok.status === 'active'
                ? 'status-ok'
                : tok.status === 'expired'
                  ? 'status-warn'
                  : 'status-err';
            const statusLabel =
              tok.status === 'active' ? 'Active' : tok.status === 'expired' ? 'Expired' : 'Revoked';

            const expiryMeta = tok.expiresAt
              ? tok.status === 'expired'
                ? `Expired ${formatDateOnly(tok.expiresAt)}`
                : `Expires ${formatDateOnly(tok.expiresAt)}`
              : 'Never expires';

            const lastUsedMeta = tok.lastUsedAt
              ? `Last used ${formatDateTime(tok.lastUsedAt)}${tok.lastUsedIp ? ` (${tok.lastUsedIp})` : ''}`
              : 'Never used';

            const actionBtn =
              tok.status === 'active'
                ? el('button', {
                    type: 'button',
                    className: 'btn btn-danger btn-sm',
                    text: 'Revoke',
                    onClick: async () => {
                      const confirmed = await confirmDialog({
                        title: `Revoke "${tok.name}"?`,
                        message: 'Any script or client using this Bearer token will immediately receive 401 Unauthorized responses.',
                        confirmLabel: 'Revoke token',
                        danger: true,
                      });
                      if (!confirmed) return;
                      try {
                        const r = await apiRequest(`/api/user/tokens/${encodeURIComponent(tok.id)}/revoke`, {
                          method: 'POST',
                        });
                        showToast(r.message, 'info');
                        await loadTokens();
                      } catch (err) {
                        showToast(err.message, 'error');
                      }
                    },
                  })
                : el(
                    'button',
                    {
                      type: 'button',
                      className: 'btn btn-secondary btn-sm',
                      onClick: async () => {
                        const confirmed = await confirmDialog({
                          title: `Delete record "${tok.name}"?`,
                          message: 'Remove this inactive token entry from your list.',
                          confirmLabel: 'Delete record',
                          danger: true,
                        });
                        if (!confirmed) return;
                        try {
                          const r = await apiRequest(`/api/user/tokens/${encodeURIComponent(tok.id)}`, {
                            method: 'DELETE',
                          });
                          showToast(r.message, 'info');
                          await loadTokens();
                        } catch (err) {
                          showToast(err.message, 'error');
                        }
                      },
                    },
                    [svgIcon('trash'), el('span', { text: 'Delete' })]
                  );

            return el('div', { className: 'token-row' }, [
              el('div', { className: 'token-info' }, [
                el('div', { className: 'token-title-row' }, [
                  el('span', { className: 'session-device', text: tok.name }),
                  el('span', { className: `status-inline ${statusClass}`, text: `· ${statusLabel}` }),
                ]),
                el('div', { className: 'token-meta-row' }, [
                  el('span', { className: 'mono field-hint', text: `${tok.tokenPrefix}…` }),
                  el('span', { className: 'field-hint', text: `· Created ${formatDateOnly(tok.createdAt)} · ${expiryMeta}` }),
                ]),
                el('div', { className: 'field-hint', text: lastUsedMeta }),
                el('div', {
                  className: 'token-scopes-line mono',
                  text: `Scopes: ${tok.scopes.join(', ')}`,
                }),
              ]),
              el('div', { className: 'passkey-actions' }, [actionBtn]),
            ]);
          })
        )
      );
    } catch (err) {
      clearEl(listSlot);
      listSlot.appendChild(createAlertBanner('error', err.message));
    }
  }

  renderCreateForm();
  loadTokens();

  return el('div', { className: 'stack-lg view-enter' }, [
    el('div', { className: 'page-header' }, [
      el('div', {}, [
        el('h1', { className: 'page-title', text: 'API Tokens' }),
        el('p', {
          className: 'page-subtitle',
          text: 'Issue scoped Bearer tokens for scripts and integrations. Secrets are hashed with SHA-256 and displayed only once.',
        }),
      ]),
      toggleCreateBtn,
    ]),
    revealSlot,
    formSlot,
    el('section', { className: 'surface-card' }, [
      el('div', { className: 'section-header' }, [
        el('div', {}, [
          el('h2', { className: 'section-title', text: 'Issued tokens' }),
          el('p', {
            className: 'section-subtitle',
            text: 'Use Authorization: Bearer <token> on matching scoped API endpoints.',
          }),
        ]),
        countLabel,
      ]),
      listSlot,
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
    el('div', { className: 'topbar-actions' }, [
      el(
        'button',
        {
          type: 'button',
          className: 'cmd-trigger-btn',
          'aria-label': 'Open command palette',
          onClick: () => openCommandPalette(),
        },
        [
          svgIcon('search', 'cmd-trigger-icon'),
          el('span', { className: 'cmd-trigger-label', text: 'Quick jump…' }),
          el('kbd', { className: 'cmd-kbd', text: 'Ctrl K' }),
        ]
      ),
      el('button', {
        type: 'button',
        className: 'btn btn-secondary btn-sm',
        text: 'Sign out',
        onClick: () => actions.logout(),
      }),
    ]),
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
    } else if (route === '/dashboard/tokens') {
      contentArea.appendChild(buildTokensSection());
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
