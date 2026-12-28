import {
  clearEl,
  createAlertBanner,
  createPasswordInput,
  el,
  setButtonLoading,
  showToast,
  svgIcon,
} from './ui.js';

export function promptStepUpVerification(methods = {}, submitStepUp) {
  return new Promise((resolve) => {
    const root = document.getElementById('modal-root');
    if (!root) {
      resolve(false);
      return;
    }

    const canPassword = Boolean(methods.password);
    const canTotp = Boolean(methods.totp);
    let activeMethod = canTotp && !canPassword ? 'totp' : 'password';

    const errSlot = el('div');
    const pwPair = canPassword
      ? createPasswordInput({
          id: 'step-up-password',
          name: 'stepUpPassword',
          placeholder: 'Enter your current password',
          autocomplete: 'current-password',
        })
      : null;

    const totpInput = canTotp
      ? el('input', {
          id: 'step-up-totp',
          type: 'text',
          className: 'form-input mono',
          placeholder: '6-digit authenticator code',
          maxlength: '6',
          autocomplete: 'one-time-code',
        })
      : null;

    const fieldSlot = el('div', { className: 'form-field' });
    const modeTabsSlot = el('div');

    function renderInputField() {
      clearEl(fieldSlot);
      if (activeMethod === 'totp' && totpInput) {
        fieldSlot.appendChild(
          el('label', { className: 'form-label', for: 'step-up-totp', text: 'Authenticator code' })
        );
        fieldSlot.appendChild(totpInput);
        window.setTimeout(() => totpInput.focus(), 10);
      } else if (pwPair) {
        fieldSlot.appendChild(
          el('label', { className: 'form-label', for: 'step-up-password', text: 'Account password' })
        );
        fieldSlot.appendChild(pwPair.wrap);
        window.setTimeout(() => pwPair.input.focus(), 10);
      }
    }

    if (canPassword && canTotp) {
      const pwTab = el('button', {
        type: 'button',
        className: 'filter-tab active',
        text: 'Use password',
      });
      const totpTab = el('button', {
        type: 'button',
        className: 'filter-tab',
        text: 'Use 2FA code',
      });
      pwTab.addEventListener('click', () => {
        activeMethod = 'password';
        pwTab.classList.add('active');
        totpTab.classList.remove('active');
        clearEl(errSlot);
        renderInputField();
      });
      totpTab.addEventListener('click', () => {
        activeMethod = 'totp';
        totpTab.classList.add('active');
        pwTab.classList.remove('active');
        clearEl(errSlot);
        renderInputField();
      });
      modeTabsSlot.appendChild(el('div', { className: 'filter-tabs' }, [pwTab, totpTab]));
    }

    renderInputField();

    const cleanup = (result) => {
      root.classList.remove('open');
      root.setAttribute('aria-hidden', 'true');
      clearEl(root);
      document.removeEventListener('keydown', onKeyDown);
      resolve(result);
    };

    const onKeyDown = (e) => {
      if (e.key === 'Escape') cleanup(false);
    };

    const cancelBtn = el('button', {
      type: 'button',
      className: 'btn btn-secondary btn-sm',
      text: 'Cancel',
      onClick: () => cleanup(false),
    });

    const verifyBtn = el('button', {
      type: 'submit',
      className: 'btn btn-primary btn-sm',
      text: 'Verify identity',
    });

    const form = el('form', { className: 'form-stack', novalidate: true }, [
      errSlot,
      modeTabsSlot.firstChild ? modeTabsSlot : null,
      fieldSlot,
      el('div', { className: 'modal-actions' }, [cancelBtn, verifyBtn]),
    ]);

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      clearEl(errSlot);
      const payload =
        activeMethod === 'totp' && totpInput
          ? { totpCode: totpInput.value.trim() }
          : { password: pwPair ? pwPair.input.value : '' };

      if ((activeMethod === 'totp' && !payload.totpCode) || (activeMethod === 'password' && !payload.password)) {
        errSlot.appendChild(
          createAlertBanner('error', 'Enter your verification credential to continue.')
        );
        return;
      }

      setButtonLoading(verifyBtn, true, 'Verifying...', 'Verify identity');
      try {
        await submitStepUp(payload);
        showToast('Identity verified for the next 10 minutes.', 'success');
        cleanup(true);
      } catch (err) {
        errSlot.appendChild(createAlertBanner('error', err.message));
        setButtonLoading(verifyBtn, false, 'Verifying...', 'Verify identity');
      }
    });

    const card = el(
      'div',
      {
        className: 'modal-card',
        role: 'dialog',
        'aria-modal': 'true',
        'aria-labelledby': 'stepup-modal-title',
      },
      [
        el('div', { className: 'stepup-header' }, [
          svgIcon('shieldCheck', 'stepup-icon'),
          el('h2', { id: 'stepup-modal-title', className: 'modal-title', text: 'Confirm your identity' }),
        ]),
        el('p', {
          className: 'modal-body',
          text: 'Your session is older than 10 minutes. Re-verify once to perform sensitive security actions.',
        }),
        form,
      ]
    );

    clearEl(root);
    root.appendChild(card);
    root.classList.add('open');
    root.setAttribute('aria-hidden', 'false');
    document.addEventListener('keydown', onKeyDown);
  });
}
