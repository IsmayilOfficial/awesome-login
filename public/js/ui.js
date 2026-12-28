import { evaluatePassword } from './validation.js';

const STATIC_ICONS = {
  logo: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2L3 7v5c0 5.25 3.84 10.16 9 11 5.16-.84 9-5.75 9-11V7l-9-5z"/><path d="M9 12l2 2 4-4"/></svg>`,
  shield: `<svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2L3 7v5c0 5.25 3.84 10.16 9 11 5.16-.84 9-5.75 9-11V7l-9-5z"/><rect x="9" y="10" width="6" height="5" rx="1"/><path d="M10 10V8a2 2 0 1 1 4 0v2"/></svg>`,
  eye: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>`,
  eyeOff: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/></svg>`,
  check: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>`,
  alert: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>`,
  menu: `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/></svg>`,
  close: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>`,
  overview: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/></svg>`,
  profile: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>`,
  security: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>`,
  sessions: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg>`,
  activity: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>`,
  settings: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>`,
  logout: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>`,
  google: `<svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor"><path d="M21.35 11.1h-9.17v2.98h5.27c-.23 1.47-1.72 4.3-5.27 4.3-3.17 0-5.76-2.63-5.76-5.88s2.59-5.88 5.76-5.88c1.81 0 3.02.77 3.71 1.43l2.53-2.44C16.81 4.11 14.7 3.2 12.18 3.2 7.22 3.2 3.2 7.22 3.2 12.5s4.02 9.3 8.98 9.3c5.19 0 8.63-3.65 8.63-8.79 0-.59-.06-1.04-.14-1.91z"/></svg>`,
  github: `<svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor"><path d="M12 2C6.48 2 2 6.58 2 12.23c0 4.52 2.87 8.35 6.84 9.7.5.1.68-.22.68-.49 0-.24-.01-.88-.01-1.73-2.78.62-3.37-1.37-3.37-1.37-.45-1.18-1.11-1.49-1.11-1.49-.91-.64.07-.62.07-.62 1 .07 1.53 1.05 1.53 1.05.89 1.56 2.34 1.11 2.91.85.09-.66.35-1.11.63-1.36-2.22-.26-4.56-1.14-4.56-5.07 0-1.12.39-2.04 1.03-2.75-.1-.26-.45-1.31.1-2.72 0 0 .84-.27 2.75 1.05a9.3 9.3 0 0 1 5 0c1.91-1.32 2.75-1.05 2.75-1.05.55 1.41.2 2.46.1 2.72.64.71 1.03 1.63 1.03 2.75 0 3.94-2.34 4.8-4.57 5.06.36.32.68.94.68 1.9 0 1.37-.01 2.48-.01 2.82 0 .27.18.6.69.49A10.22 10.22 0 0 0 22 12.23C22 6.58 17.52 2 12 2z"/></svg>`,
  copy: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>`,
  download: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>`,
  search: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>`,
  trash: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6"/><path d="M14 11v6"/><path d="M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/></svg>`,
  fingerprint: `<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 10a2 2 0 0 0-2 2c0 1.02-.1 2.51-.26 4"/><path d="M14 13.12c0 2.38 0 6.38-1 8.88"/><path d="M17.29 21.02c.12-.6.43-2.3.5-3.02"/><path d="M2 12a10 10 0 0 1 18-6"/><path d="M2 16h.01"/><path d="M21.8 16c.2-2 .131-5.354 0-6"/><path d="M5 19.5C5.5 18 6 15 6 12a6 6 0 0 1 .34-2"/><path d="M8.65 22c.21-.66.45-1.32.57-2"/><path d="M9 6.8a6 6 0 0 1 9 5.2v2"/></svg>`,
  edit: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"/></svg>`,
  key: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="7.5" cy="15.5" r="5.5"/><path d="M21 2l-9.6 9.6"/><path d="M15.5 7.5l3 3L22 7l-3-3"/></svg>`,
  plus: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>`,
  arrowRight: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/></svg>`,
  bell: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/></svg>`,
  webhook: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M18 16.98h-5.99c-1.1 0-1.95.94-2.48 1.9A4 4 0 0 1 2 17c.01-.7.2-1.4.57-2"/><path d="m6 17 3.13-5.78c.53-.97.1-2.18-.5-3.1a4 4 0 1 1 6.89-4.06"/><path d="m12 6 3.13 5.73C15.66 12.7 16.9 13 18 13a4 4 0 0 1 0 8"/></svg>`,
  rotate: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg>`,
  play: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="5 3 19 12 5 21 5 3"/></svg>`,
  shieldCheck: `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>`,
  device: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="4" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="18" x2="12" y2="21"/></svg>`,
};

export function svgIcon(name, className = '') {
  const span = document.createElement('span');
  span.style.display = 'inline-flex';
  span.style.alignItems = 'center';
  span.style.justifyContent = 'center';
  if (className) span.className = className;
  span.setAttribute('aria-hidden', 'true');
  span.innerHTML = STATIC_ICONS[name] || '';
  return span;
}

export function el(tag, props = {}, children = []) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value === undefined || value === null || value === false) continue;
    if (key === 'className') {
      node.className = value;
    } else if (key === 'text') {
      node.textContent = String(value);
    } else if (key === 'dataset' && typeof value === 'object') {
      for (const [dk, dv] of Object.entries(value)) {
        node.dataset[dk] = String(dv);
      }
    } else if (key.startsWith('on') && typeof value === 'function') {
      node.addEventListener(key.slice(2).toLowerCase(), value);
    } else if (key === 'checked' || key === 'disabled' || key === 'required') {
      node[key] = Boolean(value);
    } else {
      node.setAttribute(key, String(value));
    }
  }

  const list = Array.isArray(children) ? children : [children];
  for (const child of list) {
    if (child === null || child === undefined || child === false) continue;
    if (typeof child === 'string' || typeof child === 'number') {
      node.appendChild(document.createTextNode(String(child)));
    } else {
      node.appendChild(child);
    }
  }
  return node;
}

export function clearEl(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

export function createBrandLockup() {
  return el('div', { className: 'brand-lockup' }, [
    el('span', { className: 'brand-mark' }, [svgIcon('logo')]),
    el('span', { text: 'NEXUS AUTH' }),
  ]);
}

export function createAlertBanner(type, message) {
  return el('div', { className: `alert-banner alert-${type}`, role: type === 'error' ? 'alert' : 'status' }, [
    svgIcon(type === 'success' ? 'check' : 'alert'),
    el('span', { text: message }),
  ]);
}

export function createPasswordInput({
  id,
  name,
  placeholder,
  autocomplete = 'current-password',
  value = '',
  onInput,
}) {
  let visible = false;
  const input = el('input', {
    id,
    name: name || id,
    type: 'password',
    className: 'form-input has-toggle',
    placeholder,
    autocomplete,
    value,
  });

  if (onInput) {
    input.addEventListener('input', onInput);
  }

  const toggleBtn = el(
    'button',
    {
      type: 'button',
      className: 'password-toggle',
      'aria-label': 'Show password',
      'aria-pressed': 'false',
      onClick: () => {
        visible = !visible;
        input.type = visible ? 'text' : 'password';
        toggleBtn.setAttribute('aria-label', visible ? 'Hide password' : 'Show password');
        toggleBtn.setAttribute('aria-pressed', String(visible));
        clearEl(toggleBtn);
        toggleBtn.appendChild(svgIcon(visible ? 'eyeOff' : 'eye'));
      },
    },
    [svgIcon('eye')]
  );

  const wrap = el('div', { className: 'input-wrap' }, [input, toggleBtn]);
  return { wrap, input };
}

export function createStrengthWidget() {
  const valueLabel = el('span', { className: 'strength-value', text: 'Not set' });
  const bars = [0, 1, 2, 3].map(() => el('span', { className: 'strength-bar' }));

  const reqSpecs = [
    { key: 'minLength', label: '8+ characters' },
    { key: 'hasUpper', label: 'Uppercase letter' },
    { key: 'hasLower', label: 'Lowercase letter' },
    { key: 'hasNumber', label: 'Number (0-9)' },
    { key: 'hasSpecial', label: 'Special symbol' },
  ];

  const reqNodes = {};
  const listEl = el(
    'ul',
    { className: 'requirements-list' },
    reqSpecs.map((spec) => {
      const li = el('li', { className: 'req-item' }, [
        svgIcon('check'),
        el('span', { text: spec.label }),
      ]);
      reqNodes[spec.key] = li;
      return li;
    })
  );

  const root = el('div', { className: 'strength-panel' }, [
    el('div', { className: 'strength-header' }, [
      el('span', { className: 'strength-label', text: 'Password strength' }),
      valueLabel,
    ]),
    el('div', { className: 'strength-bars' }, bars),
    listEl,
  ]);

  function update(password) {
    const res = evaluatePassword(password);
    valueLabel.textContent = res.label;
    bars.forEach((bar, index) => {
      bar.className = 'strength-bar';
      if (password && index < res.score) {
        bar.classList.add(`active-${res.score}`);
      }
    });
    for (const spec of reqSpecs) {
      reqNodes[spec.key].classList.toggle('met', Boolean(res.checks[spec.key]));
    }
    return res;
  }

  return { root, update };
}

export function setButtonLoading(button, loading, loadingText, defaultText) {
  button.disabled = loading;
  clearEl(button);
  if (loading) {
    button.appendChild(el('span', { className: 'btn-spinner', 'aria-hidden': 'true' }));
    button.appendChild(document.createTextNode(loadingText));
  } else {
    button.textContent = defaultText;
  }
}

export function renderAvatar(user, sizeClass = 'avatar-sm') {
  const initials = (user?.fullName || 'N')
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => part[0].toUpperCase())
    .join('');

  if (user?.avatarType === 'image' && user?.avatarValue?.startsWith('data:image/')) {
    return el('div', { className: `avatar ${sizeClass}` }, [
      el('img', {
        src: user.avatarValue,
        alt: `${user.fullName} avatar`,
        referrerpolicy: 'no-referrer',
      }),
    ]);
  }

  const preset = ['violet', 'cyan', 'emerald', 'slate', 'amber'].includes(user?.avatarValue)
    ? user.avatarValue
    : 'violet';

  return el('div', { className: `avatar ${sizeClass} avatar-preset-${preset}` }, [
    el('span', { text: initials || 'N' }),
  ]);
}

export function showToast(message, type = 'info') {
  const region = document.getElementById('toast-region');
  if (!region) return;

  const closeBtn = el(
    'button',
    {
      type: 'button',
      className: 'toast-close',
      'aria-label': 'Dismiss notification',
    },
    [svgIcon('close')]
  );

  const toast = el('div', { className: `toast-item toast-${type}` }, [
    svgIcon(type === 'success' ? 'check' : 'alert'),
    el('span', { text: message }),
    closeBtn,
  ]);

  const remove = () => {
    if (toast.parentNode) toast.parentNode.removeChild(toast);
  };

  closeBtn.addEventListener('click', remove);
  region.appendChild(toast);
  window.setTimeout(remove, 4200);
}

export async function copyTextToClipboard(text) {
  const value = String(text ?? '');
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    try {
      await navigator.clipboard.writeText(value);
      return true;
    } catch {
      // Fall through to legacy textarea copy for restricted iframe contexts
    }
  }
  const textarea = document.createElement('textarea');
  textarea.value = value;
  textarea.setAttribute('readonly', '');
  textarea.style.position = 'fixed';
  textarea.style.opacity = '0';
  document.body.appendChild(textarea);
  textarea.select();
  let ok = false;
  try {
    ok = document.execCommand('copy');
  } catch {
    ok = false;
  }
  document.body.removeChild(textarea);
  return ok;
}

export function createCopyButton(getText, { label = 'Copy', compact = false, successMessage = 'Copied to clipboard.' } = {}) {
  let resetTimer = null;
  const btn = el(
    'button',
    {
      type: 'button',
      className: compact ? 'copy-icon-btn' : 'btn btn-secondary btn-sm copy-text-btn',
      'aria-label': label,
      title: label,
    },
    compact ? [svgIcon('copy')] : [svgIcon('copy'), el('span', { text: label })]
  );

  btn.addEventListener('click', async () => {
    const value = typeof getText === 'function' ? getText() : getText;
    const copied = await copyTextToClipboard(value);
    if (!copied) {
      showToast('Copy unavailable in this browser context.', 'error');
      return;
    }
    showToast(successMessage, 'success');
    btn.classList.add('copied');
    clearEl(btn);
    if (compact) {
      btn.appendChild(svgIcon('check'));
    } else {
      btn.appendChild(svgIcon('check'));
      btn.appendChild(el('span', { text: 'Copied' }));
    }
    if (resetTimer) window.clearTimeout(resetTimer);
    resetTimer = window.setTimeout(() => {
      btn.classList.remove('copied');
      clearEl(btn);
      if (compact) {
        btn.appendChild(svgIcon('copy'));
      } else {
        btn.appendChild(svgIcon('copy'));
        btn.appendChild(el('span', { text: label }));
      }
    }, 1800);
  });

  return btn;
}

export function triggerBlobDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function confirmDialog({ title, message, confirmLabel = 'Confirm', danger = false }) {
  return new Promise((resolve) => {
    const root = document.getElementById('modal-root');
    if (!root) {
      resolve(false);
      return;
    }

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

    const confirmBtn = el('button', {
      type: 'button',
      className: `btn btn-sm ${danger ? 'btn-danger' : 'btn-primary'}`,
      text: confirmLabel,
      onClick: () => cleanup(true),
    });

    const card = el(
      'div',
      {
        className: 'modal-card',
        role: 'dialog',
        'aria-modal': 'true',
        'aria-labelledby': 'modal-title',
      },
      [
        el('h2', { id: 'modal-title', className: 'modal-title', text: title }),
        el('p', { className: 'modal-body', text: message }),
        el('div', { className: 'modal-actions' }, [cancelBtn, confirmBtn]),
      ]
    );

    clearEl(root);
    root.appendChild(card);
    root.classList.add('open');
    root.setAttribute('aria-hidden', 'false');
    document.addEventListener('keydown', onKeyDown);
    confirmBtn.focus();
  });
}

export function initAmbientCanvas() {
  const canvas = document.getElementById('ambient-canvas');
  if (!canvas) return;

  const prefersReduced =
    window.matchMedia('(prefers-reduced-motion: reduce)').matches ||
    document.body.classList.contains('reduced-motion');

  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  let width = 0;
  let height = 0;
  let animationId = null;

  const nodes = Array.from({ length: 28 }, () => ({
    x: Math.random(),
    y: Math.random(),
    vx: (Math.random() - 0.5) * 0.00025,
    vy: (Math.random() - 0.5) * 0.00025,
    r: 1 + Math.random() * 1.4,
  }));

  function resize() {
    width = canvas.width = window.innerWidth;
    height = canvas.height = window.innerHeight;
  }

  function drawFrame() {
    ctx.clearRect(0, 0, width, height);
    for (let i = 0; i < nodes.length; i++) {
      const n = nodes[i];
      if (!prefersReduced) {
        n.x = (n.x + n.vx + 1) % 1;
        n.y = (n.y + n.vy + 1) % 1;
      }
      const px = n.x * width;
      const py = n.y * height;

      ctx.beginPath();
      ctx.arc(px, py, n.r, 0, Math.PI * 2);
      ctx.fillStyle = i % 3 === 0 ? 'rgba(34, 211, 238, 0.35)' : 'rgba(139, 92, 246, 0.32)';
      ctx.fill();

      for (let j = i + 1; j < nodes.length; j++) {
        const m = nodes[j];
        const dx = (n.x - m.x) * width;
        const dy = (n.y - m.y) * height;
        const dist = Math.hypot(dx, dy);
        if (dist < 170) {
          ctx.beginPath();
          ctx.moveTo(px, py);
          ctx.lineTo(m.x * width, m.y * height);
          ctx.strokeStyle = `rgba(148, 163, 184, ${(1 - dist / 170) * 0.08})`;
          ctx.lineWidth = 1;
          ctx.stroke();
        }
      }
    }

    if (!prefersReduced) {
      animationId = window.requestAnimationFrame(drawFrame);
    }
  }

  resize();
  drawFrame();
  window.addEventListener('resize', resize);

  return () => {
    if (animationId) window.cancelAnimationFrame(animationId);
    window.removeEventListener('resize', resize);
  };
}
