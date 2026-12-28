import { apiRequest } from './api.js';
import { clearEl, copyTextToClipboard, el, showToast, svgIcon, triggerBlobDownload } from './ui.js';

let activeOverlay = null;
let lastFocusedElement = null;
let globalKeyHandler = null;
let currentGetCommands = null;

function buildCommands(state, actions) {
  const user = state.user;
  const commands = [
    {
      id: 'nav-overview',
      group: 'Navigation',
      label: 'Overview',
      description: 'Account health, identity summary, and recent activity',
      keywords: 'home dashboard metrics status',
      icon: 'overview',
      run: () => actions.navigate('/dashboard'),
    },
    {
      id: 'nav-profile',
      group: 'Navigation',
      label: 'Profile',
      description: 'Update display name, email, and avatar',
      keywords: 'name email avatar photo',
      icon: 'profile',
      run: () => actions.navigate('/profile'),
    },
    {
      id: 'nav-security',
      group: 'Navigation',
      label: 'Security Center',
      description: 'Passkeys, password rotation, and two-factor authentication',
      keywords: 'passkey biometric 2fa totp password security',
      icon: 'security',
      run: () => actions.navigate('/security'),
    },
    {
      id: 'nav-sessions',
      group: 'Navigation',
      label: 'Active Sessions',
      description: 'Inspect signed-in devices and revoke sessions',
      keywords: 'devices browsers logout revoke',
      icon: 'sessions',
      run: () => actions.navigate('/dashboard/sessions'),
    },
    {
      id: 'nav-activity',
      group: 'Navigation',
      label: 'Activity Log',
      description: 'Search audit history and export CSV records',
      keywords: 'audit logs history search csv',
      icon: 'activity',
      run: () => actions.navigate('/dashboard/activity'),
    },
    {
      id: 'nav-tokens',
      group: 'Navigation',
      label: 'API Tokens',
      description: 'Create, rotate, and test scoped personal access tokens',
      keywords: 'api key bearer pat token scopes playground developer',
      icon: 'key',
      run: () => actions.navigate('/dashboard/tokens'),
    },
    {
      id: 'nav-alerts',
      group: 'Navigation',
      label: 'Security Alerts',
      description: 'Review new device logins and low recovery code warnings',
      keywords: 'alerts notifications login device warning security',
      icon: 'bell',
      run: () => actions.navigate('/dashboard/alerts'),
    },
    {
      id: 'nav-webhooks',
      group: 'Navigation',
      label: 'Webhooks',
      description: 'Manage signed security webhook endpoints and test deliveries',
      keywords: 'webhooks hmac events signature developer deliveries',
      icon: 'webhook',
      run: () => actions.navigate('/dashboard/webhooks'),
    },
    {
      id: 'nav-settings',
      group: 'Navigation',
      label: 'Settings',
      description: 'Preferences, JSON export, and account deletion',
      keywords: 'preferences notifications export delete privacy',
      icon: 'settings',
      run: () => actions.navigate('/dashboard/settings'),
    },
    {
      id: 'act-new-token',
      group: 'Quick Actions',
      label: 'Create API token',
      description: 'Generate a new scoped Bearer token',
      keywords: 'new api key generate pat',
      icon: 'plus',
      run: () => actions.navigate('/dashboard/tokens?create=1'),
    },
    {
      id: 'act-new-webhook',
      group: 'Quick Actions',
      label: 'Add security webhook',
      description: 'Configure an HMAC-SHA256 signed event endpoint',
      keywords: 'new webhook endpoint hmac sign',
      icon: 'plus',
      run: () => actions.navigate('/dashboard/webhooks?create=1'),
    },
    {
      id: 'act-mark-alerts-read',
      group: 'Quick Actions',
      label: 'Mark all alerts as read',
      description: 'Clear unread security alert counters',
      keywords: 'alerts read clear notifications',
      icon: 'check',
      run: async () => {
        try {
          await apiRequest('/api/user/alerts/read-all', { method: 'POST' });
          showToast('All security alerts marked as read.', 'success');
          await actions.reloadOverview();
        } catch (err) {
          showToast(err.message, 'error');
        }
      },
    },
    {
      id: 'act-copy-id',
      group: 'Quick Actions',
      label: 'Copy account ID',
      description: user?.id ? `${user.id.slice(0, 18)}…` : 'Copy unique identifier',
      keywords: 'uuid id clipboard copy',
      icon: 'copy',
      run: async () => {
        if (!user?.id) return;
        const ok = await copyTextToClipboard(user.id);
        showToast(ok ? 'Account ID copied to clipboard.' : 'Copy unavailable.', ok ? 'success' : 'error');
      },
    },
    {
      id: 'act-export-csv',
      group: 'Quick Actions',
      label: 'Export activity log (CSV)',
      description: 'Download chronological audit events as a CSV file',
      keywords: 'download audit spreadsheet csv',
      icon: 'download',
      run: async () => {
        try {
          const response = await fetch('/api/user/activity/export', { credentials: 'same-origin' });
          if (!response.ok) throw new Error('Could not export activity log.');
          const blob = await response.blob();
          triggerBlobDownload(blob, `nexus-auth-activity-${new Date().toISOString().slice(0, 10)}.csv`);
          showToast('Activity log exported as CSV.', 'success');
        } catch (err) {
          showToast(err.message, 'error');
        }
      },
    },
    {
      id: 'act-export-json',
      group: 'Quick Actions',
      label: 'Export account data (JSON)',
      description: 'Download your portable account archive',
      keywords: 'backup privacy gdpr download json',
      icon: 'download',
      run: async () => {
        try {
          const response = await fetch('/api/user/export', { credentials: 'same-origin' });
          if (!response.ok) throw new Error('Could not export account data.');
          const blob = await response.blob();
          triggerBlobDownload(blob, `nexus-auth-account-data-${new Date().toISOString().slice(0, 10)}.json`);
          showToast('Account data exported.', 'success');
        } catch (err) {
          showToast(err.message, 'error');
        }
      },
    },
    {
      id: 'act-logout',
      group: 'Quick Actions',
      label: 'Sign out',
      description: 'End your current browser session securely',
      keywords: 'logout exit disconnect',
      icon: 'logout',
      run: () => actions.logout(),
    },
  ];
  return commands;
}

function scoreCommand(cmd, query) {
  if (!query) return 1;
  const q = query.toLowerCase();
  const label = cmd.label.toLowerCase();
  const desc = cmd.description.toLowerCase();
  const kw = cmd.keywords.toLowerCase();
  if (label === q) return 100;
  if (label.startsWith(q)) return 80;
  if (label.includes(q)) return 60;
  if (kw.includes(q)) return 40;
  if (desc.includes(q)) return 25;
  return 0;
}

export function closeCommandPalette() {
  if (!activeOverlay) return;
  if (activeOverlay.parentNode) {
    activeOverlay.parentNode.removeChild(activeOverlay);
  }
  activeOverlay = null;
  if (lastFocusedElement && typeof lastFocusedElement.focus === 'function') {
    try {
      lastFocusedElement.focus();
    } catch {
      // Ignore detached focus target
    }
  }
  lastFocusedElement = null;
}

export function openCommandPalette() {
  if (!currentGetCommands) return;
  if (activeOverlay) {
    closeCommandPalette();
    return;
  }

  lastFocusedElement = document.activeElement;
  const commands = currentGetCommands();
  let filtered = commands.slice();
  let activeIndex = 0;

  const searchInput = el('input', {
    type: 'text',
    className: 'cmd-input',
    placeholder: 'Jump to page or run an action…',
    'aria-label': 'Command palette search',
    autocomplete: 'off',
  });

  const listWrap = el('div', { className: 'cmd-list', role: 'listbox' });

  const overlay = el('div', {
    className: 'cmd-backdrop',
    role: 'presentation',
  });

  const dialog = el(
    'div',
    {
      className: 'cmd-dialog',
      role: 'dialog',
      'aria-modal': 'true',
      'aria-label': 'Command palette',
    },
    [
      el('div', { className: 'cmd-search-row' }, [
        svgIcon('search', 'cmd-search-icon'),
        searchInput,
        el('kbd', { className: 'cmd-kbd', text: 'ESC' }),
      ]),
      listWrap,
      el('div', { className: 'cmd-footer' }, [
        el('span', { text: 'Navigate with ↑ ↓ · Run with Enter · Close with Esc' }),
      ]),
    ]
  );

  overlay.appendChild(dialog);
  overlay.addEventListener('click', (e) => {
    if (e.target === overlay) closeCommandPalette();
  });

  function executeCommand(cmd) {
    closeCommandPalette();
    if (cmd && typeof cmd.run === 'function') {
      cmd.run();
    }
  }

  function renderList() {
    clearEl(listWrap);
    if (filtered.length === 0) {
      listWrap.appendChild(
        el('div', { className: 'cmd-empty', text: 'No matching pages or actions found.' })
      );
      return;
    }

    let currentGroup = null;
    filtered.forEach((cmd, idx) => {
      if (cmd.group !== currentGroup) {
        currentGroup = cmd.group;
        listWrap.appendChild(el('div', { className: 'cmd-group-label', text: currentGroup }));
      }
      const itemBtn = el(
        'button',
        {
          type: 'button',
          role: 'option',
          className: `cmd-item ${idx === activeIndex ? 'active' : ''}`,
          'aria-selected': String(idx === activeIndex),
          onMouseenter: () => {
            activeIndex = idx;
            updateActiveHighlight();
          },
          onClick: () => executeCommand(cmd),
        },
        [
          svgIcon(cmd.icon, 'cmd-item-icon'),
          el('div', { className: 'cmd-item-copy' }, [
            el('span', { className: 'cmd-item-label', text: cmd.label }),
            el('span', { className: 'cmd-item-desc', text: cmd.description }),
          ]),
          svgIcon('arrowRight', 'cmd-item-arrow'),
        ]
      );
      listWrap.appendChild(itemBtn);
    });
  }

  function updateActiveHighlight() {
    const items = listWrap.querySelectorAll('.cmd-item');
    items.forEach((node, idx) => {
      const isActive = idx === activeIndex;
      node.classList.toggle('active', isActive);
      node.setAttribute('aria-selected', String(isActive));
      if (isActive && typeof node.scrollIntoView === 'function') {
        node.scrollIntoView({ block: 'nearest' });
      }
    });
  }

  searchInput.addEventListener('input', () => {
    const query = searchInput.value.trim();
    filtered = commands
      .map((cmd) => ({ cmd, score: scoreCommand(cmd, query) }))
      .filter((entry) => entry.score > 0)
      .sort((a, b) => b.score - a.score)
      .map((entry) => entry.cmd);
    activeIndex = 0;
    renderList();
  });

  searchInput.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (filtered.length > 0) {
        activeIndex = (activeIndex + 1) % filtered.length;
        updateActiveHighlight();
      }
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (filtered.length > 0) {
        activeIndex = (activeIndex - 1 + filtered.length) % filtered.length;
        updateActiveHighlight();
      }
    } else if (e.key === 'Enter') {
      e.preventDefault();
      if (filtered[activeIndex]) {
        executeCommand(filtered[activeIndex]);
      }
    } else if (e.key === 'Escape') {
      e.preventDefault();
      closeCommandPalette();
    }
  });

  renderList();
  document.body.appendChild(overlay);
  activeOverlay = overlay;
  window.setTimeout(() => searchInput.focus(), 10);
}

export function bindCommandPalette(state, actions) {
  currentGetCommands = () => buildCommands(state, actions);
  if (globalKeyHandler) return;

  globalKeyHandler = (e) => {
    if (!currentGetCommands) return;
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      openCommandPalette();
    } else if (e.key === 'Escape' && activeOverlay) {
      e.preventDefault();
      closeCommandPalette();
    }
  };
  document.addEventListener('keydown', globalKeyHandler);
}

export function unbindCommandPalette() {
  closeCommandPalette();
  currentGetCommands = null;
  if (globalKeyHandler) {
    document.removeEventListener('keydown', globalKeyHandler);
    globalKeyHandler = null;
  }
}
