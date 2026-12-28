import { apiRequest, ensureCsrfToken } from './api.js';
import { renderAuthView } from './auth.js';
import { renderDashboardView } from './dashboard.js';
import { bindCommandPalette, unbindCommandPalette } from './commandPalette.js';
import { initAmbientCanvas, showToast } from './ui.js';

const PROTECTED_ROUTES = new Set([
  '/dashboard',
  '/profile',
  '/security',
  '/dashboard/sessions',
  '/dashboard/activity',
  '/dashboard/tokens',
  '/dashboard/alerts',
  '/dashboard/webhooks',
  '/dashboard/settings',
]);

const AUTH_ROUTES = new Set([
  '/',
  '/login',
  '/magic-login',
  '/register',
  '/forgot-password',
  '/reset-password',
  '/verify-email',
]);

const state = {
  user: null,
  overview: null,
  providers: { google: false, github: false, smtpConfigured: false },
};

function normalizePath(pathname) {
  if (!pathname || pathname === '/') return '/login';
  return pathname.replace(/\/+$/, '') || '/login';
}

function updateDocumentTitle(route) {
  const titles = {
    '/login': 'Sign In — NEXUS AUTH',
    '/magic-login': 'Passwordless Sign-In — NEXUS AUTH',
    '/register': 'Create Account — NEXUS AUTH',
    '/forgot-password': 'Recover Password — NEXUS AUTH',
    '/reset-password': 'Reset Password — NEXUS AUTH',
    '/verify-email': 'Verify Email — NEXUS AUTH',
    '/dashboard': 'Dashboard — NEXUS AUTH',
    '/profile': 'Profile — NEXUS AUTH',
    '/security': 'Security Center — NEXUS AUTH',
    '/dashboard/sessions': 'Active Sessions — NEXUS AUTH',
    '/dashboard/activity': 'Activity Log — NEXUS AUTH',
    '/dashboard/tokens': 'API Tokens — NEXUS AUTH',
    '/dashboard/alerts': 'Security Alerts — NEXUS AUTH',
    '/dashboard/webhooks': 'Security Webhooks — NEXUS AUTH',
    '/dashboard/settings': 'Settings — NEXUS AUTH',
  };
  document.title = titles[route] || 'NEXUS AUTH — Enterprise Identity Platform';
}

function renderCurrentRoute() {
  const root = document.getElementById('app-root');
  if (!root) return;

  let route = normalizePath(window.location.pathname);

  if (state.user) {
    if (AUTH_ROUTES.has(route) && route !== '/verify-email') {
      route = '/dashboard';
      window.history.replaceState({}, '', '/dashboard');
    } else if (!PROTECTED_ROUTES.has(route) && route !== '/verify-email') {
      route = '/dashboard';
      window.history.replaceState({}, '', '/dashboard');
    }
  } else if (PROTECTED_ROUTES.has(route)) {
    route = '/login';
    window.history.replaceState({}, '', '/login');
  }

  updateDocumentTitle(route);
  document.body.classList.toggle('reduced-motion', Boolean(state.user?.settings?.reducedMotion));

  if (state.user && PROTECTED_ROUTES.has(route)) {
    bindCommandPalette(state, actions);
    renderDashboardView(root, route, state, actions);
  } else {
    unbindCommandPalette();
    renderAuthView(root, route, state, actions);
  }
}

const actions = {
  navigate(targetPath) {
    const clean = targetPath.startsWith('/') ? targetPath : `/${targetPath}`;
    if (window.location.pathname + window.location.search !== clean) {
      window.history.pushState({}, '', clean);
    }
    renderCurrentRoute();
  },

  async refreshCurrentUser() {
    try {
      const me = await apiRequest('/api/auth/me');
      state.user = me.user;
      state.session = me.session || null;
      return me.user;
    } catch {
      state.user = null;
      state.session = null;
      state.overview = null;
      return null;
    }
  },

  async reloadOverview() {
    if (!state.user) return null;
    try {
      const data = await apiRequest('/api/user/overview');
      state.overview = data;
      state.user = data.user;
      renderCurrentRoute();
      return data;
    } catch (err) {
      if (err.status === 401) {
        actions.onLoggedOut();
      } else {
        showToast(err.message, 'error');
      }
      return null;
    }
  },

  onAuthenticated(user) {
    state.user = user;
    state.overview = null;
    actions.navigate('/dashboard');
  },

  onUserUpdated(user) {
    state.user = user;
    if (state.overview) {
      state.overview.user = user;
    }
  },

  onLoggedOut() {
    state.user = null;
    state.overview = null;
    actions.navigate('/login');
  },

  async logout() {
    try {
      await apiRequest('/api/auth/logout', { method: 'POST' });
    } catch {
      // Clear local session state regardless of network result
    }
    state.user = null;
    state.overview = null;
    showToast('Signed out securely.', 'info');
    actions.navigate('/login');
  },
};

async function boot() {
  initAmbientCanvas();

  await Promise.allSettled([
    ensureCsrfToken(),
    apiRequest('/api/auth/providers').then((p) => {
      state.providers = p;
    }),
    actions.refreshCurrentUser(),
  ]);

  window.addEventListener('popstate', renderCurrentRoute);
  renderCurrentRoute();
}

boot();
