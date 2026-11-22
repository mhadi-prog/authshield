import { api, setCsrf, clearCsrf, hasCsrf, refreshCsrf } from './api.js';
import { h, skeleton, toast, friendly, badge } from './ui.js';
import { renderAuth, brandMark } from './views/auth.js';
import { dashboardView } from './views/dashboard.js';
import { securityView } from './views/security.js';
import { devicesView } from './views/devices.js';
import { historyView } from './views/history.js';
import { adminView } from './views/admin.js';

const root = document.getElementById('app');

// What the views may read. Anything sensitive stays on the server.
const state = { me: null, session: null, enrollNudge: false };

const ROUTES = [
  { path: '/overview', label: 'Overview', view: dashboardView },
  { path: '/history', label: 'History', view: historyView },
  { path: '/security', label: 'Security', view: securityView },
  { path: '/devices', label: 'Devices and sessions', view: devicesView },
  { path: '/admin', label: 'Administration', view: adminView, admin: true },
];

let main = null;
let nav = null;
let routeToken = 0;

const ctx = {
  state,
  get me() { return state.me; },
  async refreshMe() { await loadMe(); },
  navigate(path) { location.hash = `#${path}`; },
};

async function loadMe() {
  const data = await api.get('/auth/me');
  state.me = data;
  state.session = data.session;
}

function showAuth(notice) {
  state.me = null;
  main = null;
  root.replaceChildren(renderAuth({ notice, onAuthed }));
}

async function onAuthed(res) {
  setCsrf(res.csrf_token);
  state.enrollNudge = !!res.enroll_totp_recommended;
  try {
    await loadMe();
  } catch (e) {
    return toast(friendly(e), 'error');
  }
  location.hash = '#/overview';
  showShell();
}

async function signOut() {
  try { await api.post('/auth/logout'); } catch (_) { /* the session may already be gone */ }
  clearCsrf();
  showAuth('You signed out.');
}

function showShell() {
  const user = state.me.user;
  nav = h('nav', { class: 'nav', 'aria-label': 'Main' },
    ROUTES.filter((r) => !r.admin || user.role === 'admin')
      .map((r) => h('a', { href: `#${r.path}`, 'data-path': r.path }, r.label)));
  main = h('main', { id: 'main' });
  root.replaceChildren(h('div', { class: 'shell' },
    h('header', { class: 'rail' },
      h('a', { class: 'brand', href: '#/overview' }, brandMark(), 'AuthShield'),
      nav,
      h('div', { class: 'rail__foot' },
        h('div', { class: 'who' }, h('strong', {}, user.username), badge(user.role, 'neutral')),
        h('button', { class: 'btn btn--small', type: 'button', onclick: signOut }, 'Sign out'))),
    main));
  route();
}

async function route() {
  if (!state.me || !main) return;
  const path = location.hash.replace(/^#/, '') || '/overview';
  const def = ROUTES.find((r) => r.path === path) || ROUTES[0];
  if (def.path !== path) { location.hash = `#${def.path}`; return; }

  const token = ++routeToken;
  for (const a of nav.querySelectorAll('a')) {
    if (a.dataset.path === def.path) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  }
  main.replaceChildren(skeleton());
  try {
    const node = await def.view(ctx);
    if (token !== routeToken) return; // the user already moved on
    main.replaceChildren(node);
    const heading = main.querySelector('h1');
    if (heading) heading.focus({ preventScroll: true });
    window.scrollTo(0, 0);
  } catch (e) {
    if (token !== routeToken || e.code === 'AUTH_REQUIRED') return;
    main.replaceChildren(h('div', { class: 'page' },
      h('header', { class: 'page__head' }, h('h1', { tabindex: '-1' }, 'Something went wrong'), h('p', {}, friendly(e))),
      h('button', { class: 'btn', type: 'button', onclick: route }, 'Try again')));
  }
}

window.addEventListener('hashchange', route);
window.addEventListener('auth:expired', () => {
  if (!state.me) return;
  clearCsrf();
  showAuth('Your session ended. Sign in again.');
});

(async function boot() {
  try {
    await loadMe();
    if (!hasCsrf()) await refreshCsrf();
    showShell();
  } catch (_) {
    showAuth();
  }
})();
