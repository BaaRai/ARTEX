// Start-up and the router. The frame around the pages is in shell.js.
import { h, clear, focusName, findByFocusName } from './lib/dom.js';
import * as api from './lib/api.js';
import * as ui from './lib/ui.js';
import * as P from './lib/prefs.js';
import * as nav from './lib/nav.js';
import * as shell from './shell.js';
import { state, can } from './lib/state.js';
import { setupScreen, signInScreen, dutiesScreen, setCodePolicy } from './views/auth.js';
import * as home from './views/home.js';
import * as users from './views/users.js';
import * as orgs from './views/orgs.js';
import * as groups from './views/groups.js';
import * as licenses from './views/licenses.js';
import * as devices from './views/devices.js';
import * as guardrails from './views/guardrails.js';
import * as edition from './views/edition.js';
import * as credits from './views/credits.js';
import * as offers from './views/offers.js';
import * as plans from './views/plans.js';
import * as banners from './views/banners.js';
import * as audiences from './views/audiences.js';
import * as notices from './views/notices.js';
import * as catalog from './views/catalog.js';
import * as reports from './views/reports.js';
import * as audit from './views/audit.js';
import * as admins from './views/admins.js';
import * as settings from './views/settings.js';
import * as account from './views/account.js';
import * as security from './views/security.js';
import * as personalise from './views/personalise.js';
import * as website from './views/website.js';

const app = document.getElementById('app');
const HASH = '([0-9a-f]{32})';
const ID = '([a-z]{1,4}-[0-9a-f]{12})';

// [address, page, menu item, permission]
const ROUTES = [
  [/^\/$/, home.page, 'home'],
  [/^\/users$/, users.list, 'users', 'directory.read'],
  [new RegExp('^/users/' + ID + '$'), users.detail, 'users', 'directory.read'],
  [/^\/orgs$/, orgs.list, 'orgs', 'directory.read'],
  [new RegExp('^/orgs/' + ID + '$'), orgs.detail, 'orgs', 'directory.read'],
  [/^\/groups$/, groups.list, 'groups', 'directory.read'],
  [new RegExp('^/groups/' + ID + '$'), groups.detail, 'groups', 'directory.read'],
  [/^\/licenses$/, licenses.list, 'licenses', 'licenses.read'],
  [new RegExp('^/licenses/' + HASH + '$'), licenses.detail, 'licenses', 'licenses.read'],
  [/^\/devices$/, devices.list, 'devices', 'devices.read'],
  [new RegExp('^/devices/' + HASH + '/([0-9a-f]{24})$'), devices.detail, 'devices', 'devices.read'],
  [/^\/guardrails$/, guardrails.page, 'guardrails', 'guardrails.read'],
  [/^\/guardrails\/editions\/([a-z]{3,16})$/, edition.page, 'guardrails', 'guardrails.read'],
  [/^\/credits$/, credits.page, 'credits', 'licenses.read'],
  [/^\/offers$/, offers.page, 'offers', 'licenses.read'],
  [/^\/plans$/, plans.page, 'plans', 'licenses.read'],
  [/^\/banners$/, banners.page, 'banners', 'licenses.read'],
  [/^\/audiences$/, audiences.list, 'audiences', 'licenses.read'],
  [/^\/audiences\/(ag-[0-9a-f]{12})$/, audiences.detail, 'audiences', 'licenses.read'],
  [/^\/notices$/, notices.page, 'notices', 'licenses.read'],
  [/^\/security$/, security.alerts, 'security', 'soc.read'],
  [/^\/security\/alerts\/(al-[0-9a-f]{12})$/, security.alertDetail, 'security', 'soc.read'],
  [/^\/security\/events$/, security.events, 'events', 'soc.read'],
  [/^\/security\/rules$/, security.rules, 'rules', 'soc.read'],
  [/^\/security\/connectors$/, security.connectors, 'connectors', 'soc.manage'],
  [/^\/catalog$/, catalog.page, 'catalog', 'licenses.read'],
  [/^\/reports$/, reports.page, 'reports', 'reports.read'],
  [/^\/audit$/, audit.page, 'audit', 'audit.read'],
  [/^\/admins$/, admins.page, 'admins', 'admins.manage'],
  [/^\/roles$/, admins.roles, 'roles'],
  [/^\/settings$/, settings.page, 'settings', 'settings.manage'],
  [/^\/website$/, website.page, 'website', 'settings.manage'],
  [/^\/account$/, account.page, 'account'],
  [/^\/personalise$/, personalise.page, 'personalise'],
];

let mainEl = null;
let visit = 0;
let shownPath = null;          // the page on screen, to tell "another page" from "this page again"
let fromScreen = false;        // the sign-in (or first set-up) screen was shown before the console

P.applyCached();

// ---------- start ----------
async function boot(notice) {
  let s;
  try {
    s = await api.raw('GET', '/api/session');
  } catch (err) {
    clear(app, h('div', { class: 'boot' }, ui.banner('bad', err.message), ui.btn('Try again', { onclick: () => boot() })));
    return;
  }
  state.session = s.authenticated ? s : null;
  state.appearance = s.appearance || null;
  P.apply();
  setCodePolicy(s.mfa_policy !== 'optional');
  api.configure({
    csrf: s.csrf || '',
    elevate: askPassword,
    signedOut: () => { if (state.session) { state.session = null; boot('You were signed out. Sign in again to continue.'); } },
    duty: () => boot(),
  });
  ui.closeLayers();
  document.getElementById('layer-root').replaceChildren();
  mainEl = null;
  shownPath = null;
  shell.unmount();
  document.title = 'Spectranox ' + P.appearance().product;
  if (s.setup_required) { fromScreen = true; clear(app, setupScreen(() => boot())); return; }
  if (!s.authenticated) { fromScreen = true; clear(app, signInScreen((message) => boot(message), notice)); return; }
  if (s.duties.password || s.duties.mfa) { fromScreen = true; clear(app, dutiesScreen(s, () => boot())); return; }
  mainEl = shell.mount(app, { signOut });
  route();
}

// A sensitive action: the server wants the password (and the one-time code) again.
async function askPassword() {
  const admin = state.session.admin;
  const fields = [{ name: 'password', label: 'Password', type: 'password', autocomplete: 'current-password' }];
  if (admin.mfa) fields.push({ name: 'code', label: 'One-time code', inputmode: 'numeric', plain: true, autocomplete: 'one-time-code', placeholder: '6 digits' });
  const result = await ui.dialog({
    title: 'Confirm it is you', top: true, confirm: 'Confirm',
    text: 'This action is sensitive. Enter your password' + (admin.mfa ? ' and a current one-time code' : '') + ' to continue. The confirmation lasts ten minutes.',
    fields,
    onConfirm: async (values) => { await api.raw('POST', '/api/session/elevate', values); return true; },
  });
  return !!result;
}

async function signOut() {
  await P.flush();
  try { await api.raw('POST', '/api/logout', {}); } catch (err) { /* the session is gone either way */ }
  state.session = null;
  window.location.hash = '#/';
  boot();
}

// ---------- router ----------
async function route() {
  if (!state.session || !mainEl) return;
  const raw = window.location.hash.replace(/^#/, '') || '/';
  const [path, queryText] = raw.split('?');
  const mine = (visit += 1);
  const moved = path !== shownPath;
  ui.closeLayers();                                   // first: closing gives the focus back to the page
  document.getElementById('layer-root').replaceChildren();
  const active = document.activeElement;
  const kept = !moved && active && mainEl.contains(active) && active !== mainEl
    ? { name: focusName(active), tag: active.tagName } : null;
  for (const [pattern, view, menuId, perm] of ROUTES) {
    const m = pattern.exec(path);
    if (!m) continue;
    shell.setActive(menuId);
    const item = nav.ALL.find((x) => x.id === menuId);
    document.title = (item ? item.label + ' \u00b7 ' : (menuId === 'account' ? 'My account \u00b7 ' : '')) + 'Spectranox ' + P.appearance().product;
    if (perm && !can(perm)) {
      clear(mainEl, h('div', { class: 'page' }, ui.empty('lock', 'Your role does not include this page',
        h('span', null, 'Ask a super administrator if you need it. ', h('a', { href: '#/roles' }, 'See what your role can do')))));
      return;
    }
    clear(mainEl, ui.loading());
    try {
      const ctx = { query: new URLSearchParams(queryText || ''), reload: route };
      const node = await view(ctx, ...m.slice(1));
      if (mine !== visit) return;
      clear(mainEl, node);
      if (moved) {
        mainEl.scrollTop = 0;
        window.scrollTo(0, 0);
        if (shownPath !== null || fromScreen) focusPage();     // not on a plain reload of the page
        fromScreen = false;
      } else if (kept && kept.name) {
        const twin = findByFocusName(mainEl, kept.name, kept.tag);
        (twin || mainEl).focus({ preventScroll: true });
      }
      shownPath = path;
      if (path.startsWith('/security')) shell.refreshSummary();
    } catch (err) {
      if (mine !== visit) return;
      if (err.status === 401) return;
      clear(mainEl, h('div', { class: 'page' }, ui.banner('bad', h('b', null, 'This page could not be loaded. '), err.message),
        h('p', { class: 'section' }, ui.btn('Try again', { onclick: route }))));
      if (!(err instanceof api.ApiError)) console.error(err);
    }
    return;
  }
  shell.setActive('');
  clear(mainEl, h('div', { class: 'page' }, ui.empty('search', 'There is no such page', h('a', { href: '#/' }, 'Go to the dashboard'))));
}

// After moving to another page the keyboard starts at its heading (which a screen reader reads
// out), not at the menu link that was pressed.
function focusPage() {
  if (!mainEl || document.getElementById('layer-root').children.length) return;
  const heading = mainEl.querySelector('h1');
  const target = heading || mainEl;
  if (heading && !heading.hasAttribute('tabindex')) heading.setAttribute('tabindex', '-1');
  target.focus({ preventScroll: true });
}

window.addEventListener('hashchange', route);
window.addEventListener('pagehide', () => { P.flush(); });
boot();
