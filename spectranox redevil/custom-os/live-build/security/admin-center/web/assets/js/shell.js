// The frame around every page: the menu, the bar on top, what needs attention, the tab bar of a
// phone, and "search everything".
import { h, icon, clear } from './lib/dom.js';
import * as api from './lib/api.js';
import * as ui from './lib/ui.js';
import * as nav from './lib/nav.js';
import * as P from './lib/prefs.js';
import { state, can, go, service, MODE_LABEL } from './lib/state.js';
import { shortId } from './lib/format.js';
import { avatar } from './lib/avatar.js';

let els = null;
let active = '';
let summary = null;
let signOutFn = () => {};
let poll = null;
let offPrefs = null;
const SNOOZE = 'spx-snooze';

// ---------- building it ----------
export function mount(app, opts) {
  signOutFn = opts.signOut;
  const s = state.session;
  const shell = h('div', { class: 'shell' + (P.prefs().sidebar === 'rail' ? ' rail' : '') });
  const navEl = h('nav', { 'aria-label': 'Main' });
  const product = h('span', { class: 'product' });
  const brand = h('a', { class: 'brand', href: '#/' },
    h('img', { class: 'shield', src: '/assets/img/shield-64.png', alt: '' }),
    h('span', { class: 'names' }, h('img', { class: 'wordmark', src: '/assets/img/wordmark.png', alt: 'Spectranox' }), product));
  const side = h('aside', { class: 'side' },
    brand,
    navEl,
    h('div', { class: 'foot' },
      h('button', { type: 'button', class: 'quiet', title: 'Arrange this menu', onclick: () => { closeDrawer(); go('#/personalise?tab=menu'); } }, icon('sliders', 15), h('span', null, 'Arrange this menu')),
      h('button', { type: 'button', title: 'Sign out', onclick: () => signOutFn() }, icon('signout', 17), h('span', null, 'Sign out'))));
  const scrim = h('button', { class: 'scrim', type: 'button', 'aria-label': 'Close the menu', onclick: () => closeDrawer(true) });
  const strips = h('div', { class: 'strips' });
  const main = h('main', { class: 'content', id: 'main', tabindex: '-1' });
  const barEl = h('nav', { class: 'bottombar', 'aria-label': 'Quick' });
  const top = topBar(s);
  const mainCol = h('div', { class: 'shell-main' }, strips, top.node, main);
  shell.append(side, scrim, mainCol, barEl);
  els = { shell, side, navEl, strips, main, mainCol, barEl, bell: top.bell, modeBtn: top.modeBtn, brand, product };
  clear(app, shell);
  refreshBrand();
  drawNav();
  drawStrips();
  refreshSummary();
  clearInterval(poll);
  poll = setInterval(() => { if (!document.hidden) refreshSummary(); }, 60000);
  if (offPrefs) offPrefs();
  offPrefs = P.onChange((_next, patch) => {
    if (!els) return;
    if (patch.nav || patch.reset) drawNav();
    if (patch.sidebar || patch.reset) els.shell.classList.toggle('rail', P.prefs().sidebar === 'rail');
    paintModeButton();
  });
  return main;
}

export function unmount() {
  clearInterval(poll);
  if (offPrefs) { offPrefs(); offPrefs = null; }
  closeDrawer();
  els = null;
  summary = null;
}

export function mainEl() { return els && els.main; }

// After the administrator changed their own picture: the top bar shows the new one at once.
export function refreshAccount() {
  const chip = document.querySelector('.top .userchip');
  if (!chip || !state.session) return;
  const old = chip.querySelector('.avatar');
  if (old) old.replaceWith(avatar(state.session.admin, 'admin'));
}

// The console's name and the organisation beside the mark: shown at once when they are changed.
export function refreshBrand() {
  if (!els) return;
  const look = P.appearance();
  els.brand.setAttribute('aria-label', 'Spectranox ' + look.product + ', dashboard');
  els.product.textContent = look.organisation ? look.product + ' \u00b7 ' + look.organisation : look.product;
}

function topBar(s) {
  const svc = service();
  const holder = h('div', { class: 'holder' });
  const chip = h('button', { class: 'userchip', type: 'button', 'aria-haspopup': 'menu', 'aria-expanded': 'false', 'aria-label': 'Account menu: ' + s.admin.name },
    avatar(s.admin, 'admin'), h('span', { class: 'name' }, s.admin.name));
  const close = () => { const m = holder.querySelector('.menu'); if (m) m.remove(); chip.setAttribute('aria-expanded', 'false'); document.removeEventListener('click', outside, true); document.removeEventListener('keydown', esc, true); };
  const outside = (e) => { if (!holder.contains(e.target)) close(); };
  const esc = (e) => { if (e.key === 'Escape') { close(); chip.focus(); } };
  chip.addEventListener('click', () => {
    if (holder.querySelector('.menu')) { close(); return; }
    holder.appendChild(h('div', { class: 'menu', role: 'menu' },
      h('div', { class: 'who' }, h('b', null, s.admin.name), h('span', { class: 'muted' }, s.admin.email), h('span', null, ui.chip(s.admin.role_label, 'blue'))),
      h('a', { href: '#/account', role: 'menuitem', onclick: close }, icon('user', 17), 'My account'),
      h('a', { href: '#/personalise', role: 'menuitem', onclick: close }, icon('palette', 17), 'Personalise'),
      h('a', { href: '#/roles', role: 'menuitem', onclick: close }, icon('lock', 17), 'What my role can do'),
      h('hr'),
      h('button', { type: 'button', role: 'menuitem', class: 'danger', onclick: () => { close(); signOutFn(); } }, icon('signout', 17), 'Sign out')));
    chip.setAttribute('aria-expanded', 'true');
    document.addEventListener('click', outside, true);
    document.addEventListener('keydown', esc, true);
  });
  holder.appendChild(chip);

  const menuBtn = h('button', { class: 'iconbtn menu-btn', type: 'button', 'aria-label': 'Open the menu', onclick: openDrawer }, icon('menu', 19));
  const railBtn = h('button', { class: 'iconbtn rail-btn', type: 'button', 'aria-label': 'Make the menu narrow or wide', title: 'Narrow or wide menu',
    onclick: () => P.save({ sidebar: P.prefs().sidebar === 'rail' ? 'open' : 'rail' }) }, icon('sidebar', 18));
  const search = h('button', { class: 'searchbtn', type: 'button', 'aria-label': 'Search pages, licences, devices and users', onclick: openPalette },
    icon('search', 17), h('span', null, 'Search pages, licences, devices, users\u2026'), h('kbd', null, 'Ctrl K'));
  const env = h('span', { class: 'env wide-only ' + svc.mode, title: svc.database || svc.export_dir || '' }, h('span', { class: 'words' }, MODE_LABEL[svc.mode] || svc.mode));
  const modeBtn = h('button', { class: 'iconbtn', type: 'button', onclick: toggleMode });
  const bell = can('soc.read') ? h('a', { class: 'iconbtn', href: '#/security', 'aria-label': 'Security alerts', title: 'Security alerts' }, icon('bell', 18)) : null;
  const node = h('header', { class: 'top' }, menuBtn, railBtn, search, h('div', { class: 'tools' }, env, modeBtn, bell, holder));
  setTimeout(paintModeButton, 0);
  return { node, bell, modeBtn };
}

function paintModeButton() {
  if (!els || !els.modeBtn) return;
  const dark = P.look().mode === 'dark';
  clear(els.modeBtn, icon(dark ? 'sun' : 'moon', 18));
  els.modeBtn.setAttribute('aria-label', dark ? 'Switch to light' : 'Switch to dark');
  els.modeBtn.title = dark ? 'Light' : 'Dark';
}

export function toggleMode() {
  P.save({ mode: P.look().mode === 'dark' ? 'light' : 'dark' });
  paintModeButton();
}

// ---------- the menu and the tab bar ----------
function badgeFor(item) {
  if (item.badge !== 'alerts' || !summary) return null;
  const urgent = summary.active.critical + summary.active.high;
  const all = Object.values(summary.active).reduce((a, b) => a + b, 0);
  if (!all) return null;
  return h('span', { class: 'badge' + (urgent ? '' : ' calm'), 'aria-label': all + ' alerts waiting' }, all > 99 ? '99+' : String(all));
}

function drawNav() {
  if (!els) return;
  const parts = [];
  for (const group of nav.visible()) {
    parts.push(h('h3', null, group.label));
    for (const item of group.items) {
      parts.push(h('a', { class: 'item' + (item.id === active ? ' on' : ''), href: item.href, 'aria-current': item.id === active ? 'page' : null, title: item.label, onclick: closeDrawer },
        icon(item.icon, 19), h('span', null, item.label), badgeFor(item)));
    }
  }
  clear(els.navEl, parts);
  const bar = nav.bar().map((item) => h('a', { href: item.href, class: item.id === active ? 'on' : null, 'aria-current': item.id === active ? 'page' : null },
    icon(item.icon, 22), h('span', null, item.short || item.label), item.badge === 'alerts' && summary && summary.open ? h('i', { class: 'badge' }, summary.open > 9 ? '9+' : String(summary.open)) : null));
  bar.push(h('button', { type: 'button', 'aria-label': 'Open the menu', onclick: openDrawer }, icon('menu', 22), h('span', null, 'More')));
  clear(els.barEl, bar);
}

export function setActive(id) {
  active = id || '';
  drawNav();
}

// The menu as a drawer (phones and tablets). While it is open it is the only thing that can be
// used: the page behind it is inert, Escape or a tap beside it closes it, and the keyboard goes
// back to the button that opened it.
let drawerOpener = null;
const wideScreen = window.matchMedia('(min-width: 1025px)');
wideScreen.addEventListener('change', () => { if (wideScreen.matches) closeDrawer(); });

function openDrawer(e) {
  if (!els || wideScreen.matches) return;
  drawerOpener = (e && e.currentTarget instanceof Element) ? e.currentTarget : document.activeElement;
  els.shell.classList.add('drawer');
  els.mainCol.inert = true;
  els.barEl.inert = true;
  els.side.setAttribute('role', 'dialog');
  els.side.setAttribute('aria-modal', 'true');
  els.side.setAttribute('aria-label', 'Menu');
  const first = els.navEl.querySelector('a[aria-current="page"]') || els.navEl.querySelector('a');
  if (first) first.focus();
  document.addEventListener('keydown', drawerKey, true);
}

function closeDrawer(refocus) {
  if (!els) return;
  const wasOpen = els.shell.classList.contains('drawer');
  els.shell.classList.remove('drawer');
  els.mainCol.inert = false;
  els.barEl.inert = false;
  for (const name of ['role', 'aria-modal', 'aria-label']) els.side.removeAttribute(name);
  document.removeEventListener('keydown', drawerKey, true);
  if (wasOpen && refocus === true && drawerOpener && document.contains(drawerOpener)) drawerOpener.focus();
  drawerOpener = null;
}

function drawerKey(e) { if (e.key === 'Escape') closeDrawer(true); }

// ---------- what needs attention before anything else ----------
function snoozed(what) {
  try { return Number(sessionStorage.getItem(SNOOZE + '.' + what) || 0) > Date.now(); } catch (err) { return false; }
}
function snooze(what, minutes) {
  try { sessionStorage.setItem(SNOOZE + '.' + what, String(Date.now() + minutes * 60000)); } catch (err) { /* not kept */ }
  drawStrips();
}

function strip(kind, iconName, title, text, actions, what) {
  return h('div', { class: 'strip ' + kind, role: kind === 'critical' ? 'alert' : 'status' },
    h('span', { class: 'mark' }, icon(iconName, 18)),
    h('div', { class: 'words' }, h('b', null, title), text ? h('span', null, text) : null),
    actions,
    what ? h('button', { type: 'button', class: 'x', 'aria-label': 'Hide for now', title: 'Hide for now', onclick: () => snooze(what, 240) }, icon('close', 16)) : null);
}

function drawStrips() {
  if (!els) return;
  const list = [];
  const svc = service();
  if (summary && summary.active.critical > 0 && !snoozed('critical')) {
    const n = summary.active.critical;
    const worst = summary.worst;
    list.push(strip('critical', 'radar', n + (n === 1 ? ' critical security alert needs' : ' critical security alerts need') + ' attention',
      worst ? [h('b', null, worst.title), worst.device_name || worst.machine ? ' \u00b7 ' + (worst.device_name || 'device ' + shortId(worst.machine)) : ''] : null,
      [h('a', { class: 'solid', href: '#/security?severity=critical' }, 'Open alerts', icon('right', 14)),
        h('button', { type: 'button', onclick: () => snooze('critical', 15) }, icon('clock', 15), 'Snooze 15 min')], 'critical'));
  }
  if (svc.mode === 'readonly' && !snoozed('readonly')) {
    list.push(strip('warn', 'lock', 'Read-only: nothing can be changed from this console',
      'It has no credentials for the licence database.', [can('settings.manage') ? h('a', { class: 'solid', href: '#/settings' }, 'How to fix it', icon('right', 14)) : null], 'readonly'));
  }
  clear(els.strips, list);
}

export async function refreshSummary() {
  if (!els || !can('soc.read')) return;
  try {
    summary = await api.raw('GET', '/api/soc/summary');
  } catch (err) {
    return;                                     // the frame never complains: the pages do
  }
  if (!els) return;
  if (els.bell) {
    const old = els.bell.querySelector('.dot');
    if (old) old.remove();
    if (summary.open) els.bell.appendChild(h('span', { class: 'dot' }, summary.open > 99 ? '99+' : String(summary.open)));
    els.bell.setAttribute('aria-label', 'Security alerts' + (summary.open ? ': ' + summary.open + ' open' : ''));
  }
  drawNav();
  drawStrips();
}

// ---------- search everything ----------
let paletteOpen = false;
let dataCache = null;
let dataAt = 0;

async function loadData() {
  if (dataCache && Date.now() - dataAt < 20000) return dataCache;
  const [u, l, d, a] = await Promise.all([
    can('directory.read') ? api.get('/api/users').then((r) => r.users) : [],
    can('licenses.read') ? api.get('/api/licenses').then((r) => r.licenses) : [],
    can('devices.read') ? api.get('/api/devices').then((r) => r.devices) : [],
    can('soc.read') ? api.get('/api/soc/alerts?status=active&limit=200').then((r) => r.alerts) : [],
  ]);
  dataCache = { users: u, licenses: l, devices: d, alerts: a };
  dataAt = Date.now();
  return dataCache;
}

export function openPalette() {
  if (paletteOpen || !state.session) return;
  paletteOpen = true;
  const previous = document.activeElement;
  const input = h('input', { type: 'text', placeholder: 'Search pages, licences, devices, users, alerts', 'aria-label': 'Search everything', autocomplete: 'off', spellcheck: 'false' });
  const found = h('div', { class: 'found', role: 'listbox' });
  const overlay = h('div', { class: 'overlay palette-back' });
  const box = h('div', { class: 'palette', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Search everything' },
    h('div', { class: 'ask' }, icon('search', 19), input, h('button', { class: 'iconbtn bare sm', type: 'button', 'aria-label': 'Close', onclick: () => close() }, icon('close', 16))),
    found,
    h('div', { class: 'keys' }, h('span', null, h('kbd', null, '\u2191'), h('kbd', null, '\u2193'), 'move'), h('span', null, h('kbd', null, 'Enter'), 'open'), h('span', null, h('kbd', null, 'Esc'), 'close')));
  let hits = [];
  let at = 0;
  let asked = 0;
  function close() {
    paletteOpen = false;
    overlay.remove(); box.remove();
    if (previous && previous.focus) previous.focus();
  }
  const run = (hit) => { close(); if (hit.run) hit.run(); else go(hit.href); };
  const paint = () => {
    const nodes = [];
    let section = '';
    hits.forEach((hit, i) => {
      if (hit.section !== section) { section = hit.section; nodes.push(h('h4', null, section)); }
      const row = h('a', { class: 'hit' + (i === at ? ' on' : ''), href: hit.href || '#', role: 'option', 'aria-selected': String(i === at) },
        h('span', { class: 'ic' }, icon(hit.icon, 17)), h('span', { class: 't' }, hit.label, hit.sub ? h('span', { class: 'sub' }, hit.sub) : null),
        i === at ? icon('enter', 15) : null);
      row.addEventListener('click', (e) => { e.preventDefault(); run(hit); });
      row.addEventListener('mousemove', () => { if (at !== i) { at = i; paint(); } });
      nodes.push(row);
    });
    clear(found, nodes.length ? nodes : h('div', { class: 'none' }, 'Nothing matches \u201c' + input.value.trim() + '\u201d.'));
    const on = found.querySelector('.hit.on');
    if (on) on.scrollIntoView({ block: 'nearest' });
  };
  const search = async () => {
    const q = input.value.trim().toLowerCase();
    const mine = (asked += 1);
    const has = (...values) => values.some((v) => v && String(v).toLowerCase().includes(q));
    const pages = nav.ALL.filter((item) => nav.allowed(item) && (!q || has(item.label, item.short, item.id)))
      .map((item) => ({ section: 'Pages', icon: item.icon, label: item.label, href: item.href }));
    const actions = [
      { section: 'Actions', icon: P.look().mode === 'dark' ? 'sun' : 'moon', label: P.look().mode === 'dark' ? 'Switch to light' : 'Switch to dark', run: toggleMode },
      { section: 'Actions', icon: 'palette', label: 'Personalise the console', href: '#/personalise' },
      can('licenses.issue') ? { section: 'Actions', icon: 'plus', label: 'Issue licences', href: '#/licenses?new=1' } : null,
      can('notices.write') ? { section: 'Actions', icon: 'megaphone', label: 'Post a notice to users', href: '#/notices?new=1' } : null,
      { section: 'Actions', icon: 'user', label: 'My account and sign-in', href: '#/account' },
      { section: 'Actions', icon: 'signout', label: 'Sign out', run: () => signOutFn() },
    ].filter((x) => x && (!q || has(x.label)));
    hits = (q ? pages.slice(0, 6) : pages.slice(0, 7)).concat(actions.slice(0, q ? 4 : 3));
    at = 0;
    paint();
    if (q.length < 2) return;
    let data;
    try { data = await loadData(); } catch (err) { return; }
    if (mine !== asked) return;
    const more = [];
    for (const x of data.alerts.filter((x) => has(x.title, x.summary, x.device_name, x.machine, x.subject)).slice(0, 4)) {
      more.push({ section: 'Alerts', icon: 'radar', label: x.title, sub: (x.device_name || x.subject || (x.machine ? 'device ' + shortId(x.machine) : '')) + ' \u00b7 ' + x.severity, href: '#/security/alerts/' + x.id });
    }
    for (const x of data.licenses.filter((x) => has(x.label, x.hash, x.key_hint, x.user && x.user.name, x.org && x.org.name)).slice(0, 5)) {
      more.push({ section: 'Licences', icon: 'key', label: x.label || 'Licence ' + shortId(x.hash), sub: x.edition_label + ' \u00b7 ' + x.state, href: '#/licenses/' + x.hash });
    }
    for (const x of data.devices.filter((x) => has(x.name, x.machine, x.user && x.user.name, x.user && x.user.email)).slice(0, 5)) {
      more.push({ section: 'Devices', icon: 'device', label: x.name || 'Device ' + shortId(x.machine), sub: x.user ? x.user.name : 'No account', href: '#/devices/' + x.hash + '/' + x.machine });
    }
    for (const x of data.users.filter((x) => has(x.name, x.email, x.phone, x.external_id)).slice(0, 5)) {
      more.push({ section: 'Users', icon: 'user', label: x.name, sub: x.email, href: '#/users/' + x.id });
    }
    hits = more.concat(hits);
    at = 0;
    paint();
  };
  let timer = null;
  input.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(search, 120); });
  box.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') { e.preventDefault(); close(); }
    else if (e.key === 'ArrowDown') { e.preventDefault(); if (hits.length) { at = (at + 1) % hits.length; paint(); } }
    else if (e.key === 'ArrowUp') { e.preventDefault(); if (hits.length) { at = (at - 1 + hits.length) % hits.length; paint(); } }
    else if (e.key === 'Enter') { e.preventDefault(); if (hits[at]) run(hits[at]); }
    else if (e.key === 'Tab') { e.preventDefault(); input.focus(); }
  });
  overlay.addEventListener('click', close);
  document.getElementById('layer-root').append(overlay, box);
  input.focus();                          // at once: people type straight after the shortcut
  search();
  setTimeout(() => { if (paletteOpen && document.activeElement !== input) input.focus(); }, 30);
}

document.addEventListener('keydown', (e) => {
  if (!state.session || !els) return;
  const typing = e.target instanceof HTMLElement && e.target.matches('input, textarea, select, [contenteditable]');
  if ((e.ctrlKey || e.metaKey) && !e.altKey && e.key.toLowerCase() === 'k') { e.preventDefault(); openPalette(); }
  else if (e.key === '/' && !typing && !e.ctrlKey && !e.metaKey && !e.altKey) { e.preventDefault(); openPalette(); }
});
