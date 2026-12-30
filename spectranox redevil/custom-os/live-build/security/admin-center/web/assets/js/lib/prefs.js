// How the console looks and is arranged for the person signed in.
//
// Two levels: what the organisation set for everyone (session.appearance) and the administrator's
// own choices on top (session.prefs, kept on the server so they follow the person to every
// device). This module turns them into attributes on <html> and one custom property; the
// stylesheets do the rest. Nothing here writes markup or style text.
import { state } from './state.js';
import * as api from './api.js';

const CACHE = 'spx-look';
const root = document.documentElement;
const dark = window.matchMedia('(prefers-color-scheme: dark)');

export const EMPTY = {
  theme: '', mode: '', accent: '', density: 'comfortable', text: 'normal', width: 'centered', sidebar: 'open', motion: 'full',
  nav: { order: [], hidden: [], bar: [] }, home: { order: [], hidden: [] }, tables: {},
};
const SIDE = { onyx: '#151922', indigo: '#3f478a', midnight: '#0d1730', slate: '#232c3d', emerald: '#0f5a3c', crimson: '#7a1d2a', violet: '#4a2a96' };

export function prefs() {
  const mine = (state.session && state.session.prefs) || {};
  return { ...EMPTY, ...mine, nav: { ...EMPTY.nav, ...(mine.nav || {}) }, home: { ...EMPTY.home, ...(mine.home || {}) }, tables: mine.tables || {} };
}

export function appearance() {
  return (state.session && state.session.appearance) || state.appearance || { product: 'Admin Center', organisation: '', theme: 'onyx', mode: 'light', accent: '', signin_note: '', support: '' };
}

// What is actually shown: the administrator's choice, else the organisation's, else the built-in look.
export function look() {
  const p = prefs();
  const a = appearance();
  const mode = p.mode || a.mode || 'light';
  return {
    theme: p.theme || a.theme || 'onyx',
    mode: mode === 'system' ? (dark.matches ? 'dark' : 'light') : mode,
    accent: p.accent || a.accent || '',
    density: p.density, text: p.text, width: p.width, motion: p.motion,
  };
}

function paint(l) {
  root.dataset.theme = l.theme;
  root.dataset.mode = l.mode;
  root.dataset.density = l.density || 'comfortable';
  root.dataset.text = l.text || 'normal';
  root.dataset.width = l.width || 'centered';
  root.dataset.motion = l.motion || 'full';
  if (l.accent && /^#[0-9a-f]{6}$/i.test(l.accent)) root.style.setProperty('--primary', l.accent);
  else root.style.removeProperty('--primary');
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute('content', SIDE[l.theme] || SIDE.onyx);
}

export function apply() {
  const l = look();
  paint(l);
  try { localStorage.setItem(CACHE, JSON.stringify(l)); } catch (err) { /* private window: nothing is kept */ }
}

// Before the server has answered: the look this browser showed last time, so the page does not flash.
export function applyCached() {
  try {
    const l = JSON.parse(localStorage.getItem(CACHE) || 'null');
    if (l && typeof l === 'object') paint(l);
  } catch (err) { /* nothing kept */ }
}

dark.addEventListener('change', () => { if (state.session || state.appearance) apply(); });

let timer = null;
let waiting = {};
const listeners = new Set();
export function onChange(fn) { listeners.add(fn); return () => listeners.delete(fn); }

// Change one or more parts. Shown at once; sent to the server a moment later (several quick
// changes become one request).
export function save(patch) {
  if (!state.session) return;
  const now = prefs();
  const next = { ...now, ...patch };
  for (const key of ['nav', 'home']) if (patch[key]) next[key] = { ...now[key], ...patch[key] };
  state.session.prefs = next;
  for (const [key, value] of Object.entries(patch)) {
    waiting[key] = value && typeof value === 'object' && !Array.isArray(value) && key !== 'tables' ? { ...(waiting[key] || {}), ...value } : value;
  }
  apply();
  for (const fn of listeners) fn(next, patch);
  clearTimeout(timer);
  timer = setTimeout(flush, 500);
}

export async function flush() {
  clearTimeout(timer);
  const body = waiting;
  waiting = {};
  if (!Object.keys(body).length || !state.session) return;
  try {
    const out = await api.put('/api/account/prefs', { merge: body });
    if (state.session && !Object.keys(waiting).length) state.session.prefs = out.prefs;
  } catch (err) {
    console.warn('The arrangement could not be saved:', err.message);
  }
}

export async function reset() {
  clearTimeout(timer);
  waiting = {};
  const out = await api.del('/api/account/prefs');
  state.session.prefs = out.prefs;
  apply();
  for (const fn of listeners) fn(prefs(), { reset: true });
}

export function tablePrefs(id) {
  return (id && prefs().tables[id]) || {};
}

export function saveTable(id, change) {
  if (!id) return;
  const tables = { ...prefs().tables };
  const next = { ...(tables[id] || {}), ...change };
  if (next.hidden && !next.hidden.length) delete next.hidden;
  if (Object.keys(next).length) tables[id] = next; else delete tables[id];
  save({ tables });
}
