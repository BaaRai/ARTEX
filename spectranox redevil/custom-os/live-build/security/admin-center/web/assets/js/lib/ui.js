// The pieces every page is built from: buttons, the command bar, tables, tabs, the side panel,
// dialogs, forms and small status marks.
import { h, icon, clear, add, focusName, findByFocusName } from './dom.js';
import { ApiError } from './api.js';
import { tablePrefs, saveTable } from './prefs.js';

const layerRoot = () => document.getElementById('layer-root');

// ---------- small things ----------
export function btn(label, opts = {}) {
  const cls = ['btn', opts.primary && 'primary', opts.danger && 'danger', opts.subtle && 'subtle', opts.sm && 'sm'].filter(Boolean).join(' ');
  const button = h('button', { class: cls, type: opts.type || 'button', disabled: opts.disabled, title: opts.title, ...(opts.attrs || {}) },
    opts.icon ? icon(opts.icon, 16) : null, label);
  // First of all its listeners: a press while it is "not available" does nothing at all.
  button.addEventListener('click', (e) => {
    if (button.getAttribute('aria-disabled') === 'true') { e.preventDefault(); e.stopImmediatePropagation(); }
  });
  if (opts.unavailable) setAvailable(button, false);
  if (opts.onclick) button.addEventListener('click', opts.onclick);
  return button;
}

// A button that cannot be used right now but keeps its place for the keyboard: a Save with
// nothing to save yet, or one that is busy saving. It is read out as unavailable and looks
// dimmed; unlike a disabled button it does not throw the keyboard focus away.
export function setAvailable(button, on) {
  if (on) button.removeAttribute('aria-disabled'); else button.setAttribute('aria-disabled', 'true');
  return button;
}

export function iconBtn(name, label, onclick) {
  return h('button', { class: 'iconbtn', type: 'button', 'aria-label': label, title: label, onclick }, icon(name, 18));
}

const STATUS_ICON = { ok: 'ok', warn: 'warning', bad: 'error', info: 'info', off: 'block', wait: 'clock', pause: 'pause' };

export function status(kind, text, iconName) {
  const k = kind === 'wait' ? 'info' : (kind === 'pause' ? 'warn' : kind);
  return h('span', { class: 'status ' + k }, icon(iconName || STATUS_ICON[kind] || 'info', 16), text);
}

export function chip(text, color) {
  return h('span', { class: 'chip' + (color ? ' ' + color : '') }, text);
}

export function banner(kind, ...content) {
  const names = { info: 'info', warn: 'warning', bad: 'error', ok: 'ok' };
  return h('div', { class: 'banner ' + kind, role: kind === 'bad' ? 'alert' : 'status' }, icon(names[kind] || 'info', 18), h('div', { class: 'grow' }, content));
}

export function loading(text = 'Loading') {
  return h('div', { class: 'loading' }, h('span', { class: 'spinner' }), text + '\u2026');
}

export function empty(iconName, title, text, action) {
  return h('div', { class: 'empty' }, icon(iconName, 36), h('b', null, title), text ? h('div', null, text) : null, action || null);
}

export function kv(pairs) {
  const dl = h('dl', { class: 'kv' });
  for (const [k, v] of pairs) {
    if (v === null || v === undefined || v === false) continue;
    // A value that is a list of rows gets the full width on a phone (its label above it), so a
    // long entry is not squeezed into half the screen.
    const list = v instanceof Element && v.classList.contains('rowlist') ? 'kv-list' : null;
    add(dl, [h('dt', { class: list }, k), h('dd', { class: list }, v === '' ? h('span', { class: 'faint' }, '\u2014') : v)]);
  }
  return dl;
}

export function toast(text, kind) {
  let box = document.querySelector('.toasts');
  if (!box) {
    box = h('div', { class: 'toasts', role: 'status', 'aria-live': 'polite' });
    document.body.appendChild(box);
  }
  const node = h('div', { class: 'toast' + (kind === 'bad' ? ' bad' : '') }, icon(kind === 'bad' ? 'error' : 'ok', 18), text);
  box.appendChild(node);
  setTimeout(() => node.remove(), kind === 'bad' ? 7000 : 3800);
}

export function fail(err) {
  toast(err instanceof ApiError ? err.message : 'Something went wrong: ' + err.message, 'bad');
  if (!(err instanceof ApiError)) console.error(err);
}

export async function copyText(text, what = 'Copied') {
  try {
    await navigator.clipboard.writeText(text);
    toast(what);
  } catch (err) {
    toast('Copy it by hand: the browser did not allow the clipboard.', 'bad');
  }
}

export function seats(used, total) {
  const pct = total > 0 ? Math.min(100, Math.round((used / total) * 100)) : 0;
  const bar = h('i');
  bar.style.width = pct + '%';
  return h('div', { class: 'seats' }, h('span', { class: 'nowrap' }, used + ' of ' + total),
    h('div', { class: 'meter' + (used > total ? ' over' : ''), role: 'img', 'aria-label': used + ' of ' + total + ' used' }, bar));
}

export function stack(parts) {
  const total = parts.reduce((sum, p) => sum + p.value, 0);
  const bar = h('div', { class: 'stack', role: 'img', 'aria-label': parts.map((p) => p.label + ' ' + p.value).join(', ') });
  for (const p of parts) {
    if (!p.value || !total) continue;
    const seg = h('i', { class: p.kind, title: p.label + ': ' + p.value });
    seg.style.width = (p.value / total) * 100 + '%';
    bar.appendChild(seg);
  }
  return bar;
}

export function tile(label, value, kind, href, caption, extra) {
  const number = h('b', null, String(value));
  return h('div', { class: 'tile' + (kind ? ' ' + kind : '') }, h('small', null, label), href ? h('a', { href, 'aria-label': label + ': ' + value }, number) : number,
    caption ? h('em', null, caption) : null, extra || null);
}

// A square with an icon in it: what a card or a row is about.
export function iconTile(name, kind, size = 20) {
  return h('span', { class: 'icontile' + (kind ? ' ' + kind : '') }, icon(name, size));
}

const SEV_LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
export function sev(severity) {
  return h('span', { class: 'sev ' + (SEV_LABEL[severity] ? severity : 'info') }, SEV_LABEL[severity] || severity);
}

// ---------- command bar ----------
export function cmdbar(items, countNode) {
  const bar = h('div', { class: 'cmdbar', role: 'toolbar' });
  for (const item of items) {
    if (!item) continue;
    if (item === '|') { bar.appendChild(h('span', { class: 'sep' })); continue; }
    const main = item.primary || (item.primary !== false && item.icon === 'plus');
    bar.appendChild(h('button', { class: 'cmd' + (item.danger ? ' danger' : '') + (main ? ' main' : ''), type: 'button', disabled: item.disabled, title: item.title, onclick: item.onclick },
      icon(item.icon, 16), item.label));
  }
  if (countNode) bar.appendChild(h('span', { class: 'count' }, countNode));
  return bar;
}

// ---------- tabs ----------
// On a narrow screen a row of tabs scrolls sideways: the selected one is brought into view.
export function revealTab(bar) {
  const show = (tries) => {
    if (!bar.isConnected) { if (tries > 0) setTimeout(() => show(tries - 1), 80); return; }   // the page is still being put up
    const sel = bar.querySelector('[aria-selected="true"]');
    if (!sel || bar.scrollWidth <= bar.clientWidth) return;
    const left = sel.getBoundingClientRect().left - bar.getBoundingClientRect().left + bar.scrollLeft;
    if (left < bar.scrollLeft || left + sel.offsetWidth > bar.scrollLeft + bar.clientWidth) {
      bar.scrollLeft = Math.max(0, left - (bar.clientWidth - sel.offsetWidth) / 2);
    }
  };
  requestAnimationFrame(() => show(6));
  return bar;
}

export function tabs(items, onChange, active) {
  const bar = h('div', { class: 'tabs', role: 'tablist' });
  let current = active || items[0].id;
  const draw = () => {
    clear(bar, items.map((item) => h('button', {
      type: 'button', role: 'tab', 'aria-selected': String(item.id === current),
      onclick: () => { if (current !== item.id) { current = item.id; draw(); onChange(item.id); } },
    }, item.label, item.count !== undefined && item.count !== null ? ' (' + item.count + ')' : '')));
    revealTab(bar);
  };
  draw();
  return { node: bar, get: () => current, set: (id) => { current = id; draw(); } };
}

// ---------- table ----------
// Rows on a wide screen, one card per row on a phone (the stylesheet does that from the labels
// put on every cell). With opts.id the administrator can choose columns and rows per page, and
// the choice is kept with their account.
const PAGE_SIZES = [10, 25, 50, 100];

export function dataTable(opts) {
  const saved = opts.id ? tablePrefs(opts.id) : {};
  const state = { rows: opts.rows || [], sort: opts.sort || null, dir: opts.dir || 1, page: 0, selected: new Set(),
    hidden: new Set(saved.hidden || []), size: saved.size || opts.pageSize || 25, menu: false };
  const keyOf = opts.key || ((row) => row.id);
  const wrap = h('div', { class: 'tablewrap' + (opts.cards === false ? '' : ' cards-on-phone') });
  const shown = () => opts.columns.filter((c, i) => i === 0 || !state.hidden.has(c.key));

  const sorted = () => {
    const col = opts.columns.find((c) => c.key === state.sort);
    if (!col || !col.value) return state.rows;
    const rows = state.rows.slice();
    rows.sort((a, b) => {
      const x = col.value(a);
      const y = col.value(b);
      if (x === y) return 0;
      if (x === null || x === undefined || x === '') return 1;
      if (y === null || y === undefined || y === '') return -1;
      return (x < y ? -1 : 1) * state.dir;
    });
    return rows;
  };

  const changed = () => { if (opts.onSelect) opts.onSelect(api.selected()); };

  // The table is drawn again after every change. Whatever had the keyboard focus keeps it, so
  // sorting, ticking rows, paging and choosing columns all work without a mouse.
  const focusOn = (key) => {
    let target = null;
    for (const node of wrap.querySelectorAll('[data-focus]')) {
      if (node.getAttribute('data-focus') === key) { target = node; break; }
    }
    if (target && target.disabled) target = wrap.querySelector('.pager button:not(:disabled)');
    if (target) target.focus({ preventScroll: true });
  };

  let away = null;                                    // the one "clicked somewhere else" listener of the columns menu
  const closeMenu = (refocus) => {
    state.menu = false;
    if (away) { document.removeEventListener('click', away, true); away = null; }
    draw();
    if (refocus) focusOn('columns');
  };

  const tools = (count) => {
    if (!opts.id) return null;
    const button = h('button', { class: 'btn sm', type: 'button', 'data-focus': 'columns', 'aria-expanded': String(state.menu),
      onclick: () => { if (state.menu) closeMenu(true); else { state.menu = true; draw(); focusOn('columns'); } } }, icon('columns', 15), 'Columns');
    const bar = h('div', { class: 'tabletools' }, h('span', { class: 'n' }, count + (count === 1 ? ' row' : ' rows')), button);
    if (state.menu) {
      const menu = h('div', { class: 'colmenu', role: 'group', 'aria-label': 'Show columns' }, h('div', { class: 'caps', 'aria-hidden': 'true' }, 'Show columns'));
      opts.columns.forEach((col, i) => {
        if (i === 0 || !col.label) return;
        const box = h('input', { type: 'checkbox', 'data-focus': 'col:' + col.key, checked: !state.hidden.has(col.key) });
        box.addEventListener('change', () => {
          if (box.checked) state.hidden.delete(col.key); else state.hidden.add(col.key);
          saveTable(opts.id, { hidden: [...state.hidden] });
          draw();
        });
        menu.appendChild(h('label', { class: 'check' }, box, h('span', { class: 't' }, col.label)));
      });
      menu.addEventListener('keydown', (e) => { if (e.key === 'Escape') { e.stopPropagation(); closeMenu(true); } });
      bar.appendChild(menu);
      if (away) document.removeEventListener('click', away, true);
      away = (e) => { if (!e.target.closest || !e.target.closest('.tabletools') || !wrap.contains(e.target)) closeMenu(false); };
      const mine = away;
      setTimeout(() => { if (away === mine) document.addEventListener('click', mine, true); }, 0);
    }
    return bar;
  };

  const draw = () => {
    const active = document.activeElement;
    const focusKey = active && wrap.contains(active) ? active.getAttribute('data-focus') : null;
    paint();
    if (focusKey) focusOn(focusKey);
  };

  const paint = () => {
    const rows = sorted();
    const size = state.size;
    const pages = Math.max(1, Math.ceil(rows.length / size));
    if (state.page >= pages) state.page = pages - 1;
    const visible = rows.slice(state.page * size, state.page * size + size);
    if (!rows.length) {
      wrap.classList.remove('cards-on-phone');
      clear(wrap, opts.empty || empty('list', 'Nothing here yet'));
      return;
    }
    if (opts.cards !== false) wrap.classList.add('cards-on-phone');
    const columns = shown();
    const head = h('tr');
    if (opts.selectable) {
      const all = h('input', { type: 'checkbox', 'data-focus': 'all', 'aria-label': 'Select all on this page', checked: visible.length > 0 && visible.every((r) => state.selected.has(keyOf(r))) });
      all.addEventListener('change', () => {
        for (const r of visible) { if (all.checked) state.selected.add(keyOf(r)); else state.selected.delete(keyOf(r)); }
        draw(); changed();
      });
      head.appendChild(h('th', { class: 'sel', scope: 'col' }, all));
    }
    for (const col of columns) {
      const th = h('th', { scope: 'col', class: [col.value && 'sortable', col.num && 'num'].filter(Boolean).join(' ') }, col.label,
        col.value ? h('span', { class: 'arrow' }, state.sort === col.key ? (state.dir === 1 ? '\u2191' : '\u2193') : '') : null);
      if (col.value) {
        th.setAttribute('aria-sort', state.sort === col.key ? (state.dir === 1 ? 'ascending' : 'descending') : 'none');
        th.setAttribute('data-focus', 'th:' + col.key);
        th.tabIndex = 0;
        const flip = () => { if (state.sort === col.key) state.dir = -state.dir; else { state.sort = col.key; state.dir = 1; } draw(); };
        th.addEventListener('click', flip);
        th.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); flip(); } });
      }
      head.appendChild(th);
    }
    const body = h('tbody');
    for (const row of visible) {
      const id = keyOf(row);
      const tr = h('tr', { class: [opts.onRow && 'click', state.selected.has(id) && 'sel'].filter(Boolean).join(' ') });
      if (opts.selectable) {
        const box = h('input', { type: 'checkbox', 'data-focus': 'row:' + id, 'aria-label': 'Select row', checked: state.selected.has(id) });
        box.addEventListener('change', () => { if (box.checked) state.selected.add(id); else state.selected.delete(id); draw(); changed(); });
        tr.appendChild(h('td', { class: 'sel' }, box));
      }
      columns.forEach((col, i) => {
        const content = col.render ? col.render(row) : row[col.key];
        const blank = content === null || content === undefined || content === '';
        tr.appendChild(h('td', { class: [col.num && 'num', col.wrap && 'wrap', i === 0 && 'lead-cell', blank && i > 0 && 'blank'].filter(Boolean).join(' ') || null, 'data-label': col.label || '' },
          blank ? h('span', { class: 'faint' }, '\u2014') : content));
      });
      if (opts.onRow) {
        tr.addEventListener('click', (e) => {
          if (e.target.closest('a, button, input, select, label')) return;
          opts.onRow(row);
        });
      }
      body.appendChild(tr);
    }
    clear(wrap, tools(rows.length), h('table', { class: 'grid' }, h('thead', null, head), body));
    if (rows.length > PAGE_SIZES[0]) {
      const pick = h('select', { 'aria-label': 'Rows per page', 'data-focus': 'size' }, PAGE_SIZES.map((n) => h('option', { value: n, selected: n === size }, n + ' per page')));
      pick.addEventListener('change', () => {
        state.size = Number(pick.value);
        state.page = 0;
        if (opts.id) saveTable(opts.id, { size: state.size });
        draw();
      });
      wrap.appendChild(h('div', { class: 'pager' },
        h('span', null, (state.page * size + 1) + '\u2013' + Math.min(rows.length, (state.page + 1) * size) + ' of ' + rows.length), h('span', { class: 'grow' }), pick,
        btn('Previous', { sm: true, disabled: state.page === 0, attrs: { 'data-focus': 'previous' }, onclick: () => { state.page -= 1; draw(); } }),
        btn('Next', { sm: true, disabled: state.page >= pages - 1, attrs: { 'data-focus': 'next' }, onclick: () => { state.page += 1; draw(); } })));
    }
  };

  const api = {
    node: wrap,
    setRows(rows) {
      state.rows = rows;
      const keys = new Set(rows.map(keyOf));
      for (const id of [...state.selected]) if (!keys.has(id)) state.selected.delete(id);
      state.page = 0;
      draw();
      changed();
    },
    selected: () => state.rows.filter((r) => state.selected.has(keyOf(r))),
    clearSelection() { state.selected.clear(); draw(); changed(); },
  };
  draw();
  return api;
}

// ---------- forms ----------
export function field(label, control, hint, id) {
  // A visible label always belongs to its control: by "for" when it is one input, and as the
  // name of the group when it is a set of buttons (a segmented choice, a row of swatches).
  let target = id || null;
  let captionId = null;
  if (!target && label && control instanceof Element) {
    if (control.matches('input, select, textarea')) {
      if (!control.id) control.id = nextId();
      target = control.id;
    } else if (!control.hasAttribute('aria-label') && !control.hasAttribute('aria-labelledby')) {
      captionId = nextId();
      control.setAttribute('aria-labelledby', captionId);
      if (!control.hasAttribute('role')) control.setAttribute('role', 'group');
    }
  }
  const caption = !label ? null
    : target ? h('label', { for: target }, label)
      : h('span', { class: 'label', id: captionId }, label);
  return h('div', { class: 'field' }, caption, control, hint ? h('div', { class: 'hint' }, hint) : null);
}

let uid = 0;
const nextId = () => 'f' + (uid += 1);

// name: what a screen reader calls the switch when it has no text of its own (its row's title).
export function switchBox(checked, label, onchange, disabled, name) {
  const input = h('input', { type: 'checkbox', role: 'switch', checked: !!checked, disabled: !!disabled, 'aria-label': name || null });
  if (onchange) input.addEventListener('change', () => onchange(input.checked));
  const node = h('label', { class: 'switch' }, input, h('i'), label ? h('span', null, label) : null);
  return { node, input };
}

// name: what the group of choices is about (its row's title), for a screen reader.
export function segmented(options, value, onchange, disabled, name) {
  const box = h('div', { class: 'seg', role: 'group', 'aria-label': name || null });
  let current = value;
  const draw = () => clear(box, options.map((o) => h('button', {
    type: 'button', class: o.cls || null, 'aria-pressed': String(o.id === current), disabled: !!disabled,
    onclick: () => { current = o.id; draw(); if (onchange) onchange(current); },
  }, o.label)));
  draw();
  return { node: box, get: () => current, set: (v) => { current = v; draw(); } };
}

export function form(fields, values = {}) {
  const controls = {};
  const wraps = {};
  const node = h('div', { class: 'form' });
  const errorBox = h('div', { class: 'formerror', role: 'alert', hidden: true });

  const build = (f) => {
    const id = nextId();
    let control;
    const value = values[f.name] !== undefined && values[f.name] !== null ? values[f.name] : (f.value !== undefined ? f.value : '');
    if (f.type === 'select') {
      control = h('select', { id, disabled: f.disabled }, f.options.map((o) => h('option', { value: o.value, selected: String(o.value) === String(value) }, o.label)));
    } else if (f.type === 'textarea') {
      control = h('textarea', { id, rows: f.rows || 4, placeholder: f.placeholder, maxlength: f.max, disabled: f.disabled });
      control.value = value;
    } else if (f.type === 'toggle') {
      const sw = switchBox(!!value, f.text || null, null, f.disabled);
      control = sw.node;
      controls[f.name] = sw.input;
      if (f.label) sw.input.setAttribute('aria-label', f.label);     // read out as "Sending, switch, on"
      const w = h('div', { class: 'field' }, f.label ? h('span', { class: 'label' }, f.label) : null, control, f.hint ? h('div', { class: 'hint' }, f.hint) : null, h('div', { class: 'error', hidden: true }));
      wraps[f.name] = w;
      return w;
    } else if (f.type === 'checks') {
      const chosen = new Set(Array.isArray(value) ? value : []);
      const boxes = f.options.map((o) => {
        const box = h('input', { type: 'checkbox', value: o.value, checked: chosen.has(o.value) });
        return { box, node: h('label', { class: 'check' }, box, h('span', { class: 't' }, o.label, o.about ? h('small', null, o.about) : null)) };
      });
      controls[f.name] = { boxes };
      const w = h('div', { class: 'field' }, h('span', { class: 'label' }, f.label), boxes.map((b) => b.node), f.hint ? h('div', { class: 'hint' }, f.hint) : null, h('div', { class: 'error', hidden: true }));
      wraps[f.name] = w;
      return w;
    } else {
      control = h('input', { id, type: f.type || 'text', placeholder: f.placeholder, min: f.min, max: f.max, maxlength: f.maxlength,
        autocomplete: f.autocomplete || 'off', disabled: f.disabled, inputmode: f.inputmode, spellcheck: f.type === 'text' && !f.plain ? null : 'false' });
      control.value = value;
    }
    controls[f.name] = control;
    const w = h('div', { class: 'field' }, h('label', { for: id }, f.label, f.optional ? h('span', { class: 'faint' }, ' (optional)') : null), control,
      f.hint ? h('div', { class: 'hint' }, f.hint) : null, h('div', { class: 'error', hidden: true }));
    wraps[f.name] = w;
    return w;
  };

  for (const f of fields) {
    if (!f) continue;
    if (Array.isArray(f)) node.appendChild(h('div', { class: f.length === 3 ? 'row3' : 'row2' }, f.filter(Boolean).map(build)));
    else if (f instanceof Node) node.appendChild(f);
    else node.appendChild(build(f));
  }
  node.appendChild(errorBox);

  const flat = fields.flat().filter((f) => f && !(f instanceof Node));
  return {
    node,
    controls,
    get() {
      const out = {};
      for (const f of flat) {
        const c = controls[f.name];
        if (f.type === 'toggle') out[f.name] = c.checked;
        else if (f.type === 'checks') out[f.name] = c.boxes.filter((b) => b.box.checked).map((b) => b.box.value);
        else if (f.type === 'number') out[f.name] = c.value.trim() === '' ? null : Number(c.value);
        else out[f.name] = c.value.trim();
      }
      return out;
    },
    clearErrors() {
      errorBox.hidden = true;
      for (const w of Object.values(wraps)) { w.classList.remove('invalid'); const e = w.querySelector('.error'); if (e) e.hidden = true; }
    },
    error(name, message) {
      const w = wraps[name];
      if (!w) return this.fail(message);
      w.classList.add('invalid');
      const e = w.querySelector('.error');
      clear(e, icon('error', 14), message);
      e.hidden = false;
      const c = controls[name];
      if (c && c.focus) c.focus();
      return false;
    },
    fail(message) {
      clear(errorBox, message);
      errorBox.hidden = false;
      return false;
    },
    focus() {
      const first = flat[0] && controls[flat[0].name];
      if (first && first.focus) first.focus();
    },
  };
}

// ---------- side panel and dialogs ----------
// What is open over the page. Moving to another page (or signing out) closes it the proper way,
// so a dialog is answered "cancelled" and nothing of it is left listening.
const openLayers = new Set();
let pageNo = 0;
export function closeLayers() {
  pageNo += 1;
  for (const close of [...openLayers]) { try { close(); } catch (err) { /* it is going away anyway */ } }
}

// Some panels fetch what they need before they open. If the administrator has moved to another
// page meanwhile, the panel must not appear over that page: take a token when asked,
// "const here = ui.pageToken()", and open only "if (here())".
export function pageToken() {
  const at = pageNo;
  return () => at === pageNo;
}

function trap(node, onEscape) {
  const previous = document.activeElement;
  const previousName = focusName(previous);
  const previousTag = previous ? previous.tagName : '';
  const focusable = () => [...node.querySelectorAll('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])')]
    .filter((el) => !el.disabled && el.offsetParent !== null);
  const onKey = (e) => {
    if (e.key === 'Escape') { e.stopPropagation(); onEscape(); return; }
    if (e.key !== 'Tab') return;
    const items = focusable();
    if (!items.length) return;
    const first = items[0];
    const last = items[items.length - 1];
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  };
  node.addEventListener('keydown', onKey);
  if (!node.hasAttribute('tabindex')) node.setAttribute('tabindex', '-1');
  // While this is the top-most panel or dialog the keyboard stays in it, also when what had the
  // focus is taken away (a form replaced by its result) or the focus would wander to the page behind.
  const guard = (e) => {
    if (!node.isConnected || node.contains(e.target)) return;
    const layers = layerRoot().querySelectorAll('[role="dialog"]');
    if (layers[layers.length - 1] !== node) return;
    (focusable()[0] || node).focus({ preventScroll: true });
  };
  document.addEventListener('focusin', guard, true);
  // The keyboard goes in at once (a key pressed right after opening must not land behind it), and
  // once more a moment later in case the content was not laid out yet.
  const enter = () => {
    if (!node.isConnected || (node.contains(document.activeElement) && document.activeElement !== node)) return;
    const items = focusable();
    const target = items.find((el) => el.matches('input, select, textarea')) || items[0] || node;
    target.focus({ preventScroll: true });
  };
  enter();
  setTimeout(enter, 30);
  return () => {
    document.removeEventListener('focusin', guard, true);
    // Back to what opened it. The page may have been drawn again meanwhile (a list refreshed after
    // the change): then the same control of the new page gets the focus, else the page itself.
    if (previous && previous.isConnected && previous !== document.body && previous.focus) { previous.focus(); return; }
    const main = document.getElementById('main');
    if (!main) return;
    const twin = previousName ? findByFocusName(main, previousName, previousTag) : null;
    (twin || main).focus({ preventScroll: true });
  };
}

export function panel(opts) {
  const overlay = h('div', { class: 'overlay' });
  const body = h('div', { class: 'body' }, opts.body || null);
  const footer = h('footer');
  const node = h('aside', { class: 'panel' + (opts.wide ? ' wide' : ''), role: 'dialog', 'aria-modal': 'true', 'aria-label': opts.title });
  let restore = () => {};
  const close = () => {
    openLayers.delete(close);
    overlay.remove(); node.remove(); restore();
    if (opts.onClose) opts.onClose();
  };
  openLayers.add(close);
  add(node, [
    h('header', null, h('div', { class: 'grow' }, h('h2', null, opts.title), opts.subtitle ? h('p', null, opts.subtitle) : null), iconBtn('close', 'Close', close)),
    body, footer,
  ]);
  overlay.addEventListener('click', close);
  layerRoot().append(overlay, node);
  restore = trap(node, close);
  // When the panel's content is replaced (a form by its result) and the control that had the
  // focus is gone, the main action of the new content gets it: the keyboard never falls out.
  const inside = (change) => {
    const had = node.contains(document.activeElement);
    change();
    if (had && (!node.contains(document.activeElement) || document.activeElement === node)) {
      const target = footer.querySelector('button.primary:not(:disabled)')
        || body.querySelector('button:not(:disabled), [href], input:not(:disabled), select:not(:disabled), textarea:not(:disabled)')
        || footer.querySelector('button:not(:disabled)');
      (target || node).focus({ preventScroll: true });
    }
  };
  const api = {
    node, body, footer, close,
    setFooter(...buttons) { inside(() => { clear(footer, buttons); footer.hidden = !buttons.length; }); },
    setBody(...content) { inside(() => clear(body, content)); },
  };
  api.setFooter(...(opts.footer ? opts.footer(api) : []));
  return api;
}

// A dialog that resolves with what was confirmed, or null when it was closed.
export function dialog(opts) {
  return new Promise((resolve) => {
    const overlay = h('div', { class: 'overlay' + (opts.top ? ' top' : '') });
    const node = h('div', { class: 'dialog' + (opts.top ? ' overlay-top' : ''), role: 'dialog', 'aria-modal': 'true', 'aria-label': opts.title });
    const f = opts.fields ? form(opts.fields, opts.values || {}) : null;
    let restore = () => {};
    let busy = false;
    const cancel = () => done(null);
    const done = (value) => { openLayers.delete(cancel); overlay.remove(); node.remove(); restore(); resolve(value); };
    openLayers.add(cancel);
    const okBtn = btn(opts.confirm || 'OK', { primary: !opts.danger, danger: opts.danger, type: 'submit' });
    const submit = async (e) => {
      e.preventDefault();
      if (busy) return;
      const values = f ? f.get() : {};
      if (f) f.clearErrors();
      if (opts.onConfirm) {
        busy = true; setAvailable(okBtn, false);
        try {
          const result = await opts.onConfirm(values, f);
          if (result === false) { busy = false; setAvailable(okBtn, true); return; }
          done(result === undefined ? values : result);
        } catch (err) {
          busy = false; setAvailable(okBtn, true);
          if (f) f.fail(err.message); else fail(err);
        }
        return;
      }
      done(values);
    };
    add(node, [h('form', { onsubmit: submit, novalidate: true },
      h('h2', null, opts.title),
      opts.text ? h('div', { class: 'text' }, opts.text) : null,
      f ? f.node : null,
      h('footer', null, opts.cancel === false ? null : btn(opts.cancelLabel || 'Cancel', { onclick: () => done(null) }), okBtn))]);
    overlay.addEventListener('click', () => done(null));
    layerRoot().append(overlay, node);
    restore = trap(node, () => done(null));
  });
}

export function confirm(opts) {
  return dialog({
    title: opts.title, text: opts.text, confirm: opts.confirm, danger: opts.danger,
    fields: opts.reason ? [{ name: 'reason', label: opts.reasonLabel || 'Reason', optional: !opts.reasonRequired, placeholder: opts.reasonPlaceholder || '', maxlength: 300 }] : null,
    onConfirm: async (values, f) => {
      if (opts.reasonRequired && !values.reason) return f.error('reason', 'Give a reason: it is kept with the record.');
      if (opts.run) return opts.run(values);
      return values;
    },
  });
}

// ---------- page furniture ----------
export function titlebar(title, light, sub, actions) {
  return h('div', { class: 'titlebar' }, h('div', { class: 'grow' }, h('h1', null, title, light ? h('span', { class: 'light' }, ' | ' + light) : null),
    sub ? h('div', { class: 'sub' }, sub) : null), actions ? h('div', { class: 'actions' }, actions) : null);
}

export function crumbs(items) {
  const node = h('nav', { class: 'crumbs', 'aria-label': 'Breadcrumb' });
  items.forEach((item, i) => {
    if (i) node.appendChild(icon('right', 12));
    node.appendChild(item.href ? h('a', { href: item.href }, item.label) : h('span', null, item.label));
  });
  return node;
}

export function card(title, body, opts = {}) {
  return h('section', { class: 'card' + (opts.w ? ' w' + opts.w : '') },
    h('header', null, h('h2', null, title), h('span', { class: 'grow' }), opts.tools || null),
    h('div', { class: 'body' }, body), opts.footer ? h('footer', null, opts.footer) : null);
}

export function finder(placeholder, onInput) {
  const input = h('input', { type: 'search', placeholder, 'aria-label': placeholder });
  let timer = null;
  input.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(() => onInput(input.value.trim().toLowerCase()), 120); });
  return { node: h('div', { class: 'find' }, input, icon('search', 16)), input };
}

export function selectFilter(label, options, onChange) {
  const sel = h('select', { 'aria-label': label }, [h('option', { value: '' }, label + ': all')].concat(options.map((o) => h('option', { value: o.value }, label + ': ' + o.label))));
  sel.addEventListener('change', () => onChange(sel.value));
  return sel;
}
