// Personalise: how the console looks and is arranged for you, and (for who manages settings)
// what everyone starts from. Every change shows at once and is kept with your account, so it is
// the same on every device you sign in on.
import { h, icon, clear } from '../lib/dom.js';
import * as api from '../lib/api.js';
import * as ui from '../lib/ui.js';
import * as P from '../lib/prefs.js';
import * as nav from '../lib/nav.js';
import { arrangeList } from '../lib/arrange.js';
import { state, can, go } from '../lib/state.js';
import { refreshBrand } from '../shell.js';

const ACCENTS = [['c1', '#2d6fe3', 'Blue'], ['c2', '#0b9367', 'Green'], ['c3', '#7447e6', 'Violet'], ['c4', '#d42a3c', 'Red'],
  ['c5', '#d9780a', 'Orange'], ['c6', '#1fb6a8', 'Teal'], ['c7', '#e0457b', 'Pink'], ['c8', '#334155', 'Graphite']];

function choices() {
  return (state.session && state.session.choices) || { themes: [], modes: ['light', 'dark', 'system'] };
}

function themePicker(current, onPick, inherit) {
  const box = h('div', { class: 'swatches', role: 'group', 'aria-label': 'Colours' });
  const draw = (value) => clear(box, (inherit ? [{ id: '', label: 'As set for everyone', about: inherit }] : []).concat(choices().themes).map((t) => h('button', {
    type: 'button', class: 'swatch t-' + (t.id || P.appearance().theme), 'aria-pressed': String(t.id === value), onclick: () => { draw(t.id); onPick(t.id); },
  }, h('span', { class: 'look' }, h('i'), h('i')), h('span', null, t.label, h('small', null, t.about)))));
  draw(current);
  return box;
}

function accentPicker(current, onPick) {
  const row = h('div', { class: 'dotrow', role: 'group', 'aria-label': 'Accent colour' });
  const custom = h('input', { type: 'color', value: /^#[0-9a-f]{6}$/i.test(current) ? current : '#2d6fe3', 'aria-label': 'Any other colour' });
  const draw = (value) => {
    clear(row, h('button', { type: 'button', class: 'btn sm', 'aria-pressed': String(!value), onclick: () => { draw(''); onPick(''); } }, 'From the colours above'),
      ACCENTS.map(([cls, hex, label]) => h('button', { type: 'button', class: 'dot ' + cls, 'aria-label': label, title: label, 'aria-pressed': String(value === hex), onclick: () => { draw(hex); onPick(hex); } })),
      custom);
  };
  custom.addEventListener('input', () => { onPick(custom.value); });
  custom.addEventListener('change', () => { draw(custom.value); });
  draw(current);
  return row;
}

function seg(options, value, onPick) {
  return ui.segmented(options.map(([id, label]) => ({ id, label })), value, onPick).node;
}

// A choice with many or long options takes two columns of the grid where there are two.
function wide(node) {
  node.classList.add('wide');
  return node;
}

// ---------------------------------------------------------------- my look
function lookTab() {
  const p = P.prefs();
  const org = P.appearance();
  const themeName = (choices().themes.find((t) => t.id === org.theme) || { label: org.theme }).label;
  return h('div', null,
    h('div', { class: 'section' }, h('h2', null, 'Colours'), h('p', { class: 'help' }, 'The colour of the menu and of buttons and links.'),
      h('div', { class: 'sectionbox' }, h('div', { class: 'pad form' },
        themePicker(p.theme, (id) => P.save({ theme: id }), themeName + ' at the moment'),
        ui.field('Accent', accentPicker(p.accent, (hex) => P.save({ accent: hex })), 'Buttons, links and what is selected. Pick one of these, any other colour, or leave it to the colours above.')))),
    h('div', { class: 'section' }, h('h2', null, 'Reading comfort'),
      h('div', { class: 'sectionbox' }, h('div', { class: 'pad prefgrid' },
        wide(ui.field('Light or dark', seg([['', 'As set for everyone'], ['light', 'Light'], ['dark', 'Dark'], ['system', 'Like this device']], p.mode, (v) => P.save({ mode: v })))),
        ui.field('Text size', seg([['small', 'Small'], ['normal', 'Normal'], ['large', 'Large']], p.text, (v) => P.save({ text: v }))),
        ui.field('Spacing', seg([['comfortable', 'Comfortable'], ['compact', 'Compact']], p.density, (v) => P.save({ density: v })), 'Compact shows more rows on a screen.'),
        ui.field('Page width', seg([['centered', 'Centred'], ['full', 'Full width']], p.width, (v) => P.save({ width: v })), 'Full width suits wide tables on a large monitor.'),
        ui.field('Menu on a desk', seg([['open', 'Wide'], ['rail', 'Icons only']], p.sidebar, (v) => P.save({ sidebar: v }))),
        ui.field('Movement', seg([['full', 'On'], ['reduced', 'Reduced']], p.motion, (v) => P.save({ motion: v })), 'Reduced stops slide and fade effects.')))),
    h('p', { class: 'section preview-note' }, 'Changes show at once and are kept with your account.'));
}

// ---------------------------------------------------------------- my menu
function menuTab(redraw) {
  const groups = nav.arranged();
  const barIds = new Set(nav.bar().map((item) => item.id));
  const pin = (item, changed) => h('button', {
    class: 'iconbtn sm', type: 'button', 'aria-pressed': String(barIds.has(item.id)),
    'aria-label': (barIds.has(item.id) ? 'Take ' : 'Put ') + item.label + (barIds.has(item.id) ? ' off the phone bar' : ' on the phone bar'), title: 'On the phone bar',
    onclick: () => {
      if (barIds.has(item.id)) barIds.delete(item.id);
      else if (barIds.size >= 4) { ui.toast('The phone bar holds four. Take one off first.', 'bad'); return; }
      else barIds.add(item.id);
      changed();
    },
  }, icon('phone', 15));
  const list = arrangeList(groups.map((g) => ({ id: g.id, label: g.label, items: g.items.map((item) => ({ id: item.id, label: item.label, icon: item.icon, hidden: item.hidden, fixed: item.id === 'personalise', extra: pin })) })), {
    onChange: (now) => {
      const flat = now.flatMap((g) => g.items);
      const order = nav.orderOf(now);
      const ordered = flat.filter((item) => barIds.has(item.id)).map((item) => item.id);
      P.save({ nav: { order, hidden: flat.filter((item) => item.hidden).map((item) => item.id), bar: ordered } });
    },
  });
  return h('div', null,
    h('div', { class: 'section' }, h('h2', null, 'Your menu'),
      h('p', { class: 'help' }, 'Move pages and whole groups with the arrows or by dragging, and hide the pages you never open. The phone symbol puts a page on the tab bar of a phone or tablet (four at most). A hidden page still opens from search (Ctrl K).'),
      h('div', { class: 'section' }, list.node)),
    h('div', { class: 'savebar' }, h('span', { class: 'grow' }, 'The menu follows every change at once.'),
      ui.btn('Back to the built-in menu', { onclick: () => { P.save({ nav: { order: [], hidden: [], bar: [] } }); redraw(); ui.toast('Menu is back to the built-in order'); } })));
}

// ---------------------------------------------------------------- for everyone
function everyoneTab() {
  const a = P.appearance();
  let theme = a.theme;
  let accent = a.accent;
  const f = ui.form([
    [{ name: 'product', label: 'Name of this console', value: a.product, maxlength: 40, hint: 'Shown beside the Spectranox mark and in the browser tab.' },
      { name: 'organisation', label: 'Your organisation', value: a.organisation, maxlength: 60, optional: true, hint: 'Shown in the menu and on the sign-in page.' }],
    { name: 'mode', label: 'Light or dark for everyone', type: 'select', value: a.mode, options: [{ value: 'light', label: 'Light' }, { value: 'dark', label: 'Dark' }, { value: 'system', label: 'Like each device' }] },
    { name: 'signin_note', label: 'Line on the sign-in page', value: a.signin_note, maxlength: 200, optional: true, placeholder: 'Authorised administrators only. Activity is logged.' },
    { name: 'support', label: 'Who helps with sign-in', value: a.support, maxlength: 120, optional: true, placeholder: 'For example: it-help@your-company.example' },
  ]);
  const save = async () => {
    f.clearErrors();
    const v = f.get();
    try {
      const out = await api.put('/api/settings/appearance', { ...v, theme, accent });
      state.session.appearance = out.appearance;
      P.apply();
      refreshBrand();
      document.title = 'Personalise \u00b7 Spectranox ' + out.appearance.product;
      ui.toast('Saved for everyone');
    } catch (err) { f.fail(err.message); }
  };
  return h('div', null,
    h('div', { class: 'section' }, h('h2', null, 'What everyone starts from'),
      h('p', { class: 'help' }, 'These are the names and colours every administrator sees until they choose their own under \u201cMy look\u201d. The sign-in page always shows them.'),
      h('div', { class: 'sectionbox' }, h('div', { class: 'pad form' },
        h('div', { class: 'field' }, h('span', { class: 'label' }, 'Colours'), themePicker(theme, (id) => { theme = id; })),
        ui.field('Accent', accentPicker(accent, (hex) => { accent = hex; })),
        f.node))),
    h('div', { class: 'savebar' }, h('span', { class: 'grow' }, 'Saved for every administrator of this console.'), ui.btn('Save for everyone', { primary: true, onclick: save })));
}

export async function page(ctx) {
  const root = h('div', { class: 'page' });
  const body = h('div');
  const items = [{ id: 'look', label: 'My look' }, { id: 'menu', label: 'My menu' }, { id: 'home', label: 'My dashboard' }];
  if (can('settings.manage')) items.push({ id: 'everyone', label: 'For everyone' });
  const show = (id) => {
    if (id === 'menu') clear(body, menuTab(() => show('menu')));
    else if (id === 'home') clear(body, h('div', { class: 'notecard' }, ui.iconTile('dashboard'), h('div', { class: 'words' }, h('b', null, 'Arrange your dashboard'),
      h('span', null, 'Choose which cards the dashboard shows and in which order. The \u201cArrange\u201d button on the dashboard opens the same list.')),
    ui.btn('Open the dashboard', { primary: true, onclick: () => go('#/') })));
    else if (id === 'everyone') clear(body, everyoneTab());
    else clear(body, lookTab());
  };
  const wanted = items.some((t) => t.id === ctx.query.get('tab')) ? ctx.query.get('tab') : 'look';
  const tabs = ui.tabs(items, show, wanted);
  show(wanted);
  clear(root,
    ui.crumbs([{ label: 'Dashboard', href: '#/' }, { label: 'Personalise' }]),
    ui.titlebar('Personalise', null, 'Make the console yours: colours, text size, the order of the menu and of the dashboard. It is kept with your account and follows you to every device.',
      [ui.btn('Back to the built-in look', { icon: 'refresh', onclick: async () => {
        const ok = await ui.confirm({ title: 'Go back to the built-in look?', text: 'Your colours, text size, menu order, dashboard and table columns go back to what everyone starts from.', confirm: 'Go back' });
        if (!ok) return;
        try { await P.reset(); ui.toast('Back to the built-in look'); show(tabs.get()); } catch (err) { ui.fail(err); }
      } })]),
    tabs.node, body);
  return root;
}
