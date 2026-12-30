// Plans: what each edition is sold as (name, price, what a payment covers, the lines on its
// card, whether it is for sale, where it stands), and what some groups or one person get instead.
// The price here is the one price list of the console: the Offers page shows the same one.
import { h, clear } from '../lib/dom.js';
import * as api from '../lib/api.js';
import * as ui from '../lib/ui.js';
import { can } from '../lib/state.js';
import { day } from '../lib/format.js';
import { rupees } from './offers.js';
import { audiencePicker, audienceCell, AUDIENCE_CODES } from '../lib/audience.js';

// "7499", "7,499" or "7499.50" -> paise; null when empty; NaN when it is not an amount
function toPaise(text) {
  const t = String(text || '').replace(/[,\s\u20b9]/g, '').replace(/^rs\.?/i, '');
  if (t === '') return null;
  if (!/^\d{1,8}(\.\d{1,2})?$/.test(t)) return NaN;
  return Math.round(Number(t) * 100);
}
const asInput = (paise) => (typeof paise === 'number' ? (paise % 100 ? (paise / 100).toFixed(2) : String(paise / 100)) : '');
const covers = (months) => (!months ? 'one payment, no end' : months === 12 ? 'for a year' : months === 1 ? 'for a month' : 'for ' + months + ' months');

function planPanel(data, plan, done) {
  const lim = data.limits;
  const f = ui.form([
    { name: 'label', label: 'Name', value: plan.label, maxlength: 40, disabled: !data.can_rename,
      hint: data.can_rename ? 'The name of the edition everywhere: on computers, on the website and in this console.' : 'The name can be changed when this console can publish signed settings (Settings explains what is missing).' },
    plan.free ? h('p', { class: 'help' }, 'This edition is given for free, so it has no price.')
      : { name: 'price', label: 'Normal price, in rupees', value: asInput(plan.price_paise), optional: true, inputmode: 'decimal', plain: true, placeholder: 'No price',
        hint: 'The same price the Offers page measures every offer against.' },
    [{ name: 'months', label: 'One payment covers (months)', type: 'number', min: 0, max: lim.months, value: plan.months, hint: '0 means no end.' },
      { name: 'order', label: 'Place of its card', type: 'number', min: 0, max: 99, value: plan.order, hint: 'Lowest first.' }],
    { name: 'lines', label: 'Lines on its card', type: 'textarea', rows: 6, value: plan.lines.join('\n'), placeholder: '2 computers\nOn-device AI up to 8B',
      hint: 'One line each, at most ' + lim.lines + ' lines of ' + lim.line + ' characters. Plain words.' },
    { name: 'for_sale', label: 'For sale', type: 'toggle', value: plan.for_sale, text: 'Show this edition and sell it' },
  ]);
  ui.panel({
    title: 'Change the ' + plan.label, subtitle: 'What this edition is sold as, for everybody.', body: f.node,
    footer: (panel) => [
      ui.btn('Save', { primary: true, onclick: async () => {
        f.clearErrors();
        const v = f.get();
        const body = {};
        if (data.can_rename && v.label !== plan.label) { if (!v.label) return f.error('label', 'Give the edition a name.'); body.label = v.label; }
        if (!plan.free) {
          const paise = toPaise(v.price);
          if (Number.isNaN(paise) || (paise !== null && paise < 1)) return f.error('price', 'Type the price in rupees, for example 7499.');
          if (paise !== plan.price_paise) body.price_paise = paise;
        }
        if (v.months === null || !Number.isInteger(v.months) || v.months < 0 || v.months > lim.months) return f.error('months', 'Type a whole number from 0 to ' + lim.months + '.');
        if (v.order === null || !Number.isInteger(v.order) || v.order < 0 || v.order > 99) return f.error('order', 'Type a whole number from 0 to 99.');
        if (v.months !== plan.months) body.months = v.months;
        if (v.order !== plan.order) body.order = v.order;
        const lines = v.lines.split('\n').map((t) => t.trim().replace(/\s+/g, ' ')).filter(Boolean);
        if (lines.length > lim.lines) return f.error('lines', 'A card has at most ' + lim.lines + ' lines.');
        if (lines.some((t) => t.length > lim.line)) return f.error('lines', 'A line can be at most ' + lim.line + ' characters long.');
        if (lines.join('\n') !== plan.lines.join('\n')) body.lines = lines;
        if (v.for_sale !== plan.for_sale) body.for_sale = v.for_sale;
        if (!Object.keys(body).length) { panel.close(); return null; }
        try { done(await api.put('/api/plans/' + plan.id, body)); ui.toast('Plan saved'); panel.close(); } catch (err) {
          if (err.code === 'cancelled') return null;
          const at = { bad_label: 'label', bad_price: 'price', bad_months: 'months', bad_order: 'order', bad_lines: 'lines' }[err.code];
          if (at && f.controls[at]) f.error(at, err.message); else f.fail(err.message);
        }
        return null;
      } }),
      ui.btn('Cancel', { onclick: () => panel.close() }),
    ],
  });
}

function overridePanel(data, row, done) {
  const priced = data.plans;
  const SHOWN = [{ value: '', label: 'As for everybody' }, { value: 'yes', label: 'Shown to them' }, { value: 'no', label: 'Hidden from them' }];
  const f = ui.form([
    { name: 'edition', label: 'Edition', type: 'select', value: row ? row.edition : (priced.find((p) => !p.free) || priced[0]).id, disabled: !!row,
      options: priced.map((p) => ({ value: p.id, label: p.label + (typeof p.price_paise === 'number' ? ' (normally ' + rupees(p.price_paise) + ')' : '') })) },
    { name: 'price', label: 'Their price, in rupees', value: row ? asInput(row.price_paise) : '', optional: true, inputmode: 'decimal', plain: true, placeholder: 'The normal price',
      hint: 'Leave empty to keep the normal price.' },
    { name: 'shown', label: 'Is the edition shown to them', type: 'select', value: row ? (row.for_sale === null ? '' : row.for_sale ? 'yes' : 'no') : '', options: SHOWN },
    { name: 'note', label: 'Note for administrators', value: row ? row.note : '', optional: true, maxlength: data.limits.note, placeholder: 'College rate' },
  ]);
  const who = audiencePicker(data.choices, row ? row.audience : null, { all: false, label: 'Who gets this' });
  f.node.insertBefore(who.node, f.node.lastChild);
  ui.panel({
    title: row ? 'Change it' : 'Something of their own', subtitle: 'Another price, or an edition hidden or shown, for some groups or one person.', body: f.node,
    footer: (panel) => [
      ui.btn(row ? 'Save' : 'Add', { primary: true, onclick: async () => {
        f.clearErrors();
        const v = f.get();
        const paise = toPaise(v.price);
        if (Number.isNaN(paise) || (paise !== null && paise < 1)) return f.error('price', 'Type the price in rupees, for example 5999.');
        if (paise === null && !v.shown) return f.error('price', 'Give another price, or say whether the edition is shown, or both.');
        if (who.problem()) return who.fail(who.problem());
        const body = { price_paise: paise, for_sale: v.shown ? v.shown === 'yes' : null, note: v.note, audience: who.get() };
        if (!row) body.edition = v.edition;
        try {
          done(row ? await api.patch('/api/plans/overrides/' + row.id, body) : await api.post('/api/plans/overrides', body));
          ui.toast('Saved');
          panel.close();
        } catch (err) {
          if (err.code === 'cancelled') return null;
          if (AUDIENCE_CODES.includes(err.code)) who.fail(err.message);
          else if (['bad_price', 'no_price'].includes(err.code)) f.error('price', err.message); else f.fail(err.message);
        }
        return null;
      } }),
      ui.btn('Cancel', { onclick: () => panel.close() }),
    ],
  });
}

export async function page() {
  let data = await api.get('/api/plans');
  const root = h('div', { class: 'page' });
  const canEdit = can('config.sign');
  const take = (r) => { data = { ...r, choices: r.choices || data.choices }; draw(); };
  const reload = async () => { data = await api.get('/api/plans?fresh=1'); draw(); };

  function card(p) {
    const price = p.free ? 'Free' : (typeof p.price_paise === 'number' ? rupees(p.price_paise) : 'No price yet');
    return h('section', { class: 'plancard' + (p.for_sale ? '' : ' off') },
      h('h2', null, p.label),
      h('div', { class: 'price' }, price, p.free || typeof p.price_paise !== 'number' ? null : h('small', null, covers(p.months))),
      p.lines.length ? h('ul', null, p.lines.map((t) => h('li', null, t))) : h('p', { class: 'help' }, 'No lines on its card yet.'),
      h('div', { class: 'foot' }, p.for_sale ? ui.status('ok', 'For sale') : ui.status('off', 'Not for sale'),
        h('span', { class: 'grow' }),
        canEdit ? ui.btn('Change', { sm: true, attrs: { 'aria-label': 'Change ' + p.label, 'data-focus': 'plan:' + p.id }, onclick: () => planPanel(data, p, take) }) : null));
  }

  async function remove(o) {
    const ok = await ui.confirm({ title: 'Remove this?', danger: true, confirm: 'Remove',
      text: 'These people get the ' + o.edition_label + ' as everybody does again, at once.' });
    if (!ok) return;
    try { take(await api.del('/api/plans/overrides/' + o.id)); ui.toast('Removed'); } catch (err) { if (err.code !== 'cancelled') ui.fail(err); }
  }

  function overrides() {
    const columns = [
      { key: 'edition', label: 'Edition', value: (o) => o.edition_label, render: (o) => h('span', null, h('span', { class: 'primary' }, o.edition_label), o.note ? h('span', { class: 'sub' }, o.note) : null) },
      { key: 'whom', label: 'For', value: (o) => o.audience.kind, render: (o) => audienceCell(o.audience) },
      { key: 'price', label: 'Their price', num: true, value: (o) => o.price_paise, render: (o) => (typeof o.price_paise === 'number'
        ? h('span', null, h('b', null, rupees(o.price_paise)), typeof o.normal_paise === 'number' ? h('span', { class: 'sub' }, 'normally ' + rupees(o.normal_paise)) : null)
        : h('span', { class: 'muted' }, 'The normal price')) },
      { key: 'shown', label: 'Shown', value: (o) => String(o.for_sale), render: (o) => (o.for_sale === null ? h('span', { class: 'muted' }, 'As for everybody') : o.for_sale ? ui.status('ok', 'Shown to them') : ui.status('off', 'Hidden from them')) },
      { key: 'updated', label: 'Changed', value: (o) => o.updated, render: (o) => day(o.updated) },
    ];
    if (canEdit) {
      columns.push({ key: 'do', label: '', render: (o) => h('span', { class: 'rowbtns' },
        ui.btn('Change', { sm: true, attrs: { 'aria-label': 'Change it for ' + o.edition_label, 'data-focus': 'change:' + o.id }, onclick: () => overridePanel(data, o, take) }),
        ui.btn('Remove', { sm: true, danger: true, attrs: { 'aria-label': 'Remove it for ' + o.edition_label, 'data-focus': 'remove:' + o.id }, onclick: () => remove(o) })) });
    }
    return ui.dataTable({ id: 'plan-overrides', rows: data.overrides, pageSize: 25,
      empty: ui.empty('coins', 'Everybody gets the same plans', canEdit ? 'Give a group or one person another price, hide an edition from them, or show them one that is not for sale to everybody.' : null),
      columns }).node;
  }

  function draw() {
    clear(root,
      ui.crumbs([{ label: 'Dashboard', href: '#/' }, { label: 'Plans' }]),
      ui.titlebar('Plans', 'What each edition is sold as', 'The name, the price, what one payment covers and the lines on the card of each edition, and whether it is for sale. Below that: what some groups or one person get instead.'),
      canEdit ? null : ui.banner('info', 'Only a super administrator can change plans and prices.'),
      ui.banner('info', h('b', null, 'Not on computers yet. '), 'Today the website keeps its own prices. Until it asks this console for them, what you change here is kept here and nothing changes for buyers.'),
      ui.cmdbar([canEdit && { icon: 'plus', label: 'For a group or a person', onclick: () => overridePanel(data, null, take) },
        '|', { icon: 'refresh', label: 'Refresh', onclick: reload }]),
      h('div', { class: 'section' }, h('div', { class: 'plancards' }, data.plans.map(card))),
      h('div', { class: 'section' }, h('h2', null, 'For some groups or one person'),
        h('p', { class: 'help' }, 'When several hold for somebody, their own wins, then a group\u2019s; of two groups the lower price.'),
        overrides()));
  }

  draw();
  return root;
}
