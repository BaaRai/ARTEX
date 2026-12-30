// Offers: a lower price for an edition for some days, for everyone, some groups or one person. The plans
// screens of the OS show the offer; what somebody pays is always worked out by this server.
import { h, clear } from '../lib/dom.js';
import * as api from '../lib/api.js';
import * as ui from '../lib/ui.js';
import { can } from '../lib/state.js';
import { day, dateTime, shortId } from '../lib/format.js';
import { audiencePicker, AUDIENCE_CODES } from '../lib/audience.js';

// 749900 -> "Rs 7,499", 749950 -> "Rs 7,499.50"
export function rupees(paise) {
  if (typeof paise !== 'number') return '';
  const whole = Math.floor(paise / 100);
  const rest = paise % 100;
  return '\u20b9' + whole.toLocaleString('en-IN') + (rest ? '.' + String(rest).padStart(2, '0') : '');
}

// "4999", "4,999" or "4999.50" -> paise; null when empty; NaN when it is not an amount
function toPaise(text) {
  const t = String(text || '').replace(/[,\s\u20b9]/g, '').replace(/^rs\.?/i, '');
  if (t === '') return null;
  if (!/^\d{1,8}(\.\d{1,2})?$/.test(t)) return NaN;
  return Math.round(Number(t) * 100);
}

const asInput = (paise) => (typeof paise === 'number' ? (paise % 100 ? (paise / 100).toFixed(2) : String(paise / 100)) : '');

const STATE = {
  active: ['ok', 'Running now', 'ok'],
  scheduled: ['info', 'Coming up', 'clock'],
  ended: ['off', 'Ended', 'block'],
};

function days(o) {
  if (o.starts && o.ends) return day(o.starts) + ' to ' + day(o.ends);
  if (o.ends) return 'Until ' + day(o.ends);
  if (o.starts) return 'From ' + day(o.starts) + ', no last day';
  return 'No last day';
}

function whom(o) {
  if (o.scope === 'all') return h('span', null, 'Everyone');
  const w = o.whom;
  if (o.scope === 'group') {
    return h('span', { class: 'audcell' }, (w.groups || []).map((g) => (g.automatic ? ui.chip(g.name, 'blue') : h('a', { class: 'chip', href: '#/audiences/' + g.id }, g.name))));
  }
  const lines = [];
  if (w.user) lines.push(h('a', { href: '#/users/' + w.user.id }, w.user.name || 'A person'));
  if (w.license) lines.push(w.license.known ? h('a', { href: '#/licenses/' + w.license.hash }, 'Licence ' + (w.license.label || shortId(w.license.hash))) : h('span', null, 'Licence ' + shortId(w.license.hash)));
  if (w.device) lines.push(w.device.hash ? h('a', { href: '#/devices/' + w.device.hash + '/' + w.device.machine }, w.device.name || 'Device ' + w.device.machine.slice(0, 8)) : h('span', { title: w.device.machine }, 'Device ' + w.device.machine.slice(0, 8)));
  return h('span', null, h('span', { class: 'primary' }, 'One person'), lines.map((l) => h('span', { class: 'sub' }, l)));
}

function offerPanel(data, offer, done) {
  const paid = data.editions.filter((e) => typeof e.price_paise === 'number');
  const choices = data.choices || { groups: [], licences: [], people: [] };
  const priceOf = (id) => (data.editions.find((e) => e.id === id) || {}).price_paise;
  const f = ui.form([
    { name: 'edition', label: 'Edition', type: 'select', value: offer ? offer.edition : (paid[0] || {}).id, disabled: !!offer,
      options: paid.map((e) => ({ value: e.id, label: e.label + ' (normally ' + rupees(e.price_paise) + ')' })) },
    { name: 'label', label: 'Name of the offer', value: offer ? offer.label : '', maxlength: 40, placeholder: 'New Year offer',
      hint: 'People see this name on the plans screen. At most 40 characters.' },
    { name: 'price', label: 'Offer price, in rupees', value: offer ? asInput(offer.price_paise) : '', inputmode: 'decimal', plain: true, placeholder: '4999',
      hint: 'Must be lower than the normal price.' },
    [{ name: 'starts', label: 'First day', type: 'date', value: offer ? offer.starts || '' : '', optional: true, min: offer ? null : data.today },
      { name: 'ends', label: 'Last day', type: 'date', value: offer ? offer.ends || '' : '', optional: true, min: data.today }],
    h('p', { class: 'help' }, 'No first day: the offer starts now. No last day: it runs until you end it. A day ends at midnight in India.'),
  ]);
  const who = audiencePicker(choices, offer ? { kind: { group: 'groups', user: 'person' }[offer.scope] || 'all', groups: offer.groups, user_id: offer.user_id, license: offer.license, device: offer.device } : null);
  f.node.insertBefore(who.node, f.node.lastChild);          // above the form's own error line

  ui.panel({
    title: offer ? 'Change the offer' : 'New offer', subtitle: offer ? offer.label + ' (' + offer.edition_label + ')' : 'A lower price for some days.', body: f.node,
    footer: (panel) => [
      ui.btn(offer ? 'Save' : 'Start the offer', { primary: true, onclick: async () => {
        f.clearErrors();
        const v = f.get();
        if (!v.edition) return f.fail('Set the normal price of an edition first.');
        if (!v.label) return f.error('label', 'Give the offer a name, for example New Year offer.');
        const paise = toPaise(v.price);
        if (paise === null || Number.isNaN(paise) || paise < 1) return f.error('price', 'Type the offer price in rupees, for example 4999.');
        if (paise >= priceOf(v.edition)) return f.error('price', 'The offer price must be lower than the normal price (' + rupees(priceOf(v.edition)) + ').');
        if (v.starts && v.ends && v.ends < v.starts) return f.error('ends', 'The last day is before the first day.');
        if (who.problem()) return who.fail(who.problem());
        const a = who.get();
        const body = { label: v.label, price_paise: paise, starts: v.starts, ends: v.ends, scope: { groups: 'group', person: 'user' }[a.kind] || 'all' };
        if (a.kind === 'groups') body.groups = a.groups;
        if (a.kind === 'person') Object.assign(body, { user_id: a.user_id, license: a.license, device: a.device });
        if (!offer) body.edition = v.edition;
        try {
          const r = offer ? await api.patch('/api/offers/' + offer.id, body) : await api.post('/api/offers', body);
          ui.toast(offer ? 'Offer saved' : 'Offer started');
          panel.close();
          done(r);
        } catch (err) {
          if (err.code === 'cancelled') return null;
          const at = { bad_label: 'label', bad_price: 'price', not_lower: 'price', bad_date: 'ends' }[err.code];
          if (AUDIENCE_CODES.includes(err.code)) who.fail(err.message); else if (at) f.error(at, err.message); else f.fail(err.message);
        }
        return null;
      } }),
      ui.btn('Cancel', { onclick: () => panel.close() }),
    ],
  });
}

export async function page(ctx) {
  let data = await api.get('/api/offers');
  const root = h('div', { class: 'page' });
  const canEdit = can('config.sign');
  let show = ctx.query.get('show') || 'open';
  const take = (r) => { data = { ...r, choices: r.choices || data.choices }; draw(); };
  const reload = async () => { data = await api.get('/api/offers?fresh=1'); draw(); };

  function normalPrices() {
    const paid = data.editions.filter((e) => !e.free);
    const inputs = paid.map((e) => {
      const input = h('input', { type: 'text', inputmode: 'decimal', spellcheck: 'false', disabled: !canEdit, placeholder: 'No price', 'data-focus': 'price:' + e.id });
      input.value = asInput(e.price_paise);
      return { e, input };
    });
    const save = ui.btn('Save prices', { primary: true, unavailable: true });
    const said = h('span', { class: 'grow' }, 'The price an offer is measured against. It is the same price as on the Plans page.');
    const read = () => {
      const out = {};
      let bad = false;
      for (const { e, input } of inputs) {
        const paise = toPaise(input.value);
        const wrong = Number.isNaN(paise) || (paise !== null && paise < 1);
        input.classList.toggle('invalid', wrong);
        input.setAttribute('aria-invalid', String(wrong));
        bad = bad || wrong;
        if (!wrong && paise !== (typeof e.price_paise === 'number' ? e.price_paise : null)) out[e.id] = paise;
      }
      return { out, bad };
    };
    const refresh = () => {
      const { out, bad } = read();
      clear(said, bad ? h('b', { class: 'badtext' }, 'Type a price in rupees, for example 7499.') : 'The price an offer is measured against. It is the same price as on the Plans page.');
      ui.setAvailable(save, !bad && Object.keys(out).length > 0);
    };
    for (const { input } of inputs) input.addEventListener('input', refresh);
    save.addEventListener('click', async () => {
      const { out, bad } = read();
      if (bad || !Object.keys(out).length) return;
      ui.setAvailable(save, false);
      try { take(await api.put('/api/offers/prices', { prices: out })); ui.toast('Prices saved'); } catch (err) { refresh(); if (err.code !== 'cancelled') ui.fail(err); }
    });
    return ui.card('Normal prices', h('div', { class: 'offerprices' },
      inputs.map(({ e, input }) => ui.field(e.label + ', in rupees', input))),
    canEdit ? { footer: [said, save] } : {});
  }

  async function endNow(o) {
    const ok = await ui.confirm({ title: 'End this offer now?', danger: true, confirm: 'End now',
      text: h('span', null, h('b', null, o.label), ' stops at once: the ' + o.edition_label + ' goes back to ' + rupees(o.normal_paise) + '. An ended offer cannot be started again; make a new one instead.') });
    if (!ok) return;
    try { take(await api.post('/api/offers/' + o.id + '/end')); ui.toast('Offer ended'); } catch (err) { if (err.code !== 'cancelled') ui.fail(err); }
  }

  async function download() {
    try {
      const file = await api.get('/api/offers/export');
      const url = URL.createObjectURL(new Blob([JSON.stringify(file, null, 1)], { type: 'application/json' }));
      const a = h('a', { href: url, download: 'spectranox-offers.json' });
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 2000);
    } catch (err) { ui.fail(err); }
  }

  function table() {
    const rows = data.offers.filter((o) => show === 'all' || (show === 'open' ? o.state !== 'ended' : o.state === show));
    const columns = [
      { key: 'label', label: 'Offer', value: (o) => o.label.toLowerCase(), render: (o) => h('span', null, h('span', { class: 'primary' }, o.label), h('span', { class: 'sub mono' }, o.id)) },
      { key: 'edition', label: 'Edition', value: (o) => o.edition_label, render: (o) => o.edition_label },
      { key: 'price', label: 'Price', num: true, value: (o) => o.price_paise, render: (o) => h('span', null, h('b', null, rupees(o.price_paise)),
        typeof o.normal_paise === 'number' ? h('span', { class: 'sub' }, 'normally ', h('s', null, rupees(o.normal_paise))) : null) },
      { key: 'whom', label: 'For', value: (o) => o.scope, render: whom },
      { key: 'days', label: 'Days', value: (o) => o.ends || '9999', render: (o) => h('span', null, days(o),
        o.ended_at ? h('span', { class: 'sub' }, 'Ended by hand ' + dateTime(o.ended_at)) : null) },
      { key: 'state', label: 'State', value: (o) => o.state, render: (o) => (o.held
        ? h('span', null, ui.status('warn', 'Not shown'), h('span', { class: 'sub' }, 'Not lower than the normal price'))
        : ui.status(...STATE[o.state])) },
    ];
    if (canEdit) {
      columns.push({ key: 'do', label: '', render: (o) => (o.state === 'ended' ? '' : h('span', { class: 'rowbtns' },
        ui.btn('Change', { sm: true, attrs: { 'aria-label': 'Change ' + o.label, 'data-focus': 'change:' + o.id }, onclick: () => offerPanel(data, o, take) }),
        ui.btn('End now', { sm: true, danger: true, attrs: { 'aria-label': 'End ' + o.label + ' now', 'data-focus': 'end:' + o.id }, onclick: () => endNow(o) }))) });
    }
    return ui.dataTable({ id: 'offers', key: (o) => o.id, rows, pageSize: 25,
      empty: ui.empty('coins', show === 'ended' ? 'No offer has ended yet' : 'No offer is running',
        canEdit ? 'Start one with New offer: for example a New Year price for everyone, or a special price for a group or one person.' : 'A super administrator can start one.'),
      columns }).node;
  }

  function draw() {
    const c = data.counts;
    const anyPrice = data.editions.some((e) => typeof e.price_paise === 'number');
    clear(root,
      ui.crumbs([{ label: 'Dashboard', href: '#/' }, { label: 'Offers' }]),
      ui.titlebar('Offers', 'Lower prices for a while', 'Give an edition a lower price for some days: for everyone, like a New Year offer, for some groups, or for one person. The plans screens of the OS show the offer, and the lower price is charged only while the offer really holds for that buyer.'),
      canEdit ? null : ui.banner('info', 'Only a super administrator can change prices and offers.'),
      canEdit && !anyPrice ? ui.banner('warn', h('b', null, 'Set the normal prices first. '), 'An offer needs the normal price of its edition, so that it can be checked to be lower.') : null,
      h('div', { class: 'kpiwrap' }, h('div', { class: 'kpis n4' },
        ui.tile('Running now', c.active, c.active ? 'ok' : null),
        ui.tile('Coming up', c.scheduled, 'info'),
        ui.tile('Ended', c.ended))),
      ui.cmdbar([
        canEdit && { icon: 'plus', label: 'New offer', disabled: !anyPrice, onclick: () => offerPanel(data, null, take) },
        { icon: 'download', label: 'File for the website', title: 'The prices and offers as a file, for a website that keeps its own price list', primary: false, onclick: download },
        '|', { icon: 'refresh', label: 'Refresh', onclick: reload }]),
      h('div', { class: 'section' }, normalPrices()),
      h('div', { class: 'section' },
        ui.tabs([{ id: 'open', label: 'Running and coming up', count: c.active + c.scheduled || null }, { id: 'ended', label: 'Ended', count: c.ended || null }, { id: 'all', label: 'All' }],
          (t) => { show = t; draw(); }, show).node,
        table()));
  }

  draw();
  return root;
}
