// Credits: what costs them and where they went. An AI tool or a feature can be given a price,
// for every edition and differently for one edition; one use is then charged to the licence.
// The prices are part of the signed configuration.
import { h, icon, clear } from '../lib/dom.js';
import * as api from '../lib/api.js';
import * as ui from '../lib/ui.js';
import * as parts from '../lib/parts.js';
import { can } from '../lib/state.js';
import { dateTime, ago, num, plural, shortId } from '../lib/format.js';
import * as C from '../lib/charts.js';

// The uses that were charged, as a table (the Credits page and a licence's own page).
export function spendTable(rows, opts = {}) {
  const columns = [
    { key: 'ts', label: 'When', value: (r) => r.ts, render: (r) => h('span', { class: 'nowrap', title: dateTime(r.ts) }, ago(r.ts)) },
    { key: 'item', label: 'What', value: (r) => r.item_label, render: (r) => h('span', null, h('span', { class: 'primary' }, r.item_label), h('span', { class: 'sub mono' }, r.item)) },
    { key: 'amount', label: 'Credits', num: true, value: (r) => r.amount, render: (r) => num(r.amount) },
    { key: 'balance', label: 'Left after', num: true, value: (r) => r.balance, render: (r) => num(r.balance) },
  ];
  if (!opts.license) {
    columns.push({ key: 'licence', label: 'Licence', value: (r) => r.license_label, render: (r) => h('span', null,
      h('a', { href: '#/licenses/' + r.hash + '?tab=credits' }, r.license_label || 'Licence ' + shortId(r.hash)), h('span', { class: 'sub' }, r.edition_label)) });
    columns.push({ key: 'user', label: 'Person', value: (r) => (r.user ? r.user.name : ''), render: (r) => (r.user ? h('a', { href: '#/users/' + r.user.id }, r.user.name) : h('span', { class: 'faint' }, 'Nobody')) });
  }
  columns.push({ key: 'device', label: 'Device', value: (r) => r.device_name || r.machine,
    render: (r) => h('a', { href: '#/devices/' + r.hash + '/' + r.machine }, r.device_name || 'Device ' + r.machine.slice(0, 8)) });
  return ui.dataTable({ id: opts.license ? 'licence-spends' : 'spends', key: (r) => r.id, rows, pageSize: 25, sort: 'ts', dir: -1,
    empty: ui.empty('coins', 'No credits were used yet', opts.license ? 'Uses of a tool or a feature that has a price appear here.' : 'When a device uses a tool or a feature that has a price, the use appears here.'),
    columns });
}

export async function page(ctx) {
  let data = await api.get('/api/credits');
  const root = h('div', { class: 'page' });
  const body = h('div');
  let tab = ctx.query.get('tab') || 'prices';
  const signable = can('config.sign');
  const ready = () => signable && data.signing.available && data.signed.published;

  function signNote() {
    if (!signable) return ui.banner('info', 'Prices are part of the signed configuration. Only a super administrator can change them.');
    if (!data.signing.available) return ui.banner('warn', h('b', null, 'This server cannot sign. '), data.signing.reason + '. Prices can be changed where the vendor key is.');
    if (!data.signed.published) return ui.banner('warn', h('b', null, 'No signed configuration is published yet. '), h('a', { href: '#/settings' }, 'Publish the first one under Settings.'));
    return ui.banner('info', 'Prices are signed with the vendor key (revision ', h('b', null, String(data.signed.rev)), ', published ' + dateTime(data.signed.issued) + '). Devices show them before a paid use; the price that is charged is always worked out by this server.');
  }

  function prices() {
    const canEdit = ready();
    const columns = [{ id: '', label: 'Every edition' }].concat(data.editions.map((e) => ({ id: e.id, label: e.label })));
    const set = (col, item) => {
      const table = col.id ? (data.prices.editions[col.id] || {}) : data.prices.everyone;
      const value = (table[item.kind] || {})[item.id];
      return Number.isInteger(value) ? value : null;
    };
    const cells = [];                // every input with what it is for
    const save = ui.btn('Publish prices', { primary: true, unavailable: true });
    const problem = h('span', { class: 'grow' }, 'Signed, then published to every device.');

    const read = () => {
      const out = { everyone: {}, editions: Object.fromEntries(data.editions.map((e) => [e.id, {}])) };
      let bad = 0;
      for (const cell of cells) {
        const text = cell.input.value.trim();
        const n = text === '' ? null : Number(text);
        const ok = n === null || (Number.isInteger(n) && n >= 0 && n <= data.max);
        cell.input.classList.toggle('invalid', !ok);
        cell.input.setAttribute('aria-invalid', String(!ok));
        if (!ok) { bad += 1; continue; }
        if (n === null || (!cell.col.id && n === 0)) continue;
        const column = cell.col.id ? out.editions[cell.col.id] : out.everyone;
        (column[cell.item.kind] = column[cell.item.kind] || {})[cell.item.id] = n;
      }
      return { out, bad };
    };
    const first = () => JSON.stringify({ everyone: tidy(data.prices.everyone), editions: Object.fromEntries(data.editions.map((e) => [e.id, tidy(data.prices.editions[e.id])])) });
    const tidy = (t) => Object.fromEntries(Object.entries(t || {}).filter(([, v]) => Object.keys(v).length));
    const hints = () => {
      // An edition's empty box says what applies to it: the price for every edition.
      for (const cell of cells) {
        if (!cell.col.id) continue;
        const base = cells.find((c) => !c.col.id && c.item === cell.item).input.value.trim();
        cell.input.placeholder = base && Number(base) > 0 ? 'Same (' + base + ')' : 'Free';
      }
    };
    const refresh = () => {
      const { out, bad } = read();
      hints();
      clear(problem, bad ? h('b', { class: 'badtext' }, 'A price is a whole number from 0 to ' + num(data.max) + '.') : 'Signed, then published to every device.');
      ui.setAvailable(save, !bad && JSON.stringify(out) !== first());
    };

    const grid = h('div', { class: 'pricegrid' });
    grid.style.setProperty('--cols', String(columns.length));      // through the style object: the page's policy forbids style attributes
    grid.appendChild(h('div', { class: 'prow head', 'aria-hidden': 'true' }, h('span', null, 'What one use costs, in credits'), columns.map((c) => h('span', null, c.label))));
    const families = [];
    for (const item of data.items) {
      let family = families.find((f) => f.name === item.family);
      if (!family) { family = { name: item.family, items: [] }; families.push(family); }
      family.items.push(item);
    }
    const rows = [];
    for (const family of families) {
      const header = h('div', { class: 'family' }, family.name);
      grid.appendChild(header);
      const group = { header, rows: [] };
      for (const item of family.items) {
        const inputs = columns.map((col) => {
          const input = h('input', { type: 'number', min: 0, max: data.max, step: 1, inputmode: 'numeric', disabled: !canEdit,
            placeholder: 'Free', 'aria-label': item.label + ': credits for ' + (col.id ? col.label : 'every edition') });
          const value = set(col, item);
          input.value = value === null ? '' : String(value);
          input.addEventListener('input', refresh);
          cells.push({ input, col, item });
          return h('label', { class: 'pcell' }, h('small', null, col.label), input);
        });
        const row = h('div', { class: 'prow' }, h('div', { class: 'what' }, h('div', { class: 't' }, item.label),
          h('small', null, item.kind === 'features' ? item.about : item.id)), inputs);
        grid.appendChild(row);
        group.rows.push({ node: row, text: (item.label + ' ' + item.id + ' ' + family.name).toLowerCase(), item });
      }
      rows.push(group);
    }
    hints();

    const find = h('input', { type: 'search', placeholder: 'Find a tool or a feature', 'aria-label': 'Find a tool or a feature', spellcheck: 'false' });
    const onlyPriced = ui.switchBox(false, 'Only what has a price', () => filter(), false, 'Only what has a price');
    const none = h('p', { class: 'help', hidden: true }, 'Nothing matches.');
    function filter() {
      const q = find.value.trim().toLowerCase();
      let shown = 0;
      for (const group of rows) {
        let any = false;
        for (const row of group.rows) {
          const priced = cells.some((c) => c.item === row.item && c.input.value.trim() !== '' && Number(c.input.value) > 0);
          const show = (!q || row.text.includes(q)) && (!onlyPriced.input.checked || priced);
          row.node.hidden = !show;
          any = any || show;
          shown += show ? 1 : 0;
        }
        group.header.hidden = !any;
      }
      none.hidden = shown > 0;
    }
    find.addEventListener('input', filter);

    save.addEventListener('click', async () => {
      const { out, bad } = read();
      if (bad) return;
      const ok = await ui.confirm({ title: 'Publish these prices?', confirm: 'Publish',
        text: 'Devices charge them from the next use on. A use that costs credits does not start when the licence has too few.' });
      if (!ok) return;
      ui.setAvailable(save, false);
      try {
        await api.put('/api/credits/prices', out);
        ui.toast('Prices published');
        data = await api.get('/api/credits?fresh=1');
        draw();
      } catch (err) { refresh(); if (err.code !== 'cancelled') ui.fail(err); }
    });

    return h('div', null, signNote(),
      h('p', { class: 'section muted' }, 'A price in the first column holds for every edition. An edition\u2019s own box overrides it: a number is that edition\u2019s price, 0 means included in that edition, empty means the price for every edition applies.'),
      h('div', { class: 'filters' }, h('div', { class: 'find' }, icon('search', 16), find), onlyPriced.node),
      grid, none,
      h('p', { class: 'help' }, 'An AI tool is charged when the assistant runs it, after the person agreed where a confirmation is asked. A feature is charged when one use of it starts. ',
        'Spectranox Cloud is not in this list: the gateway charges it by use. A tool somebody runs by hand in a terminal is not charged.'),
      canEdit ? h('div', { class: 'savebar' }, problem, save) : null);
  }

  function used() {
    // Per day by edition, and what the credits went on, for the period chosen in the card.
    const graph = C.graphCard({
      key: 'credits', title: 'Credits used per day', figure: 'credits', what: ['credit used', 'credits used'], by: 'by edition', unit: ['credit', 'credits'],
      empty: 'No credits were used in this period', label: 'Credits used per day',
      rank: { title: 'What they were used on', empty: 'Nothing that has a price was used in this period.', sub: (r) => plural(r.uses, 'use') },
    });
    return h('div', null, h('div', { class: 'section' }, graph.node),
      h('div', { class: 'section' }, h('h2', null, 'Latest uses'), spendTable(data.recent).node));
  }

  function draw() {
    const s = data.summary;
    const priced = data.items.filter((i) => Object.values(data.effective).some((e) => (e[i.kind] || {})[i.id] > 0)).length;
    clear(root,
      ui.crumbs([{ label: 'Dashboard', href: '#/' }, { label: 'Credits' }]),
      ui.titlebar('Credits', 'Prices and use', 'Every licence has credits. Give an AI tool or a feature a price and each use of it is charged to the licence of the device, for every edition or differently for one.'),
      parts.writeBlocked(),
      h('div', { class: 'kpiwrap' }, h('div', { class: 'kpis n4' },
        ui.tile('Credits held', num(s.held), 'info', null, 'on ' + plural(s.licenses_with, 'licence')),
        ui.tile('Used, last 24 hours', num(s.last_day.credits), 'teal', null, plural(s.last_day.uses, 'use')),
        ui.tile('Used, last 7 days', num(s.last_week.credits), 'violet', null, plural(s.last_week.uses, 'use')),
        ui.tile('Things with a price', num(priced), priced ? 'warn' : 'ok', null, priced ? 'of ' + data.items.length + ' that can have one' : 'everything is free to use'))),
      ui.tabs([{ id: 'prices', label: 'Prices' }, { id: 'used', label: 'Where credits went', count: s.last_month.uses || null }], (t) => { tab = t; clear(body, tab === 'used' ? used() : prices()); }, tab).node,
      body);
    clear(body, tab === 'used' ? used() : prices());
  }

  draw();
  return root;
}
