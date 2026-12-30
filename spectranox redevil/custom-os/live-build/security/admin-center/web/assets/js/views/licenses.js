// Licences: the list, issuing new ones, and one licence with its devices, guardrails and notices.
import { h, icon, clear } from '../lib/dom.js';
import * as api from '../lib/api.js';
import * as ui from '../lib/ui.js';
import * as parts from '../lib/parts.js';
import { can, go, service } from '../lib/state.js';
import { day, dateTime, num, shortId, daysUntil, csvCell, downloadText, plural } from '../lib/format.js';
import { layerEditor, effectiveView, layerPath } from '../lib/layers.js';
import { spendTable } from './credits.js';
import * as C from '../lib/charts.js';

const EDITION_CHIP = { student: '', security: 'blue', enterprise: 'amber' };

// ---------- the list ----------
export async function list(ctx) {
  const data = await api.get('/api/licenses');
  const filter = { q: '', state: ctx.query.get('state') || '', edition: ctx.query.get('edition') || '', flag: ctx.query.get('flag') || '' };
  const page = h('div', { class: 'page' });
  const count = h('span');
  const bar = h('div');

  const matches = (r) => {
    if (filter.state && r.state !== filter.state) return false;
    if (filter.edition && r.edition !== filter.edition) return false;
    if (filter.flag === 'over' && !r.over_limit) return false;
    if (filter.flag === 'expiring') { const left = daysUntil(r.expires); if (left === null || left > 30 || left <= 0) return false; }
    if (filter.flag === 'unassigned' && (r.user || r.org)) return false;
    if (filter.flag === 'osadmin' && !r.os_admin) return false;
    if (!filter.q) return true;
    return [r.label, r.hash, r.key_hint, r.user && r.user.name, r.user && r.user.email, r.org && r.org.name, r.group && r.group.name, r.notes]
      .some((v) => v && String(v).toLowerCase().includes(filter.q));
  };

  const table = ui.dataTable({ id: 'licenses',
    key: (r) => r.hash, selectable: can('licenses.write') || can('licenses.revoke') || can('licenses.credits'),
    columns: [
      { key: 'label', label: 'Licence', value: (r) => (r.label || r.hash).toLowerCase(),
        render: (r) => h('span', null, h('a', { class: 'primary', href: '#/licenses/' + r.hash }, parts.licenseName(r)), h('span', { class: 'sub mono' }, r.key_hint || shortId(r.hash)), r.os_admin ? h('span', { class: 'sub' }, ui.chip('OS administrator', 'blue')) : null) },
      { key: 'edition', label: 'Edition', value: (r) => r.edition, render: (r) => ui.chip(r.edition_label.replace(' Edition', ''), EDITION_CHIP[r.edition]) },
      { key: 'state', label: 'State', value: (r) => r.state, render: parts.licenseState },
      { key: 'owner', label: 'Assigned to', value: (r) => ((r.user && r.user.name) || (r.org && r.org.name) || '').toLowerCase(),
        render: (r) => (r.user ? parts.person(r.user) : (r.org ? h('a', { href: '#/orgs/' + r.org.id }, r.org.name) : h('span', { class: 'faint' }, 'Unassigned'))) },
      { key: 'group', label: 'Group', value: (r) => (r.group ? r.group.name.toLowerCase() : ''), render: (r) => (r.group ? h('a', { href: '#/groups/' + r.group.id }, r.group.name) : '') },
      { key: 'devices', label: 'Devices', value: (r) => r.places, render: (r) => ui.seats(r.places, r.max_devices) },
      { key: 'credits', label: 'Credits', num: true, value: (r) => r.credits.balance, render: (r) => num(r.credits.balance) },
      { key: 'expires', label: 'Expires', value: (r) => r.expires || '9999', render: (r) => parts.expiry(r.expires) },
    ],
    rows: [], onRow: (r) => go('#/licenses/' + r.hash),
    empty: ui.empty('key', 'No licences match', 'Change the filters, or issue the first licence.'),
    onSelect: () => drawBar(),
  });

  const apply = () => {
    const rows = data.licenses.filter(matches);
    table.setRows(rows);
    clear(count, plural(rows.length, 'licence'));
  };

  const bulk = async (action, extra, sentence) => {
    const chosen = table.selected();
    try {
      const result = await api.post('/api/licenses/bulk', Object.assign({ hashes: chosen.map((r) => r.hash), action }, extra));
      ui.toast(sentence + ': ' + result.done + ' done' + (result.failed.length ? ', ' + result.failed.length + ' failed' : ''), result.failed.length ? 'bad' : undefined);
      ctx.reload();
    } catch (err) { ui.fail(err); }
  };

  function drawBar() {
    const n = table.selected().length;
    const items = [
      can('licenses.issue') && { icon: 'plus', label: 'Issue licences', onclick: () => issuePanel(ctx) },
      { icon: 'refresh', label: 'Refresh', onclick: () => go('#/licenses') },
      { icon: 'download', label: 'Export', onclick: () => exportCsv(data.licenses.filter(matches)) },
    ];
    if (n) {
      items.push('|');
      if (can('licenses.write')) {
        items.push({ icon: 'pause', label: 'Suspend', onclick: async () => {
          const r = await ui.confirm({ title: 'Suspend ' + plural(n, 'licence') + '?', text: 'The desktop keeps working. Spectranox AI, the cloud and model downloads stop until you resume.', confirm: 'Suspend', reason: true, reasonPlaceholder: 'For example: payment failed' });
          if (r) bulk('suspend', { reason: r.reason }, 'Suspended');
        } });
        items.push({ icon: 'play', label: 'Resume', onclick: () => bulk('resume', {}, 'Resumed') });
        items.push({ icon: 'layers', label: 'Assign to group', onclick: () => assignDialog('group', n, bulk) });
        items.push({ icon: 'building', label: 'Assign to organisation', onclick: () => assignDialog('org', n, bulk) });
      }
      if (can('licenses.credits')) {
        items.push({ icon: 'coins', label: 'Add credits', onclick: async () => {
          const r = await ui.dialog({ title: 'Add credits to ' + plural(n, 'licence'), confirm: 'Add', fields: [{ name: 'amount', label: 'Credits for each licence', type: 'number', min: 1 }],
            onConfirm: (v, f) => (Number.isInteger(v.amount) && v.amount > 0 ? v : f.error('amount', 'Enter a whole number above zero.')) });
          if (r) bulk('credits', { amount: r.amount }, 'Credits added');
        } });
      }
      if (can('licenses.revoke')) {
        items.push({ icon: 'block', label: 'Revoke', danger: true, onclick: async () => {
          const r = await ui.confirm({ title: 'Revoke ' + plural(n, 'licence') + '?', danger: true, confirm: 'Revoke', reason: true, reasonRequired: true,
            text: h('span', null, 'Devices lose Spectranox AI within seconds and return to the licence screen at their next start. ', h('b', null, 'A revoke is final on a device:'), ' after an un-revoke the user has to enter the key again. To pause instead, use Suspend.') });
          if (r) bulk('revoke', { reason: r.reason }, 'Revoked');
        } });
      }
    }
    clear(bar, ui.cmdbar(items, h('span', null, n ? n + ' selected of ' : '', count)));
  }

  const find = ui.finder('Search by label, user, organisation, key ending or ID', (q) => { filter.q = q; apply(); });
  const stateSel = ui.selectFilter('State', ['active', 'suspended', 'cancelled', 'expired', 'revoked', 'unpublished'].map((s) => ({ value: s, label: s })), (v) => { filter.state = v; apply(); });
  stateSel.value = filter.state;
  const edSel = ui.selectFilter('Edition', data.editions.map((e) => ({ value: e.id, label: e.label })), (v) => { filter.edition = v; apply(); });
  edSel.value = filter.edition;
  const flagSel = ui.selectFilter('Needs attention', [{ value: 'over', label: 'over the device limit' }, { value: 'expiring', label: 'expires within 30 days' }, { value: 'unassigned', label: 'assigned to nobody' }, { value: 'osadmin', label: 'OS administrators' }], (v) => { filter.flag = v; apply(); });
  flagSel.value = filter.flag;

  clear(page,
    ui.crumbs([{ label: 'Dashboard', href: '#/' }, { label: 'Licences' }]),
    ui.titlebar('Licences', null, 'Every key you issued: its edition, who it belongs to, how many of its seats are in use, and its credits.'),
    parts.writeBlocked(), parts.exportNote(),
    data.errors && data.errors.length ? ui.banner('bad', h('b', null, 'The licence database did not answer completely. '), data.errors.join(' ')) : null,
    C.graphCard({ key: 'licences', title: 'Licences issued per day', figure: 'licences', rising: 'good', what: ['licence issued', 'licences issued'], by: 'by edition', unit: ['licence', 'licences'],
      empty: 'No licence was issued in this period', compact: true }).node,
    bar, h('div', { class: 'filters' }, find.node, stateSel, edSel, flagSel), table.node);
  drawBar();
  apply();
  if (ctx.query.get('new') === '1' && can('licenses.issue')) {                                    // from search or a shortcut
    const here = ui.pageToken();
    setTimeout(() => { if (here()) issuePanel(ctx); }, 60);
  }
  return page;
}

function exportCsv(rows) {
  const head = ['label', 'id', 'key_ending', 'edition', 'state', 'user', 'email', 'organisation', 'group', 'devices_in_use', 'device_limit', 'credits', 'expires', 'issued', 'os_administrator'];
  const lines = [head.join(',')].concat(rows.map((r) => [r.label, r.hash, r.key_hint.replace('\u2026-', ''), r.edition_label, r.state, r.user ? r.user.name : '', r.user ? r.user.email : '',
    r.org ? r.org.name : '', r.group ? r.group.name : '', r.places, r.max_devices, r.credits.balance, r.expires || '', r.created, r.os_admin ? 'yes' : 'no'].map(csvCell).join(',')));
  downloadText('spectranox-licences.csv', lines.join('\r\n'));
}

async function assignDialog(kind, n, bulk) {
  const here = ui.pageToken();
  const data = await api.get(kind === 'group' ? '/api/groups' : '/api/orgs');
  if (!here()) return;
  const items = kind === 'group' ? data.groups : data.orgs;
  const r = await ui.dialog({
    title: 'Assign ' + plural(n, 'licence') + ' to ' + (kind === 'group' ? 'a group' : 'an organisation'), confirm: 'Assign',
    text: kind === 'group' ? 'The devices of these licences get the group\u2019s guardrails within seconds.' : null,
    fields: [{ name: 'value', label: kind === 'group' ? 'Group' : 'Organisation', type: 'select',
      options: [{ value: '', label: kind === 'group' ? 'No group (remove)' : 'No organisation (remove)' }].concat(items.map((x) => ({ value: x.id, label: x.name }))) }],
  });
  if (r) bulk(kind, { value: r.value || null }, 'Assigned');
}

// ---------- issuing ----------
async function issuePanel(ctx, preset = {}) {
  const here = ui.pageToken();
  const [lic, orgs, groups, users] = await Promise.all([api.get('/api/licenses'), api.get('/api/orgs'), api.get('/api/groups'), api.get('/api/users')]);
  if (!here()) return;
  const none = (label) => [{ value: '', label }];
  const f = ui.form([
    // The edition has a row of its own: its text ("... up to 24B, 2 devices") must be readable in full.
    { name: 'edition', label: 'Edition', type: 'select', value: preset.edition || 'student',
      options: lic.editions.map((e) => ({ value: e.id, label: e.label + ' (up to ' + String(e.max_tier).toUpperCase() + ', ' + plural(e.max_devices, 'device') + ')' })) },
    [{ name: 'count', label: 'How many', type: 'number', min: 1, max: 500, value: 1 },
      { name: 'max_devices', label: 'Devices per licence', type: 'number', min: 1, optional: true, placeholder: 'The edition\u2019s' }],
    [{ name: 'credits', label: 'Starting credits', type: 'number', min: 0, optional: true, placeholder: '0', hint: 'For Spectranox Cloud.' },
      { name: 'expires', label: 'Last valid day', type: 'date', optional: true, hint: 'Empty: no end date.' }],
    { name: 'label', label: 'Label', optional: true, maxlength: 200, placeholder: 'Order 1042, Batch 12', hint: 'For your records. Never sent to devices.' },
    { name: 'org_id', label: 'Organisation', type: 'select', value: preset.org_id || '', options: none('None').concat(orgs.orgs.map((o) => ({ value: o.id, label: o.name }))) },
    { name: 'group_id', label: 'Group', type: 'select', value: preset.group_id || '', hint: 'The group\u2019s guardrails apply from the first start.',
      options: none('None').concat(groups.groups.map((g) => ({ value: g.id, label: g.name }))) },
    { name: 'user_id', label: 'User', type: 'select', value: preset.user_id || '', hint: 'Only when issuing a single licence. Users also register themselves on the device.',
      options: none('Nobody yet').concat(users.users.map((u) => ({ value: u.id, label: u.name + (u.email ? ' (' + u.email + ')' : '') }))) },
  ]);
  const p = ui.panel({
    title: 'Issue licences', subtitle: 'A key is 25 letters and digits. It works on a device as soon as it is issued.', body: f.node,
    footer: (panel) => [
      ui.btn('Issue', { primary: true, onclick: async () => {
        f.clearErrors();
        const v = f.get();
        if (!Number.isInteger(v.count) || v.count < 1 || v.count > 500) return f.error('count', 'Enter a number from 1 to 500.');
        if (v.user_id && v.count > 1) return f.error('user_id', 'Several licences can go to an organisation or a group, not to one person.');
        const body = { count: v.count, edition: v.edition };
        for (const k of ['credits', 'max_devices']) if (v[k] !== null) body[k] = v[k];
        for (const k of ['expires', 'label', 'org_id', 'group_id', 'user_id']) if (v[k]) body[k] = v[k];
        try {
          const made = await api.post('/api/licenses', body);
          showKeys(panel, made, v, (lic.editions.find((e) => e.id === v.edition) || {}).label || v.edition);
        } catch (err) { f.fail(err.message); }
        return null;
      } }),
      ui.btn('Cancel', { onclick: () => panel.close() }),
    ],
    onClose: () => { if (p.issued) ctx.reload(); },
  });
}

function showKeys(panel, made, values, editionName) {
  panel.issued = true;
  const keys = made.licenses.map((l) => l.key);
  panel.setBody(
    ui.banner('ok', h('b', null, plural(keys.length, 'licence') + ' issued. '), 'Copy the keys now. Later a key is shown only with \u201cShow key\u201d, after you confirm your password.'),
    made.export ? ui.banner('info', 'Export mode: the keys work on devices after you import the file ', h('span', { class: 'mono' }, 'licenses-to-import.json'), ' in the Firebase console.') : null,
    h('div', { class: 'section keylist' }, made.licenses.map((l) => h('div', { class: 'keybox' }, h('span', { class: 'grow' }, l.key),
      h('button', { class: 'iconbtn', type: 'button', 'aria-label': 'Copy key', onclick: () => ui.copyText(l.key, 'Key copied') }, icon('copy', 16))))));
  panel.setFooter(
    ui.btn('Copy all', { primary: true, icon: 'copy', onclick: () => ui.copyText(keys.join('\n'), 'Keys copied') }),
    ui.btn('Download CSV', { icon: 'download', onclick: () => downloadText('spectranox-keys.csv',
      ['license_key,edition,label'].concat(made.licenses.map((l) => [l.key, editionName, values.label].map(csvCell).join(','))).join('\r\n')) }),
    ui.btn('Done', { onclick: () => panel.close() }));
}

// ---------- one licence ----------
export async function detail(ctx, hash) {
  const page = h('div', { class: 'page' });
  let data = await api.get('/api/licenses/' + hash);
  const body = h('div');
  const head = h('div');
  let tab = ctx.query.get('tab') || 'overview';

  const reload = async (fresh = true) => {
    data = await api.get('/api/licenses/' + hash + (fresh ? '?fresh=1' : ''));
    draw();
  };
  const act = async (fn, done) => { try { await fn(); if (done) ui.toast(done); await reload(); } catch (err) { if (err.code !== 'cancelled') ui.fail(err); } };

  function commands() {
    const lic = data.license;
    const published = lic.in_database;
    const items = [];
    if (can('licenses.reveal') && lic.in_ledger) items.push({ icon: 'eye', label: 'Show key', onclick: () => act(async () => {
      const r = await api.post('/api/licenses/' + hash + '/reveal');
      await ui.dialog({ title: 'Licence key', cancel: false, confirm: 'Close', text: h('div', null,
        h('div', { class: 'keybox' }, h('span', { class: 'grow' }, r.key), h('button', { class: 'iconbtn', type: 'button', 'aria-label': 'Copy key', onclick: () => ui.copyText(r.key, 'Key copied') }, icon('copy', 16))),
        h('p', { class: 'muted' }, 'That you looked at this key is recorded in the audit log.')) });
    }) });
    if (can('licenses.write')) items.push({ icon: 'edit', label: 'Edit', onclick: () => editPanel(data, reload) });
    if (can('licenses.os_admin') && published) items.push({ icon: 'shield', label: 'OS administrator', onclick: async () => {
      const on = !lic.os_admin;
      const r = await ui.confirm(on
        ? { title: 'Make this licence an OS administrator?', confirm: 'Make OS administrator',
          text: 'Whoever uses the OS with this licence can open AI Studio, train and change the AI, and edit menus and widgets. It starts at the next licence check of each device.' }
        : { title: 'Remove OS administrator?', confirm: 'Remove', danger: true,
          text: 'AI Studio, training and menu editing are switched off on the devices of this licence, at the next licence check of each device. Everything else keeps working.' });
      if (r) act(() => api.put('/api/licenses/' + hash + '/os-admin', { on }), on ? 'This licence is an OS administrator now' : 'OS administrator removed');
    } });
    if (can('licenses.credits') && published) items.push({ icon: 'coins', label: 'Credits', onclick: () => creditsDialog(lic, hash, reload) });
    if (can('licenses.write') && published) {
      if (lic.state === 'suspended') items.push({ icon: 'play', label: 'Resume', onclick: () => act(() => api.post('/api/licenses/' + hash + '/state', { action: 'resume' }), 'Licence resumed') });
      else if (lic.state === 'active' || lic.state === 'cancelled') {
        items.push({ icon: 'pause', label: 'Suspend', onclick: async () => {
          const r = await ui.confirm({ title: 'Suspend this licence?', confirm: 'Suspend', reason: true, reasonPlaceholder: 'For example: payment failed',
            text: 'The desktop keeps working. Spectranox AI, the cloud and model downloads stop on its devices within seconds, with a notice that says why, until you resume.' });
          if (r) act(() => api.post('/api/licenses/' + hash + '/state', { action: 'suspend', reason: r.reason }), 'Licence suspended');
        } });
      }
      if (lic.state === 'active') items.push({ icon: 'clock', label: 'Cancel subscription', onclick: async () => {
        const r = await ui.dialog({ title: 'Mark the subscription as cancelled', confirm: 'Mark as cancelled', text: 'The licence keeps working until the last paid day, then it expires.',
          fields: [{ name: 'period_end', label: 'Last paid day', type: 'date' }], onConfirm: (v, f) => (v.period_end ? v : f.error('period_end', 'Choose the last paid day.')) });
        if (r) act(() => api.post('/api/licenses/' + hash + '/state', { action: 'cancel', period_end: r.period_end }), 'Marked as cancelled');
      } });
    }
    if (can('licenses.revoke') && published) {
      if (lic.state === 'revoked') items.push({ icon: 'refresh', label: 'Undo revoke', onclick: async () => {
        const r = await ui.confirm({ title: 'Undo the revoke?', confirm: 'Undo revoke', text: 'The key becomes valid again. On each device the user has to enter the key once more (Settings, License, or the licence screen at the next start).' });
        if (r) act(() => api.post('/api/licenses/' + hash + '/state', { action: 'unrevoke' }), 'Revoke undone');
      } });
      else items.push({ icon: 'block', label: 'Revoke', danger: true, onclick: async () => {
        const r = await ui.confirm({ title: 'Revoke this licence?', danger: true, confirm: 'Revoke', reason: true, reasonRequired: true,
          text: h('span', null, 'Its ', plural(lic.devices.activated, 'device'), ' lose Spectranox AI within seconds and return to the licence screen at the next start. ', h('b', null, 'A revoke is final on a device:'), ' after undoing it the user enters the key again. To pause instead, use Suspend.') });
        if (r) act(() => api.post('/api/licenses/' + hash + '/state', { action: 'revoke', reason: r.reason }), 'Licence revoked');
      } });
    }
    if (can('notices.write') && published) items.push({ icon: 'megaphone', label: 'Send a notice', onclick: () => parts.noticePanel({ license: hash, licenseLabel: parts.licenseName(lic) }, () => reload()) });
    items.push('|', { icon: 'refresh', label: 'Refresh', onclick: () => act(async () => {}) });
    return ui.cmdbar(items);
  }

  // What this licence pays for and what it used its credits on.
  async function creditsTab() {
    const lic = data.license;
    const c = lic.credits;
    const here = ui.pageToken();
    clear(body, ui.loading('Loading the credits'));
    let got;
    try { got = await api.get('/api/licenses/' + hash + '/spends'); } catch (err) { if (here()) clear(body, ui.banner('bad', err.message)); return; }
    if (!here() || tab !== 'credits') return;
    const names = Object.fromEntries(got.items.map((i) => [i.kind + ':' + i.id, i.label]));
    const priced = ['tools', 'features'].flatMap((kind) => Object.entries(got.prices[kind] || {}).map(([id, n]) => [names[kind + ':' + id] || id, n]));
    clear(body,
      h('div', { class: 'kpiwrap' }, h('div', { class: 'kpis n3' },
        ui.tile('Credit balance', num(c.balance), c.balance > 0 ? 'info' : 'warn', null, c.updated ? 'changed ' + dateTime(c.updated) : null),
        ui.tile('Granted in all', num(c.granted), 'teal'),
        ui.tile('Used in all', num(c.used), 'violet'))),
      h('div', { class: 'section' }, C.graphCard({
        key: 'licence-credits', title: 'Credits this licence used per day', figure: 'credits', license: hash, what: ['credit used', 'credits used'], unit: ['credit', 'credits'],
        empty: 'This licence used no credits in this period', label: 'Credits this licence used per day',
        rank: { title: 'What they were used on', empty: 'Nothing that has a price was used in this period.', sub: (r) => plural(r.uses, 'use') },
      }).node),
      h('div', { class: 'section' }, h('h2', null, 'What costs credits for this licence'),
        priced.length ? h('div', { class: 'sectionbox' }, priced.map(([label, n]) => h('div', { class: 'line' }, h('div', { class: 'grow t' }, label), h('b', { class: 'nowrap' }, num(n) + (n === 1 ? ' credit' : ' credits') + ' a use'))))
          : h('p', { class: 'help' }, 'Nothing has a price in the ' + lic.edition_label + '.'),
        h('p', { class: 'help' }, 'Prices are set for every edition and for each edition under ', h('a', { href: '#/credits' }, 'Credits'), '. Spectranox Cloud is charged by use by the gateway and is part of “Used in all”, not of the list below.')),
      h('div', { class: 'section' }, h('h2', null, 'Uses that were charged'), spendTable(got.spends, { license: true }).node));
  }

  function overview() {
    const lic = data.license;
    const c = lic.credits;
    return h('div', { class: 'cards' },
      ui.card('Licence', ui.kv([
        ['State', h('span', null, parts.licenseState(lic), lic.state_reason ? h('span', { class: 'sub muted' }, lic.state_reason) : null)],
        ['Edition', lic.edition_label],
        ['Largest model size', h('span', null, String(lic.max_tier_effective || '').toUpperCase(), lic.max_tier ? ' (set for this licence)' : h('span', { class: 'muted' }, ' (from the edition)'))],
        ['Expires', parts.expiry(lic.expires)],
        lic.plan ? ['Subscription', (lic.plan.status || '') + (lic.plan.period_end ? ', paid until ' + day(lic.plan.period_end) : '')] : null,
        ['OS administrator', parts.osAdmin(lic)],
        ['Issued', dateTime(lic.created)],
        ['Label', lic.label],
        ['Key', lic.key_hint ? h('span', { class: 'mono' }, lic.key_hint) : h('span', { class: 'muted' }, 'Not in the ledger of this server')],
        parts.hashRow('Licence ID', lic.hash),
      ].filter(Boolean)), { w: 6 }),
      h('div', { class: 'card w6' },
        h('header', null, h('h2', null, 'Seats and credits')),
        h('div', { class: 'body' },
          h('div', { class: 'tiles' }, ui.tile('Seats in use', lic.places + ' / ' + lic.max_devices, lic.over_limit ? 'bad' : 'ok'),
            ui.tile('Blocked devices', lic.devices.blocked, lic.devices.blocked ? 'warn' : ''), ui.tile('Credit balance', num(c.balance), c.balance > 0 ? 'info' : '')),
          h('div', { class: 'section' }, ui.kv([['Credits granted', num(c.granted)], ['Credits used', num(c.used)], ['Last credit change', c.updated ? dateTime(c.updated) : '']])),
          lic.over_limit ? ui.banner('warn', 'More devices use this licence than it allows. ',
            can('devices.write') ? h('button', { class: 'linkbtn', type: 'button', onclick: () => act(() => api.post('/api/licenses/enforce-devices', { hash }), 'Newest devices over the limit were blocked') }, 'Block the newest ones over the limit') : null) : null)),
      ui.card('Assigned to', ui.kv([
        ['User', parts.person(lic.user, 'Nobody')],
        ['Organisation', lic.org ? h('a', { href: '#/orgs/' + lic.org.id }, lic.org.name) : ''],
        ['Group', lic.group ? h('a', { href: '#/groups/' + lic.group.id }, lic.group.name) : ''],
        ['Notes', lic.notes],
      ]), { w: 12 }));
  }

  function devicesTab() {
    const lic = data.license;
    const table = ui.dataTable({
      key: (r) => r.machine, rows: data.devices, onRow: (r) => go('#/devices/' + hash + '/' + r.machine),
      empty: ui.empty('device', 'No device has activated this licence yet', 'A device appears here the first time its user enters the key.'),
      columns: [
        { key: 'name', label: 'Device', value: (r) => (r.name || r.machine).toLowerCase(), render: (r) => h('span', null, h('a', { class: 'primary', href: '#/devices/' + hash + '/' + r.machine }, parts.deviceName(r)), h('span', { class: 'sub mono' }, r.machine)) },
        { key: 'user', label: 'Account', value: (r) => (r.user ? r.user.name.toLowerCase() : ''), render: (r) => (r.user ? parts.person(r.user) : h('span', { class: 'faint' }, 'Not registered')) },
        { key: 'activated', label: 'Activated', value: (r) => r.activated, render: (r) => day(r.activated) },
        { key: 'version', label: 'OS version', value: (r) => r.version },
        { key: 'checkin', label: 'Last check-in', value: (r) => r.last_checkin || '', render: parts.checkin },
        { key: 'blocked', label: 'Access', value: (r) => (r.blocked ? 1 : 0), render: (r) => (r.blocked ? ui.status('bad', 'Blocked', 'block') : ui.status('ok', 'Allowed')) },
        { key: 'layer', label: 'Guardrails', render: (r) => (r.has_layer ? ui.chip('Own settings', 'blue') : h('span', { class: 'muted' }, 'Inherited')) },
      ],
    });
    return h('div', null, ui.cmdbar([
      can('devices.write') && lic.over_limit && { icon: 'block', label: 'Block devices over the limit', onclick: () => act(() => api.post('/api/licenses/enforce-devices', { hash }), 'Newest devices over the limit were blocked') },
    ], plural(data.devices.length, 'device') + ', limit ' + lic.max_devices), table.node);
  }

  function guardrailsTab() {
    if (!data.effective) return ui.empty('lock', data.license.in_database ? 'Your role cannot see guardrails' : 'Publish this licence first');
    const holder = h('div');
    let mode = 'result';
    const drawMode = () => {
      if (mode === 'result') { clear(holder, effectiveView(data.effective, data.catalog, 'license')); return; }
      const save = ui.btn('Save', { primary: true, unavailable: true });
      const editor = layerEditor(data.catalog, data.effective.layers.license, { readOnly: !can('guardrails.write'), canRedteam: can('guardrails.redteam'), onChange: (dirty) => { ui.setAvailable(save, dirty); } });
      save.addEventListener('click', async () => {
        ui.setAvailable(save, false);
        try {
          const r = await api.put('/api/licenses/' + hash + '/layer', { layer: editor.value() });
          data.effective = r.effective;
          ui.toast('Saved. Connected devices follow within seconds.');
          await reload();
        } catch (err) { ui.setAvailable(save, true); ui.fail(err); }
      });
      clear(holder, editor.node, can('guardrails.write') ? h('div', { class: 'savebar' }, h('span', { class: 'grow' }, 'Applies to every device of this licence, on top of the wider levels.'), save) : null);
    };
    const pick = ui.tabs([{ id: 'result', label: 'Result for this licence' }, { id: 'own', label: 'This licence\u2019s own settings' }], (id) => { mode = id; drawMode(); }, mode);
    drawMode();
    return h('div', null,
      h('p', { class: 'section muted' }, 'Guardrails come from four levels. A device of this licence can add its own on its device page.'),
      layerPath(data.effective, data.catalog.layer_labels, 'license'), pick.node, holder);
  }

  function draw() {
    const lic = data.license;
    clear(head,
      ui.crumbs([{ label: 'Dashboard', href: '#/' }, { label: 'Licences', href: '#/licenses' }, { label: parts.licenseName(lic) }]),
      h('div', { class: 'entity' }, h('div', { class: 'icon' }, icon('key', 28)),
        h('div', null, h('h1', null, parts.licenseName(lic)),
          h('div', { class: 'meta' }, parts.licenseState(lic), ui.chip(lic.edition_label, EDITION_CHIP[lic.edition]),
            lic.key_hint ? h('span', { class: 'mono' }, lic.key_hint) : null,
            lic.user ? h('span', null, 'User: ', h('a', { href: '#/users/' + lic.user.id }, lic.user.name)) : null))),
      !lic.in_database ? ui.banner('warn', h('b', null, 'Not published. '), 'This licence is in the ledger but not in the licence database, so no device can activate it yet. ',
        can('settings.manage') ? h('a', { href: '#/settings' }, 'Publish the ledger under Settings.') : 'Ask a super administrator to publish the ledger.') : null,
      parts.writeBlocked(), commands());
    const tabBar = ui.tabs([
      { id: 'overview', label: 'Overview' }, { id: 'devices', label: 'Devices', count: data.devices.length },
      { id: 'guardrails', label: 'Guardrails' }, { id: 'credits', label: 'Credits' }, { id: 'notices', label: 'Notices', count: data.notices.length }, { id: 'activity', label: 'Activity' },
    ], (id) => { tab = id; drawTab(); }, tab);
    head.appendChild(tabBar.node);
    drawTab();
  }

  function drawTab() {
    if (tab === 'overview') clear(body, overview());
    else if (tab === 'devices') clear(body, devicesTab());
    else if (tab === 'guardrails') clear(body, guardrailsTab());
    else if (tab === 'credits') creditsTab();
    else if (tab === 'notices') clear(body, h('div', { class: 'section' }, parts.noticeList(data.notices, can('notices.write'), () => reload())));
    else clear(body, h('div', { class: 'section' }, parts.activity(data.activity)));
  }

  clear(page, head, body);
  draw();
  return page;
}

async function editPanel(data, reload) {
  const lic = data.license;
  const hash = lic.hash;
  const here = ui.pageToken();
  const [all, orgs, groups, users] = await Promise.all([api.get('/api/licenses'), api.get('/api/orgs'), api.get('/api/groups'), api.get('/api/users')]);
  if (!here()) return;
  const none = (label) => [{ value: '', label }];
  const published = lic.in_database;
  const f = ui.form([
    lic.in_ledger ? { name: 'label', label: 'Label', value: lic.label, maxlength: 200, hint: 'For your records. Never sent to devices.' } : null,
    published ? [{ name: 'edition', label: 'Edition', type: 'select', value: lic.edition, options: all.editions.map((e) => ({ value: e.id, label: e.label })) },
      { name: 'max_tier', label: 'Largest model size', type: 'select', value: lic.max_tier || '', options: none('The edition\u2019s').concat(all.tiers.map((t) => ({ value: t.id, label: t.label }))) }] : null,
    published ? [{ name: 'max_devices', label: 'Devices allowed', type: 'number', min: 1, value: lic.max_devices },
      { name: 'expires', label: 'Last valid day', type: 'date', value: lic.expires || '', optional: true, hint: 'Empty: no end date.' }] : null,
    { name: 'user_id', label: 'User', type: 'select', value: lic.user ? lic.user.id : '', options: none('Nobody').concat(users.users.map((u) => ({ value: u.id, label: u.name + (u.email ? ' (' + u.email + ')' : '') }))) },
    { name: 'org_id', label: 'Organisation', type: 'select', value: lic.org ? lic.org.id : '', options: none('None').concat(orgs.orgs.map((o) => ({ value: o.id, label: o.name }))) },
    published ? { name: 'group_id', label: 'Group', type: 'select', value: lic.group ? lic.group.id : '', hint: 'Changing the group changes the guardrails of its devices within seconds.',
      options: none('None').concat(groups.groups.map((g) => ({ value: g.id, label: g.name }))) } : null,
    { name: 'notes', label: 'Notes', type: 'textarea', value: lic.notes, rows: 3, max: 2000 },
  ]);
  ui.panel({
    title: 'Edit licence', subtitle: parts.licenseName(lic), body: f.node,
    footer: (panel) => [
      ui.btn('Save', { primary: true, onclick: async () => {
        f.clearErrors();
        const v = f.get();
        const body = {};
        if (lic.in_ledger && v.label !== lic.label) body.label = v.label;
        if (published) {
          if (v.edition !== lic.edition) body.edition = v.edition;
          if (v.max_tier !== (lic.max_tier || '')) body.max_tier = v.max_tier;
          if (v.max_devices !== lic.max_devices) { if (!Number.isInteger(v.max_devices) || v.max_devices < 1) return f.error('max_devices', 'Enter a whole number, at least 1.'); body.max_devices = v.max_devices; }
          if (v.expires !== (lic.expires || '')) body.expires = v.expires;
          if (v.group_id !== (lic.group ? lic.group.id : '')) body.group_id = v.group_id || null;
        }
        if (v.user_id !== (lic.user ? lic.user.id : '')) body.user_id = v.user_id || null;
        if (v.org_id !== (lic.org ? lic.org.id : '')) body.org_id = v.org_id || null;
        if (v.notes !== lic.notes) body.notes = v.notes;
        if (!Object.keys(body).length) { panel.close(); return null; }
        try { await api.patch('/api/licenses/' + hash, body); ui.toast('Licence saved'); panel.close(); await reload(); } catch (err) { f.fail(err.message); }
        return null;
      } }),
      ui.btn('Cancel', { onclick: () => panel.close() }),
    ],
  });
}

async function creditsDialog(lic, hash, reload) {
  const r = await ui.dialog({
    title: 'Credits', confirm: 'Apply',
    text: h('span', null, 'Balance now: ', h('b', null, num(lic.credits.balance)), '. Devices show the new balance within seconds.'),
    fields: [
      { name: 'op', label: 'What to do', type: 'select', options: [{ value: 'add', label: 'Add credits' }, { value: 'remove', label: 'Remove credits' }, { value: 'set', label: 'Set the balance to' }] },
      { name: 'amount', label: 'Credits', type: 'number', min: 0 },
      { name: 'note', label: 'Note', optional: true, maxlength: 300, placeholder: 'Invoice 2031, goodwill, correction' },
    ],
    onConfirm: async (v, f) => {
      if (!Number.isInteger(v.amount) || v.amount < 0) return f.error('amount', 'Enter a whole number.');
      await api.post('/api/licenses/' + hash + '/credits', v);
      return true;
    },
  });
  if (r) { ui.toast('Credits updated'); await reload(); }
}

export { issuePanel };
