// Devices: every machine that activated a licence, and one machine with its guardrails.
import { h, icon, clear } from '../lib/dom.js';
import * as api from '../lib/api.js';
import * as ui from '../lib/ui.js';
import * as parts from '../lib/parts.js';
import { can, go, service } from '../lib/state.js';
import { day, dateTime, ago, plural, csvCell, downloadText } from '../lib/format.js';
import { layerEditor, effectiveView, layerPath } from '../lib/layers.js';
import * as C from '../lib/charts.js';

const WRAPPERS = { ok: ['ok', 'In place'], off: ['bad', 'Switched off on the device'], missing: ['bad', 'Removed from the device'], none: ['warn', 'This image has none'] };

export async function list(ctx) {
  const data = await api.get('/api/devices');
  const filter = { q: '', checkin: ctx.query.get('checkin') || '', account: ctx.query.get('account') || '', access: ctx.query.get('access') || '' };
  const page = h('div', { class: 'page' });
  const count = h('span');
  const matches = (r) => {
    if (filter.checkin && r.checkin !== filter.checkin) return false;
    if (filter.account === 'yes' && !r.registered) return false;
    if (filter.account === 'no' && r.registered) return false;
    if (filter.access === 'blocked' && !r.blocked) return false;
    if (filter.access === 'own' && !r.has_layer) return false;
    if (!filter.q) return true;
    return [r.name, r.machine, r.version, r.user && r.user.name, r.user && r.user.email, r.license.label, r.license.hash, r.org && r.org.name, r.group && r.group.name]
      .some((v) => v && String(v).toLowerCase().includes(filter.q));
  };
  const table = ui.dataTable({ id: 'devices',
    key: (r) => r.hash + '/' + r.machine, rows: [], sort: 'checkin', dir: -1, onRow: (r) => go('#/devices/' + r.hash + '/' + r.machine),
    empty: ui.empty('device', data.device_data ? 'No devices match' : 'Devices are not visible in export mode',
      data.device_data ? 'A device appears the first time its user enters a licence key.' : 'Devices write their activation straight to the licence database. Add the service-account key to see them.'),
    columns: [
      { key: 'name', label: 'Device', value: (r) => (r.name || r.machine).toLowerCase(),
        render: (r) => h('span', null, h('a', { class: 'primary', href: '#/devices/' + r.hash + '/' + r.machine }, parts.deviceName(r)), h('span', { class: 'sub mono' }, r.machine)) },
      { key: 'user', label: 'Account', value: (r) => (r.user ? r.user.name.toLowerCase() : ''), render: (r) => (r.user ? parts.person(r.user) : h('span', { class: 'faint' }, 'Not registered')) },
      { key: 'license', label: 'Licence', value: (r) => (r.license.label || r.license.hash).toLowerCase(),
        render: (r) => h('span', null, h('a', { href: '#/licenses/' + r.hash }, parts.licenseName(r.license)), h('span', { class: 'sub' }, r.license.edition_label)) },
      { key: 'version', label: 'OS version', value: (r) => r.version },
      { key: 'checkin', label: 'Last check-in', value: (r) => r.last_checkin || '', render: parts.checkin },
      { key: 'access', label: 'Access', value: (r) => (r.blocked ? 1 : 0), render: (r) => (r.blocked ? ui.status('bad', 'Blocked', 'block') : (r.license.state === 'active' || r.license.state === 'cancelled' ? ui.status('ok', 'Allowed') : parts.licenseState(r.license))) },
      { key: 'layer', label: 'Guardrails', value: (r) => (r.has_layer ? 1 : 0), render: (r) => (r.has_layer ? ui.chip('Own settings', 'blue') : h('span', { class: 'muted' }, 'Inherited')) },
    ],
  });
  const apply = () => { const rows = data.devices.filter(matches); table.setRows(rows); clear(count, plural(rows.length, 'device')); };
  const find = ui.finder('Search by name, ID, user, licence or organisation', (q) => { filter.q = q; apply(); });
  const s1 = ui.selectFilter('Check-in', [{ value: 'recent', label: 'today' }, { value: 'quiet', label: 'quiet for days' }, { value: 'silent', label: 'silent over a week' }, { value: 'never', label: 'never' }], (v) => { filter.checkin = v; apply(); });
  s1.value = filter.checkin;
  const s2 = ui.selectFilter('Account', [{ value: 'yes', label: 'registered' }, { value: 'no', label: 'not registered' }], (v) => { filter.account = v; apply(); });
  s2.value = filter.account;
  const s3 = ui.selectFilter('Show', [{ value: 'blocked', label: 'blocked devices' }, { value: 'own', label: 'devices with own guardrails' }], (v) => { filter.access = v; apply(); });
  s3.value = filter.access;
  clear(page,
    ui.crumbs([{ label: 'Dashboard', href: '#/' }, { label: 'Devices' }]),
    ui.titlebar('Devices', 'All devices', 'Every machine that activated a licence. A device ID is an anonymous hash of the hardware: it is what support asks a user for.'),
    parts.exportNote(),
    data.errors && data.errors.length ? ui.banner('bad', h('b', null, 'The licence database did not answer completely. '), data.errors.join(' ')) : null,
    C.graphCard({ key: 'devices', title: 'Devices added per day', figure: 'devices', rising: 'good', what: ['device added', 'devices added'], by: 'by edition', unit: ['device', 'devices'],
      empty: 'No device was added in this period', compact: true }).node,
    ui.cmdbar([{ icon: 'refresh', label: 'Refresh', onclick: () => go('#/devices') },
      { icon: 'download', label: 'Export', onclick: () => {
        const head = ['name', 'device_id', 'user', 'email', 'licence', 'edition', 'organisation', 'os_version', 'last_check_in', 'blocked', 'own_guardrails'];
        downloadText('spectranox-devices.csv', [head.join(',')].concat(data.devices.filter(matches).map((r) => [r.name, r.machine, r.user ? r.user.name : '', r.user ? r.user.email : '',
          r.license.label || r.license.hash, r.license.edition_label, r.org ? r.org.name : '', r.version, r.last_checkin || '', r.blocked ? 'yes' : 'no', r.has_layer ? 'yes' : 'no'].map(csvCell).join(','))).join('\r\n'));
      } }], count),
    h('div', { class: 'filters' }, find.node, s1, s2, s3), table.node);
  apply();
  return page;
}

export async function detail(ctx, hash, machine) {
  const base = '/api/devices/' + hash + '/' + machine;
  let data = await api.get(base);
  const page = h('div', { class: 'page' });
  const head = h('div');
  const body = h('div');
  let tab = ctx.query.get('tab') || 'overview';
  let reports = null;

  const reload = async () => { data = await api.get(base + '?fresh=1'); draw(); };
  const act = async (fn, done) => { try { await fn(); if (done) ui.toast(done); await reload(); } catch (err) { if (err.code !== 'cancelled') ui.fail(err); } };
  const remote = (type, label) => ({ icon: type === 'sync' ? 'sync' : (type === 'update_check' ? 'download' : 'send'), label,
    onclick: () => act(() => api.post(base + '/action', { type }), label + ': sent. The device runs it when it is connected.') });

  function commands() {
    const dev = data.device;
    const items = [];
    if (can('devices.write')) {
      items.push({ icon: 'edit', label: 'Rename', onclick: async () => {
        const r = await ui.dialog({ title: 'Name and notes', confirm: 'Save', values: { name: dev.name, notes: dev.notes },
          fields: [{ name: 'name', label: 'Name', maxlength: 80, placeholder: 'Lab PC 7', hint: 'Only shown in this console.' }, { name: 'notes', label: 'Notes', type: 'textarea', rows: 3, max: 2000 }],
          onConfirm: async (v) => { await api.patch(base, v); return true; } });
        if (r) { ui.toast('Saved'); reload(); }
      } });
      if (dev.blocked) items.push({ icon: 'play', label: 'Unblock', onclick: () => act(() => api.post(base + '/state', { action: 'unblock' }), 'Device unblocked') });
      else items.push({ icon: 'block', label: 'Block', danger: true, onclick: async () => {
        const r = await ui.confirm({ title: 'Block this device?', danger: true, confirm: 'Block', reason: true, reasonPlaceholder: 'For example: reported lost',
          text: 'Only this machine is treated as unlicensed for Spectranox AI, the cloud and downloads. The other devices of the licence are not affected. You can unblock it at any time.' });
        if (r) act(() => api.post(base + '/state', { action: 'block', reason: r.reason }), 'Device blocked');
      } });
      items.push('|', remote('sync', 'Sync now'), remote('update_check', 'Check for updates'), remote('diagnostics', 'Send diagnostics'));
    }
    if (can('accounts.recover') && dev.registered) {
      items.push('|', { icon: 'key', label: 'Recovery code', onclick: async () => {
        const ok = await ui.confirm({ title: 'Issue a recovery code?', confirm: 'Issue code',
          text: h('span', null, 'For a user who forgot the system password of this device. ', h('b', null, 'First make sure you are talking to ' + (dev.user ? dev.user.name : 'the owner') + '.'),
            ' Whoever has the code and the device can set a new password. The code works once, for 15 minutes.') });
        if (!ok) return;
        try {
          const r = await api.post(base + '/recovery-code');
          await ui.dialog({ title: 'Recovery code', cancel: false, confirm: 'Done', text: h('div', null,
            h('div', { class: 'keybox' }, h('span', { class: 'grow' }, r.code), h('button', { class: 'iconbtn', type: 'button', 'aria-label': 'Copy code', onclick: () => ui.copyText(r.code, 'Code copied') }, icon('copy', 16))),
            h('p', null, 'Read it to ', h('b', null, r.user.name), '. On the device: at the sign-in screen choose \u201cForgot password?\u201d, then \u201cI have a recovery code\u201d.'),
            h('p', { class: 'muted' }, 'Valid for ' + r.valid_minutes + ' minutes. It is not shown again.')) });
          reload();
        } catch (err) { ui.fail(err); }
      } });
    }
    if (can('directory.write') && dev.registered) {
      items.push({ icon: 'link', label: 'Unlink account', onclick: async () => {
        const ok = await ui.confirm({ title: 'Unlink this device from its account?', confirm: 'Unlink',
          text: 'The device asks its user to register again at the next start. The account itself and its other devices stay.' });
        if (ok) act(() => api.post(base + '/unlink'), 'Device unlinked');
      } });
    }
    if (can('devices.write')) {
      items.push({ icon: 'trash', label: 'Remove', danger: true, onclick: async () => {
        const ok = await ui.confirm({ title: 'Remove this device?', danger: true, confirm: 'Remove',
          text: h('span', null, 'Its activation, its own guardrails and its account link are deleted and its seat is free. ', h('b', null, 'This cannot be undone.'),
            dev.blocked ? ' It stays blocked.' : ' It can only come back when somebody types the licence key on it again and a seat is free. An older version of the OS may do that by itself: to keep a computer out for good, block it first, then remove it.') });
        if (!ok) return;
        try { await api.post(base + '/state', { action: 'remove' }); ui.toast('Device removed'); go('#/licenses/' + hash + '?tab=devices'); } catch (err) { ui.fail(err); }
      } });
    }
    if (can('soc.read')) items.push('|', { icon: 'pulse', label: 'Security events', onclick: () => go('#/security/events?machine=' + machine) });
    items.push('|', { icon: 'refresh', label: 'Refresh', onclick: () => act(async () => {}) });
    return ui.cmdbar(items);
  }

  function overview() {
    const dev = data.device;
    const lic = data.license;
    const wrap = WRAPPERS[dev.scope_wrappers];
    return h('div', { class: 'cards' },
      ui.card('Essentials', ui.kv([
        parts.hashRow('Device ID', dev.machine),
        ['Name', dev.name],
        ['Access', dev.blocked ? ui.status('bad', 'Blocked', 'block') : ui.status('ok', 'Allowed')],
        ['Activated', dev.activated ? dateTime(dev.activated) : ''],
        ['Product', dev.product],
        ['OS version', dev.version],
        ['Last check-in', dev.last_checkin ? h('span', null, dateTime(dev.last_checkin), h('span', { class: 'muted' }, ' (' + ago(dev.last_checkin) + ')')) : h('span', { class: 'muted' }, 'None yet. A device checks in every six hours while it is licensed and diagnostics are not off.')],
        ['Started from', dev.live_boot === null ? '' : (dev.live_boot ? 'Live USB' : 'Installed system')],
        ['AI in use', dev.ai_mode ? dev.ai_mode + (dev.ai_tier ? ', ' + dev.ai_tier.toUpperCase() : '') : ''],
        wrap ? ['Scan tool wrappers', ui.status(wrap[0], wrap[1])] : null,
        ['Notes', dev.notes],
      ].filter(Boolean)), { w: 6 }),
      h('div', { class: 'card w6' }, h('header', null, h('h2', null, 'Belongs to')),
        h('div', { class: 'body' }, ui.kv([
          ['Account', dev.user ? parts.person(dev.user) : h('span', null, ui.status('warn', 'Not registered'), h('span', { class: 'sub muted' }, 'The user has not created an account on this device yet.'))],
          ['Licence', h('span', null, h('a', { href: '#/licenses/' + hash }, parts.licenseName(lic)), ' ', parts.licenseState(lic))],
          ['Edition', lic.edition_label],
          ['Licence user', parts.person(lic.user, 'Nobody')],
          ['Organisation', lic.org ? h('a', { href: '#/orgs/' + lic.org.id }, lic.org.name) : ''],
          ['Group', lic.group ? h('a', { href: '#/groups/' + lic.group.id }, lic.group.name) : ''],
          ['Seats of the licence', ui.seats(lic.places, lic.max_devices)],
        ]))),
      data.actions && data.actions.length ? ui.card('Remote actions waiting', h('div', { class: 'rowlist' }, data.actions.map((a) => h('div', { class: 'item' },
        h('div', { class: 'grow' }, h('div', { class: 't' }, { sync: 'Sync now', update_check: 'Check for updates', diagnostics: 'Send diagnostics' }[a.type] || a.type),
          h('small', null, 'Sent ' + dateTime(a.created) + (a.machine ? '' : ' to every device of the licence'))), h('span', { class: 'muted' }, 'until ' + dateTime(a.expires))))), { w: 12 }) : null);
  }

  function guardrailsTab() {
    if (!data.effective) return ui.empty('lock', 'Your role cannot see guardrails');
    const holder = h('div');
    let mode = 'result';
    const drawMode = () => {
      if (mode === 'result') { clear(holder, effectiveView(data.effective, data.catalog, 'device')); return; }
      if (mode === 'check') { clear(holder, checkBox()); return; }
      const save = ui.btn('Save', { primary: true, unavailable: true });
      const editor = layerEditor(data.catalog, data.effective.layers.device, { readOnly: !can('guardrails.write'), canRedteam: can('guardrails.redteam'), onChange: (dirty) => { ui.setAvailable(save, dirty); } });
      save.addEventListener('click', async () => {
        ui.setAvailable(save, false);
        try { await api.put(base + '/layer', { layer: editor.value() }); ui.toast('Saved. The device follows within seconds when it is connected.'); await reload(); }
        catch (err) { ui.setAvailable(save, true); ui.fail(err); }
      });
      clear(holder, editor.node, can('guardrails.write') ? h('div', { class: 'savebar' }, h('span', { class: 'grow' }, 'Applies to this one machine, on top of its licence, its group, its edition and the settings for all devices.'), save) : null);
    };
    const pick = ui.tabs([{ id: 'result', label: 'Result for this device' }, { id: 'own', label: 'This device\u2019s own settings' }, { id: 'check', label: 'Check a target' }], (id) => { mode = id; drawMode(); }, mode);
    drawMode();
    return h('div', null, h('p', { class: 'section muted' }, 'What applies to this machine, level by level.'), layerPath(data.effective, data.catalog.layer_labels, 'device'), pick.node, holder);
  }

  function checkBox() {
    const input = h('input', { type: 'text', placeholder: 'client.example, 203.0.113.7 or https://site.example/login', spellcheck: 'false', 'aria-label': 'Target to check' });
    const out = h('div');
    const run = async () => {
      if (!input.value.trim()) return;
      try {
        const r = await api.post('/api/guardrails/check', { hash, machine, target: input.value.trim() });
        const L = data.catalog.layer_labels;
        clear(out, h('div', { class: 'checkresult ' + (r.allowed ? 'yes' : 'no') }, icon(r.allowed ? 'ok' : 'block', 20),
          h('div', null, h('b', null, r.allowed ? 'Allowed' : 'Refused'), ': ', r.target, h('div', null, r.reason),
            r.rule ? h('div', null, 'Rule: ', h('span', { class: 'mono' }, r.rule), r.from.length ? ' from ' + r.from.map((n) => L[n] || n).join(', ') : '') : null)));
      } catch (err) { clear(out, ui.banner('bad', err.message)); }
    };
    input.addEventListener('keydown', (e) => { if (e.key === 'Enter') run(); });
    return h('div', { class: 'section' }, h('h2', null, 'Would this device be allowed to scan it?'),
      h('p', { class: 'help' }, 'Answered by the same code the device runs. A name is not looked up here, so a rule that names an address is judged on the name alone.'),
      h('div', { class: 'sectionbox' }, h('div', { class: 'pad' }, h('div', { class: 'addrow' }, input, ui.btn('Check', { primary: true, onclick: run })), out)));
  }

  async function reportsTab(holder) {
    if (!can('reports.read')) { clear(holder, ui.empty('lock', 'Your role cannot see device reports')); return; }
    clear(holder, ui.loading());
    try {
      if (!reports) reports = await api.get('/api/reports' + api.query({ machine, limit: 100 }));
      clear(holder, reports.events.length ? h('div', { class: 'tablewrap' }, h('table', { class: 'grid' },
        h('thead', null, h('tr', null, ['When', 'Report', 'OS version', 'Details'].map((t) => h('th', { scope: 'col' }, t)))),
        h('tbody', null, reports.events.map((e) => h('tr', null, h('td', { class: 'nowrap' }, dateTime(e.ts)), h('td', null, e.label), h('td', null, e.version),
          h('td', { class: 'wrap' }, h('span', { class: 'mono' }, JSON.stringify(e.detail || {}).slice(0, 240))))))))
        : ui.empty('chart', 'This device has reported nothing'));
    } catch (err) { clear(holder, ui.banner('bad', err.message)); }
  }

  function draw() {
    const dev = data.device;
    clear(head,
      ui.crumbs([{ label: 'Dashboard', href: '#/' }, { label: 'Devices', href: '#/devices' }, { label: parts.deviceName(dev) }]),
      h('div', { class: 'entity' }, h('div', { class: 'icon' }, icon('device', 28)),
        h('div', null, h('h1', null, parts.deviceName(dev)),
          h('div', { class: 'meta' }, dev.blocked ? ui.status('bad', 'Blocked', 'block') : ui.status('ok', 'Allowed'), parts.checkin(dev),
            dev.version ? h('span', null, 'OS ' + dev.version) : null, h('span', { class: 'mono' }, dev.machine)))),
      parts.writeBlocked(), commands());
    head.appendChild(ui.tabs([{ id: 'overview', label: 'Overview' }, { id: 'guardrails', label: 'Guardrails' }, { id: 'reports', label: 'Reports' }, { id: 'activity', label: 'Activity' }],
      (id) => { tab = id; drawTab(); }, tab).node);
    drawTab();
  }

  function drawTab() {
    if (tab === 'overview') clear(body, overview());
    else if (tab === 'guardrails') clear(body, guardrailsTab());
    else if (tab === 'reports') { const holder = h('div', { class: 'section' }); clear(body, holder); reportsTab(holder); }
    else clear(body, h('div', { class: 'section' }, parts.activity(data.activity)));
  }

  clear(page, head, body);
  draw();
  return page;
}
