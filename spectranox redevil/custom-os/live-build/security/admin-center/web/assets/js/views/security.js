// Security operations: alerts and their handling, the events behind them, the detection rules,
// and the connectors that forward alerts to a SIEM.
import { h, icon, clear } from '../lib/dom.js';
import * as api from '../lib/api.js';
import * as ui from '../lib/ui.js';
import { state, can, go } from '../lib/state.js';
import { refreshSummary } from '../shell.js';
import { dateTime, ago, shortId, plural } from '../lib/format.js';
import * as C from '../lib/charts.js';

const STATUS = { open: ['bad', 'Open'], acknowledged: ['warn', 'Acknowledged'], closed: ['ok', 'Closed'] };
const SEV_ICON = { critical: 'bad', high: 'bad', medium: 'warn', low: '', info: 'off' };
const cap = (text) => text.charAt(0).toUpperCase() + text.slice(1);

function about(row) {
  const parts = [];
  if (row.machine) parts.push(h('a', { href: row.hash ? '#/devices/' + row.hash + '/' + row.machine : '#/devices' }, row.device_name || 'Device ' + shortId(row.machine)));
  else if (row.hash) parts.push(h('a', { href: '#/licenses/' + row.hash }, row.license_label || 'Licence ' + shortId(row.hash)));
  if (row.subject) parts.push(h('span', null, row.subject));
  if (row.actor && !row.subject) parts.push(h('span', null, row.actor));
  if (!parts.length) return h('span', { class: 'faint' }, 'This console');
  return h('span', null, parts[0], parts[1] ? h('span', { class: 'sub' }, parts[1]) : (row.machine && row.license_label ? h('span', { class: 'sub' }, row.license_label) : null));
}

function noDeviceData() {
  return ui.banner('info', h('b', null, 'Export mode. '), 'This console has no credentials for the licence database, so it cannot read what devices report. ',
    'Alerts about this console itself (sign-ins, roles, accounts) work now; alerts from devices start when it goes live. ', h('a', { href: '#/settings' }, 'How to go live'));
}

function subnav(current) {
  const items = [['alerts', 'Alerts', '#/security', 'radar'], ['events', 'Events', '#/security/events', 'pulse'], ['rules', 'Detection rules', '#/security/rules', 'sliders']];
  if (can('soc.manage')) items.push(['connectors', 'SIEM connectors', '#/security/connectors', 'plug']);
  return ui.revealTab(h('div', { class: 'tabs', role: 'tablist' }, items.map(([id, label, href, name]) => h('button', { type: 'button', role: 'tab', 'aria-selected': String(id === current), onclick: () => go(href) }, icon(name, 15), label))));
}

// ---------------------------------------------------------------- alerts
export async function alerts(ctx) {
  let severity = ctx.query.get('severity') || '';
  let status = ctx.query.get('status') || 'active';
  let text = '';
  const [first, view] = await Promise.all([api.get('/api/soc/alerts' + api.query({ status: status === 'active' ? 'active' : status })), api.get('/api/soc/overview')]);
  let rows = first.alerts;
  const root = h('div', { class: 'page' });
  const tilesBox = h('div', { class: 'sevtiles' });
  const holder = h('div');
  const bar = h('div');
  let table = null;
  const graph = C.graphCard({
    key: 'alerts', title: 'New alerts per day', figure: 'alerts', rising: 'bad', what: ['new alert', 'new alerts'], by: 'by severity', unit: ['alert', 'alerts'],
    empty: 'No new alerts in this period', label: 'New security alerts per day',
    rank: { title: 'Which rules raised them', empty: 'No rule raised an alert in this period.' },
  });

  const shown = () => rows.filter((a) => (!severity || a.severity === severity)
    && (!text || [a.title, a.summary, a.device_name, a.machine, a.subject, a.license_label, a.assignee].some((v) => v && String(v).toLowerCase().includes(text))));

  const drawTiles = () => {
    const total = Object.values(view.active).reduce((a, b) => a + b, 0);
    const make = (id, label, count) => h('button', { type: 'button', class: 'sevtile ' + (id || 'all') + (count ? '' : ' zero'), 'aria-pressed': String(severity === id && status === 'active'),
      onclick: () => { severity = id; if (status !== 'active') { status = 'active'; reload(); } else { drawTiles(); table.setRows(shown()); } } },
    h('small', null, label), h('b', null, String(count)));
    clear(tilesBox, make('', 'All waiting', total), make('critical', 'Critical', view.active.critical), make('high', 'High', view.active.high),
      make('medium', 'Medium', view.active.medium), make('low', 'Low', view.active.low + view.active.info));
  };

  const act = async (action, list) => {
    let reason = '';
    if (action === 'close') {
      const answer = await ui.confirm({ title: 'Close ' + plural(list.length, 'alert') + '?', text: 'Say what was found or done. It is kept with each alert and sent to the SIEM connectors.',
        confirm: 'Close', reason: true, reasonRequired: true, reasonLabel: 'What was found or done' });
      if (!answer) return;
      reason = answer.reason;
    }
    try {
      const out = await api.post('/api/soc/alerts/bulk', { ids: list.map((a) => a.id), action, reason });
      ui.toast(plural(out.done, 'alert') + (action === 'close' ? ' closed' : ' acknowledged'));
      reload();
    } catch (err) { ui.fail(err); }
  };

  const drawBar = (selected) => {
    const n = selected.length;
    clear(bar, ui.cmdbar([
      can('soc.triage') ? { icon: 'check', label: 'Acknowledge' + (n ? ' (' + n + ')' : ''), disabled: !n || status === 'closed', onclick: () => act('acknowledge', selected) } : null,
      can('soc.triage') ? { icon: 'ok', label: 'Close' + (n ? ' (' + n + ')' : ''), disabled: !n || status === 'closed', onclick: () => act('close', selected) } : null,
      '|',
      { icon: 'refresh', label: 'Check now', onclick: async () => {
        try { const out = await api.post('/api/soc/scan'); ui.toast(out.alerts ? plural(out.alerts, 'new alert') : 'Nothing new'); reload(); } catch (err) { ui.fail(err); }
      } },
    ], h('span', null, plural(shown().length, 'alert'))));
  };

  async function reload() {
    try {
      const [a, v] = await Promise.all([api.get('/api/soc/alerts' + api.query({ status })), api.get('/api/soc/overview')]);
      refreshSummary();                               // the strip and the counts around the page follow
      graph.reload();
      rows = a.alerts;
      Object.assign(view, v);
      drawTiles();
      statusPick.value = status;
      table.setRows(shown());
    } catch (err) { ui.fail(err); }
  }

  table = ui.dataTable({
    id: 'alerts', rows: shown(), selectable: can('soc.triage'), sort: null,
    onRow: (a) => go('#/security/alerts/' + a.id), onSelect: drawBar,
    columns: [
      { key: 'title', label: 'Alert', wrap: true, value: (a) => a.title, render: (a) => h('span', null, h('a', { class: 'primary', href: '#/security/alerts/' + a.id }, a.title), h('span', { class: 'sub' }, a.summary)) },
      { key: 'severity', label: 'Severity', value: (a) => ['info', 'low', 'medium', 'high', 'critical'].indexOf(a.severity), render: (a) => ui.sev(a.severity) },
      { key: 'about', label: 'About', value: (a) => a.device_name || a.machine || a.subject, render: about },
      { key: 'count', label: 'Times', num: true, value: (a) => a.count, render: (a) => String(a.count) },
      { key: 'last_seen', label: 'Last seen', value: (a) => a.last_seen, render: (a) => h('span', { title: dateTime(a.last_seen) }, ago(a.last_seen)) },
      { key: 'status', label: 'Status', value: (a) => a.status, render: (a) => ui.status(STATUS[a.status][0], STATUS[a.status][1]) },
      { key: 'assignee', label: 'Handled by', value: (a) => a.assignee, render: (a) => a.assignee || '' },
    ],
    empty: ui.empty('shield', status === 'closed' ? 'No closed alerts yet' : 'No alerts are waiting',
      h('span', null, view.rules.enabled + ' of ' + view.rules.total + ' detection rules are watching. ', h('a', { href: '#/security/rules' }, 'See the rules'))),
  });

  const finder = ui.finder('Search alerts by name, device or person', (q) => { text = q; table.setRows(shown()); drawBar(table.selected()); });
  const statusPick = h('select', { 'aria-label': 'Which alerts' }, [['active', 'Waiting (open and acknowledged)'], ['open', 'Open'], ['acknowledged', 'Acknowledged'], ['closed', 'Closed'], ['', 'All']]
    .map(([value, label]) => h('option', { value, selected: value === status }, label)));
  statusPick.addEventListener('change', () => { status = statusPick.value; reload(); });

  drawTiles();
  drawBar([]);
  clear(root,
    ui.crumbs([{ label: 'Dashboard', href: '#/' }, { label: 'Security alerts' }]),
    ui.titlebar('Security alerts', null, 'What the detection rules found on devices and on this console. Acknowledge an alert to say you are on it; close it with what was found.'),
    subnav('alerts'),
    view.device_data ? null : noDeviceData(),
    view.problem ? ui.banner('warn', h('b', null, 'Device reports could not be read. '), view.problem) : null,
    graph.node, tilesBox, bar, h('div', { class: 'filters' }, finder.node, statusPick), table.node);
  return root;
}

// ---------------------------------------------------------------- one alert
export async function alertDetail(ctx, id) {
  let alert = (await api.get('/api/soc/alerts/' + id)).alert;
  const root = h('div', { class: 'page' });

  const doIt = async (action, extra) => {
    try {
      alert = (await api.patch('/api/soc/alerts/' + id, { action, ...(extra || {}) })).alert;
      draw();
      refreshSummary();                               // the strip and the counts around the page follow
      return true;
    } catch (err) { ui.fail(err); return false; }
  };
  const close = async () => {
    const answer = await ui.confirm({ title: 'Close this alert?', text: 'Say what was found or done. It is kept with the alert and sent to the SIEM connectors.',
      confirm: 'Close', reason: true, reasonRequired: true, reasonLabel: 'What was found or done' });
    if (answer && await doIt('close', { reason: answer.reason })) ui.toast('Alert closed');
  };
  const note = async () => {
    const answer = await ui.dialog({ title: 'Add a note', confirm: 'Add', fields: [{ name: 'note', label: 'Note', type: 'textarea', rows: 4, max: 1000 }],
      onConfirm: async (v, f) => (v.note ? v : f.error('note', 'Write the note first.')) });
    if (answer && await doIt('note', { note: answer.note })) ui.toast('Note added');
  };

  function draw() {
    const mine = alert.assignee === state.session.admin.email;
    const triage = can('soc.triage');
    const closed = alert.status === 'closed';
    const where = alert.machine ? (alert.device_name || 'Device ' + shortId(alert.machine))
      : (alert.hash ? (alert.license_label || 'Licence ' + shortId(alert.hash)) : (alert.subject || 'This console'));
    clear(root,
      ui.crumbs([{ label: 'Dashboard', href: '#/' }, { label: 'Security alerts', href: '#/security' }, { label: alert.title }]),
      h('div', { class: 'entity' }, h('div', { class: 'icon icontile ' + (SEV_ICON[alert.severity] || '') }, icon('radar', 28)),
        h('div', { class: 'grow' }, h('h1', null, alert.title),
          h('div', { class: 'meta' }, ui.sev(alert.severity), ui.status(STATUS[alert.status][0], STATUS[alert.status][1]), ui.chip(alert.category_label),
            h('span', null, where), h('span', null, plural(alert.count, 'time')), h('span', { title: dateTime(alert.last_seen) }, 'last ' + ago(alert.last_seen))))),
      ui.cmdbar([
        triage && alert.status === 'open' ? { icon: 'check', label: 'Acknowledge', primary: true, onclick: async () => { if (await doIt('acknowledge')) ui.toast('Acknowledged'); } } : null,
        triage && !closed && !mine ? { icon: 'user', label: 'Assign to me', onclick: async () => { if (await doIt('assign')) ui.toast('Assigned to you'); } } : null,
        triage ? { icon: 'edit', label: 'Add a note', onclick: note } : null,
        triage && !closed ? { icon: 'ok', label: 'Close', primary: alert.status !== 'open', onclick: close } : null,
        triage && closed ? { icon: 'refresh', label: 'Reopen', onclick: async () => { if (await doIt('reopen')) ui.toast('Reopened'); } } : null,
        alert.machine && alert.hash ? '|' : null,
        alert.machine && alert.hash ? { icon: 'device', label: 'Open the device', onclick: () => go('#/devices/' + alert.hash + '/' + alert.machine) } : null,
        alert.hash ? { icon: 'key', label: 'Open the licence', onclick: () => go('#/licenses/' + alert.hash) } : null,
      ]),
      closed ? ui.banner('ok', h('b', null, 'Closed. '), alert.closed_reason, ' \u00b7 ' + dateTime(alert.closed_at)) : null,
      h('div', { class: 'cards' },
        ui.card('What happened', h('div', { class: 'form' }, h('p', null, alert.summary), alert.about ? h('p', { class: 'muted' }, alert.about) : null,
          alert.advice ? h('div', { class: 'advice' }, icon('wand', 18), h('div', null, h('b', null, 'What to do. '), alert.advice)) : null), { w: 8 }),
        ui.card('About', ui.kv([
          ['Device', alert.machine ? h('a', { href: '#/devices/' + alert.hash + '/' + alert.machine }, alert.device_name || shortId(alert.machine)) : null],
          ['Licence', alert.hash ? h('a', { href: '#/licenses/' + alert.hash }, alert.license_label || shortId(alert.hash)) : null],
          ['User', alert.user ? h('a', { href: '#/users/' + alert.user.id }, alert.user.name) : null],
          ['Concerns', alert.subject || null],
          ['Rule', h('a', { href: '#/security/rules' }, alert.rule.replace(/_/g, ' '))],
          ['First seen', dateTime(alert.first_seen)], ['Last seen', dateTime(alert.last_seen)],
          ['Handled by', alert.assignee || h('span', { class: 'faint' }, 'Nobody yet')],
        ].filter((pair) => pair[1] !== null)), { w: 4 }),
        ui.card('Events behind this alert', alert.events.length ? h('div', { class: 'timeline' }, alert.events.slice().reverse().map((e) => h('div', { class: 'ev' }, h('div', null,
          h('b', null, e.title), h('small', null, dateTime(e.ts) + (e.ip ? ' \u00b7 from ' + e.ip : '') + (e.actor ? ' \u00b7 ' + e.actor : '')), e.description && e.description !== e.title ? h('p', null, e.description) : null))))
          : h('p', { class: 'muted' }, 'No single event: this alert describes a state.'), { w: 6 }),
        ui.card('Work log', alert.notes.length ? h('div', { class: 'timeline' }, alert.notes.slice().reverse().map((n) => h('div', { class: 'ev' + (n.action === 'note' ? ' note' : '') }, h('div', null,
          h('b', null, { acknowledge: 'Acknowledged', assign: 'Assigned', close: 'Closed', reopen: 'Reopened', note: 'Note' }[n.action] || n.action),
          h('small', null, dateTime(n.ts) + ' \u00b7 ' + n.by), n.text ? h('p', null, n.text) : null))))
          : h('p', { class: 'muted' }, 'Nobody has worked on this alert yet.'), { w: 6 })));
  }
  draw();
  return root;
}

// ---------------------------------------------------------------- events
export async function events(ctx) {
  const filters = { severity: ctx.query.get('severity') || '', category: ctx.query.get('category') || '', source: ctx.query.get('source') || '', q: '', machine: ctx.query.get('machine') || '' };
  let data = await api.get('/api/soc/events' + api.query(filters));
  const root = h('div', { class: 'page' });
  const holder = h('div');
  const table = ui.dataTable({
    id: 'events', rows: data.events, key: (e) => e.ref, pageSize: 50,
    columns: [
      { key: 'ts', label: 'When', value: (e) => e.ts, render: (e) => h('span', { class: 'nowrap' }, dateTime(e.ts)) },
      { key: 'title', label: 'Event', wrap: true, value: (e) => e.title, render: (e) => h('span', null, h('span', { class: 'primary' }, e.title), e.description && e.description !== e.title ? h('span', { class: 'sub' }, e.description) : null) },
      { key: 'severity', label: 'Severity', value: (e) => ['info', 'low', 'medium', 'high', 'critical'].indexOf(e.severity), render: (e) => ui.sev(e.severity) },
      { key: 'category', label: 'Area', value: (e) => e.category_label, render: (e) => ui.chip(e.category_label) },
      { key: 'source', label: 'Seen by', value: (e) => e.source, render: (e) => (e.source === 'device' ? 'A device' : 'This console') },
      { key: 'about', label: 'About', value: (e) => e.device_name || e.machine || e.actor || e.ip, render: (e) => (e.machine ? about(e) : h('span', null, e.actor || h('span', { class: 'faint' }, 'Nobody signed in'), e.ip ? h('span', { class: 'sub mono' }, e.ip) : null)) },
    ],
    empty: ui.empty('pulse', 'No events match', 'Events appear here as devices report them and as things happen on this console.'),
  });
  const load = async () => {
    try { data = await api.get('/api/soc/events' + api.query(filters)); table.setRows(data.events); } catch (err) { ui.fail(err); }
  };
  const graph = C.graphCard({
    key: 'events', title: 'Events per day', figure: 'events', rising: 'bad', what: ['event', 'events'], by: 'by severity', unit: ['event', 'events'],
    empty: 'No events in this period', label: 'Security events per day',
    rank: { title: 'Events by area', empty: 'No events in this period.', href: (r) => '#/security/events?category=' + encodeURIComponent(r.id) },
  });
  const finder = ui.finder('Search events', (q) => { filters.q = q; load(); });
  const pick = (label, key, options) => {
    const sel = h('select', { 'aria-label': label }, [h('option', { value: '' }, label + ': all')].concat(options.map(([value, text]) => h('option', { value, selected: filters[key] === value }, label + ': ' + text))));
    sel.addEventListener('change', () => { filters[key] = sel.value; load(); });
    return sel;
  };
  clear(root,
    ui.crumbs([{ label: 'Dashboard', href: '#/' }, { label: 'Security events' }]),
    ui.titlebar('Security events', null, 'Everything the detection rules read: what devices report and what happens on this console, newest first.',
      [ui.btn('Device reports', { icon: 'chart', onclick: () => go('#/reports') })]),
    subnav('events'),
    data.device_data ? null : noDeviceData(),
    data.problem ? ui.banner('warn', h('b', null, 'Device reports could not be read. '), data.problem) : null,
    filters.machine ? ui.banner('info', 'Only events of device ', h('span', { class: 'mono' }, filters.machine), '. ', h('a', { href: '#/security/events' }, 'Show all')) : null,
    graph.node,
    h('div', { class: 'filters' }, finder.node,
      pick('From severity', 'severity', data.severities.map((s) => [s, cap(s)])),
      pick('Area', 'category', Object.entries(data.categories)),
      pick('Seen by', 'source', [['device', 'Devices'], ['console', 'This console']])),
    table.node, holder);
  return root;
}

// ---------------------------------------------------------------- rules
export async function rules(ctx) {
  const data = await api.get('/api/soc/rules');
  const manage = can('soc.manage');
  const root = h('div', { class: 'page' });
  const box = h('div', { class: 'sectionbox' });

  const save = async (rule, change) => {
    try {
      const out = await api.put('/api/soc/rules/' + rule.id, change);
      Object.assign(rule, out.rule);
      draw();
      ui.toast('Rule saved');
    } catch (err) { ui.fail(err); draw(); }
  };

  function draw() {
    clear(box, data.rules.map((rule) => {
      const sw = ui.switchBox(rule.enabled, null, (on) => save(rule, { enabled: on }), !manage);
      sw.input.setAttribute('aria-label', 'Rule on: ' + rule.title);
      const sevPick = h('select', { 'aria-label': 'Severity of ' + rule.title, disabled: !manage }, data.severities.map((s) => h('option', { value: s, selected: s === rule.severity }, cap(s))));
      sevPick.addEventListener('change', () => save(rule, { severity: sevPick.value }));
      const number = (name, value, low, high, label) => {
        const input = h('input', { type: 'number', min: low, max: high, value, disabled: !manage, 'aria-label': label + ' for ' + rule.title });
        input.addEventListener('change', () => {
          const n = Number(input.value);
          if (!Number.isInteger(n) || n < low || n > high) { ui.toast('Enter a whole number from ' + low + ' to ' + high + '.', 'bad'); input.value = value; return; }
          save(rule, { [name]: n });
        });
        return input;
      };
      const counted = rule.source !== 'posture';
      return h('div', { class: 'rulecard' + (rule.enabled ? '' : ' off') },
        h('div', { class: 'headline' }, sw.node, h('div', { class: 't' }, rule.title), ui.sev(rule.severity), ui.chip(data.categories[rule.category] || rule.category),
          ui.chip(rule.source === 'device' ? 'From devices' : (rule.source === 'console' ? 'From this console' : 'Checked regularly'), 'src')),
        h('p', null, rule.about),
        h('div', { class: 'knobs' },
          h('label', null, 'Severity', sevPick),
          counted ? h('label', null, 'Alert after', number('threshold', rule.threshold, 1, 1000, 'Count'), rule.threshold === 1 ? 'event' : 'events') : null,
          counted && rule.threshold > 1 ? h('label', null, 'within', number('window', rule.window, 1, 10080, 'Minutes'), 'minutes') : null,
          rule.changed && manage ? h('button', { class: 'linkbtn', type: 'button', onclick: () => save(rule, { reset: true }) }, icon('refresh', 14), 'Back to the built-in values') : null),
        h('div', { class: 'advice' }, icon('wand', 17), h('div', null, h('b', null, 'When it fires. '), rule.advice)));
    }));
  }
  draw();
  clear(root,
    ui.crumbs([{ label: 'Dashboard', href: '#/' }, { label: 'Detection rules' }]),
    ui.titlebar('Detection rules', null, 'When events become an alert. Switch a rule off, change how serious it is, or how many events within how long it takes.'),
    subnav('rules'),
    manage ? null : ui.banner('info', 'Your role can read the rules. Changing them needs the policy administrator or super administrator role.'),
    box);
  return root;
}

// ---------------------------------------------------------------- SIEM connectors
const TYPE_HELP = {
  webhook: 'Posts each alert as JSON to an address of yours. With a signing secret, every message carries a signature your side can check.',
  splunk_hec: 'Sends to a Splunk HTTP Event Collector with its token.',
  syslog: 'Sends RFC 5424 syslog lines with a CEF or JSON body, as QRadar, ArcSight, Wazuh, Sentinel (via a forwarder) and rsyslog read them.',
  shield: 'Sends to the ingest endpoint of a Spectranox Shield SOC console, where alerts appear with its other detections.',
};

function connectorFields(type, c) {
  const common = [
    { name: 'name', label: 'Name', value: c.name || '', maxlength: 60, placeholder: 'For example: SOC Splunk' },
  ];
  const tail = [
    [{ name: 'what', label: 'What is sent', type: 'select', value: c.what || 'alerts', options: [{ value: 'alerts', label: 'Alerts only' }, { value: 'all', label: 'Alerts and every event' }] },
      { name: 'min_severity', label: 'From severity', type: 'select', value: c.min_severity || 'medium', options: ['critical', 'high', 'medium', 'low', 'info'].map((s) => ({ value: s, label: cap(s) })) }],
    { name: 'enabled', label: 'Sending', type: 'toggle', value: c.enabled !== false, text: 'On' },
  ];
  const secretHint = (set) => (set ? 'One is stored. Leave empty to keep it.' : '');
  if (type === 'syslog') {
    return common.concat([
      [{ name: 'host', label: 'Server', value: c.host || '', placeholder: 'siem.example.com', plain: true }, { name: 'port', label: 'Port', type: 'number', value: c.port || 6514, min: 1, max: 65535 }],
      [{ name: 'transport', label: 'Sent over', type: 'select', value: c.transport || 'tls', options: [{ value: 'tls', label: 'TLS (encrypted)' }, { value: 'tcp', label: 'TCP (not encrypted)' }, { value: 'udp', label: 'UDP (not encrypted)' }] },
        { name: 'format', label: 'Body', type: 'select', value: c.format || 'cef', options: [{ value: 'cef', label: 'CEF' }, { value: 'json', label: 'JSON' }] }],
      { name: 'ca_file', label: 'Certificate authority file on this server', value: c.ca_file || '', optional: true, plain: true, hint: 'Only for TLS with a private certificate authority.' },
    ], tail);
  }
  const url = { name: 'url', label: { webhook: 'Address', splunk_hec: 'Collector address', shield: 'SOC console address' }[type], value: c.url || '', plain: true,
    placeholder: { webhook: 'https://siem.example.com/hooks/spectranox', splunk_hec: 'https://splunk.example.com:8088/services/collector/event', shield: 'https://soc.example.com' }[type] };
  const token = { name: 'token', label: type === 'splunk_hec' ? 'Collector token' : 'Access token', type: 'password', optional: type !== 'splunk_hec', autocomplete: 'off',
    hint: (type === 'splunk_hec' ? '' : 'Sent as "Authorization: Bearer \u2026". ') + secretHint(c.token_set) };
  if (type === 'webhook') {
    return common.concat([url, [{ name: 'format', label: 'Body', type: 'select', value: c.format || 'json', options: [{ value: 'json', label: 'JSON' }, { value: 'ocsf', label: 'OCSF detection finding' }] }, token],
      { name: 'secret', label: 'Signing secret', type: 'password', optional: true, autocomplete: 'off', hint: 'Each message then carries X-Spectranox-Signature: sha256 of "timestamp.body". ' + secretHint(c.secret_set) }], tail);
  }
  return common.concat([url, token], tail);
}

function connectorPanel(data, existing, done) {
  let type = existing ? existing.type : 'webhook';
  const holder = h('div');
  const helpNode = h('p', { class: 'help' });
  let f = null;
  const build = () => {
    f = ui.form(connectorFields(type, existing || {}));
    clear(holder, f.node);
    helpNode.textContent = TYPE_HELP[type];
  };
  const typePick = h('select', { 'aria-label': 'Kind of connector', disabled: !!existing }, data.types.map((t) => h('option', { value: t.id, selected: t.id === type }, t.label)));
  typePick.addEventListener('change', () => { type = typePick.value; build(); });
  build();
  ui.panel({
    title: existing ? 'Change ' + existing.name : 'Add a SIEM connector',
    subtitle: 'What the connector sends leaves this server. Users\u2019 e-mail addresses and phone numbers are never part of it.',
    body: h('div', { class: 'form' }, ui.field('Kind', typePick), helpNode, holder),
    footer: (panel) => [
      ui.btn(existing ? 'Save' : 'Add', { primary: true, onclick: async () => {
        f.clearErrors();
        const v = f.get();
        if (!v.name) return f.error('name', 'Give the connector a name.');
        const body = { ...v, type };
        for (const key of ['token', 'secret']) if (key in body && body[key] === '' && existing && existing[key + '_set']) delete body[key];
        try {
          const out = existing ? await api.put('/api/soc/connectors/' + existing.id, body) : await api.post('/api/soc/connectors', body);
          ui.toast(existing ? 'Connector saved' : 'Connector added');
          panel.close();
          done(out);
        } catch (err) { if (err.code !== 'cancelled') f.fail(err.message); }
        return null;
      } }),
      ui.btn('Cancel', { onclick: () => panel.close() }),
    ],
  });
}

export async function connectors(ctx) {
  let data = await api.get('/api/soc/connectors');
  const root = h('div', { class: 'page' });
  const box = h('div', { class: 'sectionbox' });
  const sampleBox = h('div', { class: 'pre' });
  const refresh = (out) => { data = out; draw(); };

  const test = async (c) => {
    try {
      const out = await api.post('/api/soc/connectors/' + c.id + '/test');
      if (out.ok) ui.toast('The test message arrived (' + out.took_ms + ' ms)');
      else ui.toast('It did not arrive: ' + out.error, 'bad');
    } catch (err) { ui.fail(err); }
  };
  const remove = async (c) => {
    const ok = await ui.confirm({ title: 'Remove ' + c.name + '?', text: 'Nothing more is sent to it, and what was still waiting for it is dropped.', confirm: 'Remove', danger: true });
    if (!ok) return;
    try { refresh(await api.del('/api/soc/connectors/' + c.id)); ui.toast('Connector removed'); } catch (err) { if (err.code !== 'cancelled') ui.fail(err); }
  };
  const toggle = async (c) => {
    try { refresh(await api.put('/api/soc/connectors/' + c.id, { enabled: !c.enabled })); ui.toast(c.enabled ? 'Sending switched off' : 'Sending switched on'); } catch (err) { if (err.code !== 'cancelled') ui.fail(err); }
  };

  function draw() {
    clear(box, data.connectors.length ? data.connectors.map((c) => h('div', { class: 'connector' },
      ui.iconTile('plug', c.enabled ? (c.last_error && (!c.last_ok || c.last_error_at > c.last_ok) ? 'warn' : 'ok') : 'off'),
      h('div', { class: 'words' }, h('b', null, c.name), h('small', null, c.type_label + ' \u00b7 ' + (c.url || c.host + ':' + c.port + ' over ' + String(c.transport).toUpperCase())),
        h('small', null, (c.what === 'all' ? 'Alerts and events' : 'Alerts') + ' from ' + c.min_severity + ' severity' + (c.last_ok ? ' \u00b7 last delivered ' + ago(c.last_ok) : ''))),
      h('div', { class: 'figures' }, ui.status(c.enabled ? 'ok' : 'off', c.enabled ? 'On' : 'Off'), ui.chip(c.sent + ' sent', 'green'), c.queued ? ui.chip(c.queued + ' waiting', 'amber') : null,
        c.failed ? ui.chip(c.failed + ' failed tries', 'red') : null),
      h('div', { class: 'tools' }, ui.btn('Test', { sm: true, icon: 'send', onclick: () => test(c) }), ui.btn('Change', { sm: true, onclick: () => connectorPanel(data, c, refresh) }),
        ui.btn(c.enabled ? 'Switch off' : 'Switch on', { sm: true, onclick: () => toggle(c) }), ui.btn('Remove', { sm: true, onclick: () => remove(c) })),
      c.last_error && (!c.last_ok || c.last_error_at > c.last_ok) ? h('div', { class: 'banner warn grow' }, icon('warning', 17), h('div', null, 'Last try ' + ago(c.last_error_at) + ': ' + c.last_error + '. It is tried again by itself.')) : null))
      : ui.empty('plug', 'No connector yet', 'Alerts stay in this console until you add one.', ui.btn('Add a connector', { primary: true, icon: 'plus', onclick: () => connectorPanel(data, null, refresh) })));
  }

  const formats = [['json', 'JSON'], ['ocsf', 'OCSF'], ['cef', 'CEF (syslog)'], ['splunk_hec', 'Splunk HEC'], ['shield', 'Spectranox Shield']];
  const pretty = (id) => { const text = data.samples[id]; try { return JSON.stringify(JSON.parse(text), null, 2); } catch (err) { return text; } };
  const tabs = ui.tabs(formats.map(([id, label]) => ({ id, label })), (id) => { sampleBox.textContent = pretty(id); }, 'json');
  sampleBox.textContent = pretty('json');
  draw();
  clear(root,
    ui.crumbs([{ label: 'Dashboard', href: '#/' }, { label: 'SIEM connectors' }]),
    ui.titlebar('SIEM connectors', null, 'Forward alerts to the tools your security team already uses. Each alert is sent when it opens, grows, is acknowledged, closed or reopened, with the reason it was closed for; a server that is down gets it later.',
      [data.connectors.length < data.max ? ui.btn('Add a connector', { primary: true, icon: 'plus', onclick: () => connectorPanel(data, null, refresh) }) : null]),
    subnav('connectors'),
    box,
    h('div', { class: 'section' }, h('h2', null, 'What a SIEM receives'), h('p', { class: 'help' }, 'A sample alert in each format. A device is named by its ID and the name you gave it; no e-mail address or phone number of a user is included.'),
      tabs.node, sampleBox));
  return root;
}
