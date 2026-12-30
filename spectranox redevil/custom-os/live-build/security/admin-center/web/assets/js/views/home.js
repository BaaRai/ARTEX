// The dashboard: what needs attention, the figures that matter, and one card per area.
// Which cards are shown, and in which order, is each administrator's own choice.
import { h, icon, clear } from '../lib/dom.js';
import * as api from '../lib/api.js';
import * as ui from '../lib/ui.js';
import * as P from '../lib/prefs.js';
import { arrangeList } from '../lib/arrange.js';
import { state, can, go, MODE_LABEL } from '../lib/state.js';
import { dateTime, ago, num, plural, shortId } from '../lib/format.js';
import * as C from '../lib/charts.js';

const CARD_INFO = {
  attention: ['Needs attention', 'warning', 'What to look at first'],
  trends: ['Trends', 'chart', 'Alerts, devices, credits and accounts per day'],
  security: ['Security', 'radar', 'Open alerts and the last 14 days'],
  licences: ['Licences', 'key', 'States, editions, seats and credits'],
  devices: ['Devices', 'device', 'Check-ins, blocked devices, OS versions'],
  users: ['Users', 'user', 'People, organisations and groups'],
  guardrails: ['Guardrails', 'shield', 'The rules for every device'],
  service: ['Service', 'sync', 'Licence database, signing key, delivery'],
  activity: ['Recent activity', 'history', 'What administrators did last'],
  shortcuts: ['Shortcuts', 'bolt', 'The pages you open most'],
};
const DEFAULT_ORDER = ['attention', 'trends', 'security', 'licences', 'devices', 'users', 'guardrails', 'service', 'activity', 'shortcuts'];

function greeting() {
  const hour = new Date().getHours();
  return hour < 5 ? 'Good evening' : hour < 12 ? 'Good morning' : hour < 17 ? 'Good afternoon' : 'Good evening';
}

function attention(data, soc) {
  const svc = data.service;
  const todo = [];
  if (soc) {
    const urgent = soc.active.critical + soc.active.high;
    if (urgent) todo.push(['bad', plural(urgent, 'security alert') + ' of high or critical severity', 'Open them, find out what happened, then close each with what was done.', '#/security']);
  }
  if (svc.mode === 'readonly') todo.push(['bad', 'The console cannot write to the licence database', 'Add the service-account key and restart it.', '#/settings']);
  if (svc.mode === 'export') todo.push(['info', 'Export mode: changes are written to import files, not sent to devices', 'Add the service-account key to go live.', '#/settings']);
  if (data.guardrails && !data.guardrails.config_published) todo.push(['warn', 'No signed configuration is published yet', 'Devices use the defaults baked into the image until you publish the first one.', '#/settings']);
  if (!svc.signing.available) todo.push(['warn', 'This server cannot sign global configuration', svc.signing.reason, '#/settings']);
  if (data.guardrails && data.guardrails.kill.length) todo.push(['bad', 'Emergency switch on: ' + data.guardrails.kill.join(', '), 'Stopped on every device until you switch it back.', '#/guardrails?tab=switches']);
  if (data.licenses) {
    if (data.licenses.over_limit.length) todo.push(['warn', plural(data.licenses.over_limit.length, 'licence') + ' used on more devices than allowed', 'Block the newest devices over the limit, or raise the limit.', '#/licenses?flag=over']);
    if (data.licenses.expiring.length) todo.push(['warn', plural(data.licenses.expiring.length, 'licence') + ' expire' + (data.licenses.expiring.length === 1 ? 's' : '') + ' within 30 days', 'Renew or let them end.', '#/licenses?flag=expiring']);
  }
  if (data.devices && data.devices.unregistered) todo.push(['info', plural(data.devices.unregistered, 'device') + ' without a registered account', 'Their users have not created an account yet, so they cannot reset a forgotten password themselves.', '#/devices?account=no']);
  if (data.reports) for (const r of data.reports.last_7_days) todo.push([r.kind === 'client_error' ? 'info' : 'warn', r.label + ': ' + r.count + ' in the last 7 days', 'Open the reports to see which devices.', '#/reports?kind=' + r.kind]);
  if (svc.delivery && !svc.delivery.length && data.users && data.users.registered) todo.push(['info', 'Recovery codes cannot be e-mailed or texted yet', 'Until sending is set up, a user who forgot the system password needs a recovery code from the helpdesk.', '#/settings']);
  return todo;
}

// The row of figures. Its class says how many there are, so that five or six of them break into
// two even rows (three and three) where they do not fit on one line, instead of four and two.
function kpiRow(tiles) {
  const shown = tiles.filter(Boolean);
  return h('div', { class: 'kpiwrap' }, h('div', { class: 'kpis n' + shown.length }, shown));
}

// A tile's trend line: the day totals of one figure over the last 30 days, and what they add up to.
function trend(month, id, kind, words) {
  const fig = month && month.figures[id];
  if (!fig) return null;
  const values = C.daily(fig);
  return [C.sparkline(values, 'k-' + (kind || 'none')), h('em', { class: 'trend' }, words(fig.total) + ' in 30 days')];
}

function kpis(data, soc, month) {
  const tiles = [];
  if (soc) {
    const waiting = soc.open + soc.acknowledged;
    const urgent = soc.active.critical + soc.active.high;
    const kind = urgent ? 'bad' : (waiting ? 'warn' : 'ok');
    tiles.push(ui.tile('Open alerts', waiting, kind, '#/security', urgent ? urgent + ' high or critical' : (waiting ? 'none urgent' : 'all clear'),
      trend(month, 'alerts', kind, (n) => num(n) + ' new')));
  }
  if (data.licenses) {
    const L = data.licenses;
    tiles.push(ui.tile('Active licences', num(L.by_state.active || 0), 'info', '#/licenses?state=active', 'of ' + num(Object.values(L.by_state).reduce((a, b) => a + b, 0)) + ' issued',
      trend(month, 'licences', 'info', (n) => num(n) + ' issued')));
    tiles.push(ui.tile('Seats in use', num(L.seats.used), L.seats.used > L.seats.total ? 'bad' : 'teal', '#/licenses', 'of ' + num(L.seats.total) + ' allowed'));
  }
  if (data.devices && data.devices.device_data) {
    const D = data.devices;
    tiles.push(ui.tile('Devices', num(D.total), 'violet', '#/devices', D.health.recent + ' checked in today' + (D.blocked ? ', ' + D.blocked + ' blocked' : ''),
      trend(month, 'devices', 'violet', (n) => num(n) + ' added')));
  }
  if (data.users) tiles.push(ui.tile('Registered users', num(data.users.registered), 'ok', '#/users?state=registered', 'of ' + num(data.users.total) + ' people',
    trend(month, 'accounts', 'ok', (n) => num(n) + ' new')));
  if (data.licenses) tiles.push(ui.tile('Credits held', num(data.licenses.credits), '', '#/licenses', 'by active licences',
    trend(month, 'credits', '', (n) => num(n) + ' used')));
  return tiles;
}

// The Trends card: four graphs per day, all scoped by the one period control in its header.
const TREND_CELLS = [
  ['alerts', 'New security alerts', '#/security', ['alert', 'alerts'], 'No new security alerts', 'by severity', 'bad'],
  ['devices', 'Devices added', '#/devices', ['device', 'devices'], 'No device was added', 'by edition', 'good'],
  ['credits', 'Credits used', '#/credits?tab=used', ['credit', 'credits'], 'No credits were used', 'by edition', null],
  ['accounts', 'New accounts', '#/users', ['account', 'accounts'], 'Nobody made an account', 'by where they were made', 'good'],
];
function trendsCard(first) {
  const cells = TREND_CELLS.filter(([id]) => first.figures[id]).map(([id, title, href, unit, empty, by, rising]) => {
    const chart = C.dayChart({ compact: true, unit, empty: empty + ' in this period', label: title + ' per day' });
    const total = h('span', { class: 'total' });
    const sub = h('p', { class: 'sub' });
    return { id, by, rising, chart, total, sub, node: h('div', { class: 'cell' }, h('h3', null, h('a', { href }, title), ' ', total), sub, chart.node) };
  });
  if (!cells.length) return null;
  const fill = (body) => {
    for (const c of cells) {
      const fig = body.figures[c.id];
      if (!fig) continue;
      c.total.textContent = num(fig.total);
      c.total.title = num(fig.total) + ' in ' + C.periodWords(body.range);
      clear(c.sub, h('span', null, 'Per day' + (c.by ? ' ' + c.by : '') + ', ' + C.periodWords(body.range)),
        C.delta(fig.total, fig.before, body.range, c.rising));
      c.chart.set(fig, body.days);
    }
  };
  let asked = 0;
  const control = C.period('home', async (days) => {
    const mine = ++asked;
    cells.forEach((c) => c.chart.loading(true));
    try {
      const body = await api.get(C.statsPath(cells.map((c) => c.id), days));
      if (mine === asked) fill(body);
    } catch (e) {
      cells.forEach((c) => c.chart.loading(false));
      ui.fail(e);
    }
  });
  fill(first);
  return ui.card('Trends', h('div', { class: 'chartgrid' }, cells.map((c) => c.node)), { w: 12, tools: control.node });
}

function cardsOf(data, soc, todo, month, trends) {
  const svc = data.service;
  const kinds = { bad: 'error', warn: 'warning', info: 'info' };
  const out = {};

  out.attention = h('section', { class: 'card w12 todo' }, h('header', null, ui.iconTile(todo.length ? 'warning' : 'ok', todo.some((t) => t[0] === 'bad') ? 'bad' : (todo.length ? 'warn' : 'ok')),
    h('h2', null, 'Needs attention'), h('span', { class: 'grow' }), todo.length ? ui.chip(String(todo.length), todo.some((t) => t[0] === 'bad') ? 'red' : 'amber') : null),
  h('div', { class: 'body' }, todo.length ? h('div', { class: 'rowlist' }, todo.map(([kind, title, text, href]) => h('div', { class: 'item' },
    h('span', { class: 'status ' + kind }, icon(kinds[kind], 18)), h('div', { class: 'grow' }, h('div', { class: 't' }, title), h('small', null, text)),
    ui.btn('Open', { sm: true, onclick: () => go(href) }))))
    : h('p', { class: 'muted' }, 'Nothing needs your attention.')));

  if (trends) out.trends = trends;

  if (soc) {
    const order = ['critical', 'high', 'medium', 'low', 'info'];
    let graph = null;
    const fig = month && month.figures.alerts;
    if (fig) {
      // The last 14 of the 30 days the tiles were counted for.
      const chart = C.dayChart({ compact: true, unit: ['alert', 'alerts'], empty: 'No new alerts in the last 14 days', label: 'New security alerts per day' });
      chart.set({ series: fig.series.map((x) => ({ ...x, values: x.values.slice(-14) })) }, month.days.slice(-14));
      graph = h('div', { class: 'section' }, h('div', { class: 'caps' }, 'New alerts per day, last 14 days'), chart.node);
    }
    out.security = ui.card('Security', h('div', null,
      h('div', { class: 'tiles' }, order.slice(0, 4).map((kind) => ui.tile(kind.charAt(0).toUpperCase() + kind.slice(1), soc.active[kind], soc.active[kind] ? (kind === 'critical' || kind === 'high' ? 'bad' : 'warn') : '', '#/security?severity=' + kind))),
      graph,
      soc.newest.length ? h('div', { class: 'section rowlist' }, soc.newest.slice(0, 4).map((a) => h('a', { class: 'item', href: '#/security/alerts/' + a.id },
        ui.sev(a.severity), h('div', { class: 'grow' }, h('div', { class: 't' }, a.title), h('small', null, (a.device_name || (a.machine ? 'Device ' + shortId(a.machine) : (a.license_label || a.subject || 'This console'))) + ' \u00b7 ' + ago(a.last_seen)))))) : null),
    { w: 6, footer: [ui.btn('All alerts', { onclick: () => go('#/security') }), ui.btn('Events', { subtle: true, onclick: () => go('#/security/events') })] });
  }

  if (data.licenses) {
    const L = data.licenses;
    const n = (k) => L.by_state[k] || 0;
    out.licences = ui.card('Licences', h('div', null,
      ui.stack([{ kind: 'ok', label: 'Active', value: n('active') }, { kind: 'warn', label: 'Suspended or cancelled', value: n('suspended') + n('cancelled') },
        { kind: 'bad', label: 'Revoked or expired', value: n('revoked') + n('expired') }, { kind: 'off', label: 'Not published', value: n('unpublished') }]),
      h('div', { class: 'tiles' }, ui.tile('Active', n('active'), 'ok', '#/licenses?state=active'), ui.tile('Suspended', n('suspended'), n('suspended') ? 'warn' : '', '#/licenses?state=suspended'),
        ui.tile('Expired', n('expired'), n('expired') ? 'bad' : '', '#/licenses?state=expired'), ui.tile('Revoked', n('revoked'), n('revoked') ? 'bad' : '', '#/licenses?state=revoked')),
      h('div', { class: 'section rowlist' }, Object.entries(L.by_edition).map(([, e]) => h('div', { class: 'item' }, h('div', { class: 'grow t' }, e.label), h('span', { class: 'muted' }, e.active + ' active of ' + e.total)))),
      h('div', { class: 'section' }, ui.kv([['Seats in use', ui.seats(L.seats.used, L.seats.total)]]))),
    { w: 6, footer: [ui.btn('All licences', { onclick: () => go('#/licenses') })] });
  }

  if (data.devices) {
    const D = data.devices;
    const versions = Object.entries(D.versions).sort((a, b) => b[1] - a[1]).slice(0, 4);
    out.devices = ui.card('Devices', D.device_data ? h('div', null,
      ui.stack([{ kind: 'ok', label: 'Checked in today', value: D.health.recent }, { kind: 'warn', label: 'Quiet for days', value: D.health.quiet },
        { kind: 'bad', label: 'Silent over a week', value: D.health.silent }, { kind: 'off', label: 'No check-in yet', value: D.health.never }]),
      h('div', { class: 'tiles' }, ui.tile('Checked in today', D.health.recent, 'ok', '#/devices?checkin=recent'), ui.tile('Quiet for days', D.health.quiet, D.health.quiet ? 'warn' : '', '#/devices?checkin=quiet'),
        ui.tile('Silent a week', D.health.silent, D.health.silent ? 'bad' : '', '#/devices?checkin=silent'), ui.tile('Own guardrails', D.custom_guardrails, '', '#/devices?access=own')),
      versions.length ? h('div', { class: 'section rowlist' }, versions.map(([v, c]) => h('div', { class: 'item' }, h('div', { class: 'grow t' }, 'OS ' + v), h('span', { class: 'muted' }, plural(c, 'device'))))) : null)
      : h('p', { class: 'muted' }, 'Devices write their activation and check-ins straight to the licence database, so they are not visible in export mode.'),
    { w: 6, footer: [ui.btn('All devices', { onclick: () => go('#/devices') })] });
  }

  if (data.users) {
    const U = data.users;
    out.users = ui.card('Users', h('div', { class: 'tiles' }, ui.tile('People', U.total, 'info', '#/users'), ui.tile('Registered', U.registered, 'ok', '#/users?state=registered'),
      ui.tile('Disabled', U.disabled, U.disabled ? 'warn' : '', '#/users?state=disabled'), ui.tile('Organisations', U.orgs, '', '#/orgs'), ui.tile('Groups', U.groups, '', '#/groups')),
    { w: 6, footer: [ui.btn('All users', { onclick: () => go('#/users') })] });
  }

  if (data.guardrails) {
    const G = data.guardrails;
    out.guardrails = ui.card('Guardrails for all devices', ui.kv([
      ['Scan mode', G.scan_mode === 'open' ? 'Open' : (G.scan_mode === 'allowlist' ? 'Allow list' : 'Block list')],
      ['Blocked targets', String(G.blocked_targets)], ['AI tool rules', String(G.tool_rules)], ['Locked protections', String(G.locks)],
      ['Emergency switches', G.kill.length ? ui.status('bad', G.kill.join(', ') + ' stopped') : ui.status('ok', 'All running')],
    ]), { w: 6, footer: [ui.btn('Open guardrails', { onclick: () => go('#/guardrails') })] });
  }

  out.service = ui.card('Service', ui.kv([
    ['Licence database', h('span', null, ui.status(svc.mode === 'live' ? 'ok' : (svc.mode === 'readonly' ? 'bad' : 'info'), MODE_LABEL[svc.mode] || svc.mode), h('span', { class: 'sub' }, svc.database || svc.export_dir))],
    ['Signing key', svc.signing.available ? h('span', null, ui.status('ok', 'On this server'), h('span', { class: 'sub mono' }, 'sha256:' + svc.signing.fingerprint.slice(0, 16) + '\u2026')) : h('span', null, ui.status('warn', 'Not on this server'), h('span', { class: 'sub' }, svc.signing.reason))],
    ['Recovery codes to users', svc.delivery.length ? ui.status('ok', 'Sent by ' + svc.delivery.map((c) => (c === 'sms' ? 'SMS' : 'e-mail')).join(' and ')) : ui.status('off', 'Helpdesk only')],
    soc ? ['SIEM connectors', soc.connectors.length ? ui.status(soc.connectors.some((c) => c.enabled && c.last_error && !c.last_ok) ? 'warn' : 'ok', plural(soc.connectors.filter((c) => c.enabled).length, 'connector') + ' on') : ui.status('off', 'None')] : null,
    data.errors && data.errors.length ? ['Problems', h('span', null, data.errors.map((e) => h('div', null, e)))] : null,
  ].filter(Boolean)), { w: 6, footer: can('settings.manage') ? [ui.btn('Settings', { onclick: () => go('#/settings') })] : null });

  if (data.activity) {
    out.activity = ui.card('Recent administrator activity', data.activity.length ? h('div', { class: 'rowlist' }, data.activity.map((e) => h('div', { class: 'item' },
      ui.iconTile(e.outcome === 'ok' ? 'ok' : 'warning', e.outcome === 'ok' ? 'ok' : 'warn', 17),
      h('div', { class: 'grow' }, h('div', { class: 't' }, e.summary), h('small', null, (e.actor || 'System') + ' \u00b7 ' + ago(e.ts))))))
      : h('p', { class: 'muted' }, 'Nothing yet.'), { w: 6, footer: [ui.btn('Audit log', { onclick: () => go('#/audit') })] });
  }

  const links = [
    can('licenses.issue') && ['plus', 'Issue licences', '#/licenses?new=1'],
    can('directory.read') && ['user', 'Find a user', '#/users'],
    can('devices.read') && ['device', 'Find a device', '#/devices'],
    can('guardrails.read') && ['target', 'Check a target', '#/guardrails?tab=check'],
    can('notices.write') && ['megaphone', 'Post a notice', '#/notices?new=1'],
    can('soc.read') && ['pulse', 'Security events', '#/security/events'],
    can('audit.read') && ['history', 'Audit log', '#/audit'],
    ['palette', 'Personalise', '#/personalise'],
  ].filter(Boolean);
  out.shortcuts = ui.card('Shortcuts', h('div', { class: 'shortcuts' }, links.map(([name, label, href]) => h('a', { class: 'shortcut', href }, ui.iconTile(name, null, 17), h('span', null, label)))), { w: 6 });
  return out;
}

function customise(available, done) {
  const mine = P.prefs().home;
  const hidden = new Set(mine.hidden);
  const order = mine.order.filter((id) => available.includes(id)).concat(available.filter((id) => !mine.order.includes(id)));
  const list = arrangeList([{ id: 'cards', label: '', items: order.map((id) => ({ id, label: CARD_INFO[id][0], sub: CARD_INFO[id][2], icon: CARD_INFO[id][1], hidden: hidden.has(id) })) }]);
  ui.panel({
    title: 'Arrange your dashboard',
    subtitle: 'Move the cards into the order you want and hide the ones you do not need. This is your own view: other administrators keep theirs.',
    body: list.node,
    footer: (panel) => [
      ui.btn('Save', { primary: true, onclick: () => {
        const items = list.get()[0].items;
        P.save({ home: { order: items.map((i) => i.id), hidden: items.filter((i) => i.hidden).map((i) => i.id) } });
        panel.close();
        ui.toast('Dashboard arranged');
        done();
      } }),
      ui.btn('Back to the built-in order', { onclick: () => { P.save({ home: { order: [], hidden: [] } }); panel.close(); done(); } }),
      ui.btn('Cancel', { subtle: true, onclick: () => panel.close() }),
    ],
  });
}

const MONTH_FIGURES = ['alerts', 'licences', 'devices', 'accounts', 'credits'];

export async function page(ctx) {
  // The tiles' trend lines always cover 30 days; the Trends card covers the period chosen for it.
  const chosen = C.storedPeriod('home');
  const [data, soc, month, picked] = await Promise.all([
    api.get('/api/overview'),
    can('soc.read') ? api.get('/api/soc/overview').catch(() => null) : null,
    api.get(C.statsPath(MONTH_FIGURES, 30)).catch(() => null),
    chosen === 30 ? null : api.get(C.statsPath(TREND_CELLS.map((c) => c[0]), chosen)).catch(() => null),
  ]);
  const admin = state.session.admin;
  const todo = attention(data, soc);
  const first = chosen === 30 ? month : picked;
  const cards = cardsOf(data, soc, todo, month, first ? trendsCard(first) : null);
  const available = DEFAULT_ORDER.filter((id) => cards[id]);
  const mine = P.prefs().home;
  const hidden = new Set(mine.hidden);
  const order = mine.order.filter((id) => available.includes(id)).concat(available.filter((id) => !mine.order.includes(id)));
  const grid = h('div', { class: 'cards' }, order.filter((id) => !hidden.has(id)).map((id) => cards[id]));
  const hiddenCount = order.filter((id) => hidden.has(id)).length;

  const root = h('div', { class: 'page' });
  clear(root,
    h('div', { class: 'hero' },
      h('div', { class: 'words' }, h('h1', null, icon('dashboard', 24), greeting() + ', ' + admin.name.split(/\s+/)[0]),
        h('p', null, admin.role_label + ' \u00b7 ' + new Date().toLocaleDateString('en-GB', { weekday: 'long', day: 'numeric', month: 'long' }))),
      h('div', { class: 'actions' }, h('span', { class: 'synced' }, 'Updated ' + dateTime(data.generated).split(', ').pop()),
        ui.iconBtn('refresh', 'Refresh', () => ctx.reload()),
        ui.btn('Arrange', { icon: 'sliders', onclick: () => customise(available, () => ctx.reload()) }),
        can('licenses.issue') ? ui.btn('Issue licences', { primary: true, icon: 'plus', onclick: () => go('#/licenses?new=1') }) : null)),
    kpiRow(kpis(data, soc, month)),
    grid,
    hiddenCount ? h('p', { class: 'section help' }, plural(hiddenCount, 'card') + ' hidden. ', h('button', { class: 'linkbtn', type: 'button', onclick: () => customise(available, () => ctx.reload()) }, 'Arrange the dashboard')) : null);
  return root;
}
