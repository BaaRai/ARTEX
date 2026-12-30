// The audit log: who changed what, when, from where, and whether it worked.
import { h, icon, clear } from '../lib/dom.js';
import * as api from '../lib/api.js';
import * as ui from '../lib/ui.js';
import { go } from '../lib/state.js';
import { dateTime, plural } from '../lib/format.js';
import * as C from '../lib/charts.js';

const OUTCOME = { ok: ['ok', 'Done'], failed: ['bad', 'Failed'], denied: ['warn', 'Refused'] };
const TARGETS = ['license', 'device', 'user', 'org', 'group', 'admin', 'notice', 'offer', 'banner', 'audience', 'plan', 'global', 'artifact'];

function link(e) {
  if (!e.target_id) return e.target_label || '';
  const text = e.target_label || e.target_id;
  if (e.target_type === 'license') return h('a', { href: '#/licenses/' + e.target_id }, text);
  if (e.target_type === 'device' && e.target_id.includes('/')) return h('a', { href: '#/devices/' + e.target_id }, text);
  if (e.target_type === 'user') return h('a', { href: '#/users/' + e.target_id }, text);
  if (e.target_type === 'org') return h('a', { href: '#/orgs/' + e.target_id }, text);
  if (e.target_type === 'group') return h('a', { href: '#/groups/' + e.target_id }, text);
  return text;
}

export async function page(ctx) {
  const filter = { q: '', actor: '', action: '', target_type: '', outcome: '', since: '', until: '' };
  let data = await api.get('/api/audit');
  let entries = data.entries;
  const root = h('div', { class: 'page' });
  const holder = h('div');
  const count = h('span');
  const chain = h('div');

  const load = async (more) => {
    const params = Object.assign({ limit: 100 }, filter);
    if (more && entries.length) params.before = entries[entries.length - 1].seq;
    const got = await api.get('/api/audit' + api.query(params));
    entries = more ? entries.concat(got.entries) : got.entries;
    data.head = got.head;
    draw(got.entries.length === 100);
  };

  const draw = (maybeMore) => {
    clear(count, plural(entries.length, 'entry', 'entries') + ' shown');
    clear(holder, ui.dataTable({ id: 'audit',
      key: (e) => e.seq, rows: entries, pageSize: 100, empty: ui.empty('list', 'No entries match'),
      onRow: (e) => ui.dialog({ title: 'Audit entry ' + e.seq, cancel: false, confirm: 'Close', text: h('div', null,
        ui.kv([['When', dateTime(e.ts) + ' (' + e.ts + ')'], ['Who', e.actor ? e.actor + ' (' + e.role + ')' : 'System'], ['From', e.ip], ['Action', h('span', { class: 'mono' }, e.action)],
          ['On', e.target_type ? e.target_type + ' ' + (e.target_label || e.target_id) : ''], ['Result', ui.status((OUTCOME[e.outcome] || OUTCOME.ok)[0], (OUTCOME[e.outcome] || OUTCOME.ok)[1])], ['What', e.summary]]),
        h('div', { class: 'pre' }, JSON.stringify(e.detail, null, 2)),
        h('p', { class: 'muted mono' }, 'hash ' + e.hash)) }),
      columns: [
        { key: 'ts', label: 'When', render: (e) => h('span', { class: 'nowrap' }, dateTime(e.ts)) },
        { key: 'actor', label: 'Who', render: (e) => (e.actor ? h('span', null, e.actor, h('span', { class: 'sub' }, e.ip)) : h('span', { class: 'faint' }, 'System')) },
        { key: 'summary', label: 'What', wrap: true, render: (e) => e.summary },
        { key: 'target', label: 'On', render: link },
        { key: 'outcome', label: 'Result', render: (e) => ui.status((OUTCOME[e.outcome] || OUTCOME.ok)[0], (OUTCOME[e.outcome] || OUTCOME.ok)[1]) },
      ],
    }).node, maybeMore ? h('div', { class: 'section' }, ui.btn('Load older entries', { onclick: () => load(true).catch(ui.fail) })) : null);
  };

  const verify = async () => {
    clear(chain, ui.loading('Checking the chain'));
    try {
      const r = await api.get('/api/audit/verify');
      clear(chain, r.ok
        ? ui.banner('ok', h('b', null, 'The log is intact. '), plural(r.entries, 'entry', 'entries') + ' checked: each one follows the one before it and none was changed.')
        : ui.banner('bad', h('b', null, 'The log was tampered with at entry ' + r.broken_at + ': '), r.reason + '. Entries before it are intact.'));
    } catch (err) { clear(chain, ui.banner('bad', err.message)); }
  };

  const find = ui.finder('Search what, who or which record', (q) => { filter.q = q; load().catch(ui.fail); });
  const who = ui.selectFilter('Who', data.admins.map((a) => ({ value: a.id, label: a.name })), (v) => { filter.actor = v; load().catch(ui.fail); });
  const families = [...new Set(data.actions.map((a) => a.split('.')[0]))].sort();
  const what = ui.selectFilter('Area', families.map((f) => ({ value: f, label: f })), (v) => { filter.action = v; load().catch(ui.fail); });
  const on = ui.selectFilter('On', TARGETS.map((t) => ({ value: t, label: t })), (v) => { filter.target_type = v; load().catch(ui.fail); });
  const res = ui.selectFilter('Result', [{ value: 'ok', label: 'done' }, { value: 'failed', label: 'failed' }, { value: 'denied', label: 'refused' }], (v) => { filter.outcome = v; load().catch(ui.fail); });
  const since = h('input', { type: 'date', 'aria-label': 'From date' });
  since.style.width = 'auto';
  since.addEventListener('change', () => { filter.since = since.value; load().catch(ui.fail); });
  const until = h('input', { type: 'date', 'aria-label': 'To date' });
  until.style.width = 'auto';
  until.addEventListener('change', () => { filter.until = until.value; load().catch(ui.fail); });

  clear(root,
    ui.crumbs([{ label: 'Dashboard', href: '#/' }, { label: 'Audit log' }]),
    ui.titlebar('Audit log', null, 'Every sign-in and every change made in this console, and every registration and password reset a user made from a device. Entries cannot be edited: each carries the fingerprint of the one before it.'),
    C.graphCard({ key: 'audit', title: 'Actions per day', figure: 'audit', what: ['recorded action', 'recorded actions'], by: 'by outcome', unit: ['action', 'actions'],
      empty: 'Nothing was recorded in this period', compact: true }).node,
    ui.cmdbar([
      { icon: 'shield', label: 'Check that the log is intact', onclick: verify },
      { icon: 'download', label: 'Export what is filtered', onclick: () => { window.location.href = '/api/audit/export' + api.query(filter); } },
      { icon: 'refresh', label: 'Refresh', onclick: () => load().catch(ui.fail) },
    ], count),
    chain,
    h('p', { class: 'section muted' }, 'Newest fingerprint: ', h('span', { class: 'mono' }, data.head.hash.slice(0, 24) + '\u2026'), ' (entry ' + data.head.seq + '). Noted somewhere else, it pins everything before it.'),
    h('div', { class: 'filters' }, find.node, who, what, on, res, since, h('span', { class: 'muted' }, 'to'), until),
    holder);
  draw(entries.length === 100);
  return root;
}
