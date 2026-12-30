// Device reports: what machines sent (activations, refused scans, integrity failures, errors,
// feedback). Everything here was written by a device, so it is shown as plain text only.
import { h, icon, clear } from '../lib/dom.js';
import * as api from '../lib/api.js';
import * as ui from '../lib/ui.js';
import { go } from '../lib/state.js';
import { dateTime, plural, shortId } from '../lib/format.js';

function detailText(detail) {
  if (detail === null || detail === undefined) return '';
  if (typeof detail === 'string') return detail;
  const parts = [];
  for (const [k, v] of Object.entries(detail)) {
    if (v === null || v === undefined || v === '') continue;
    parts.push(k + ': ' + (typeof v === 'object' ? JSON.stringify(v) : String(v)));
  }
  return parts.join(' \u00b7 ');
}

export async function page(ctx) {
  let kind = ctx.query.get('kind') || '';
  let data = await api.get('/api/reports' + api.query({ kind, limit: 200 }));
  const root = h('div', { class: 'page' });
  const holder = h('div');
  const count = h('span');

  const draw = () => {
    clear(count, plural(data.events.length, 'report'));
    clear(holder, ui.dataTable({ id: 'reports',
      key: (e) => e.id, rows: data.events, pageSize: 50,
      empty: ui.empty('chart', data.device_data ? 'No reports of this kind' : 'Device reports are not visible in export mode',
        data.device_data ? null : 'Devices write their reports straight to the licence database. Add the service-account key to read them.'),
      onRow: (e) => ui.dialog({ title: e.label, cancel: false, confirm: 'Close', text: h('div', null,
        ui.kv([['When', dateTime(e.ts)], ['Device', e.device_name || e.machine], ['Device ID', h('span', { class: 'mono' }, e.machine)], ['OS version', e.version],
          ['Licence', e.license ? e.license.label || shortId(e.license.hash) : 'Unknown']]),
        h('div', { class: 'pre' }, JSON.stringify(e.detail === undefined ? null : e.detail, null, 2))) }),
      columns: [
        { key: 'ts', label: 'When', value: (e) => e.ts, render: (e) => h('span', { class: 'nowrap' }, dateTime(e.ts)) },
        { key: 'label', label: 'Report', value: (e) => e.label },
        { key: 'device', label: 'Device', value: (e) => e.device_name || e.machine,
          render: (e) => (e.license ? h('a', { href: '#/devices/' + e.license.hash + '/' + e.machine }, e.device_name || 'Device ' + e.machine.slice(0, 8)) : h('span', { class: 'mono' }, e.machine.slice(0, 8))) },
        { key: 'license', label: 'Licence', render: (e) => (e.license ? h('a', { href: '#/licenses/' + e.license.hash }, e.license.label || shortId(e.license.hash)) : h('span', { class: 'faint' }, 'Not activated')) },
        { key: 'version', label: 'OS', value: (e) => e.version },
        { key: 'detail', label: 'Details', wrap: true, render: (e) => h('span', { class: 'muted' }, detailText(e.detail).slice(0, 160)) },
      ],
    }).node);
  };
  const sel = ui.selectFilter('Kind', data.kinds.map((k) => ({ value: k.id, label: k.label })), async (v) => {
    kind = v;
    try { data = await api.get('/api/reports' + api.query({ kind, limit: 200 })); draw(); } catch (err) { ui.fail(err); }
  });
  sel.value = kind;
  clear(root,
    ui.crumbs([{ label: 'Dashboard', href: '#/' }, { label: 'Device reports' }]),
    ui.titlebar('Device reports', null, 'What machines sent. Never included: prompts, file contents, user or host names, the licence key. A refused scan is reported only where a guardrail asks for it.'),
    ui.cmdbar([{ icon: 'refresh', label: 'Refresh', onclick: () => go('#/reports' + (kind ? '?kind=' + kind : '')) }], count),
    h('div', { class: 'filters' }, sel), holder);
  draw();
  return root;
}
