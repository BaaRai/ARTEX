// Organisations: the customers (a college, a company) that users, groups and licences belong to.
import { h, icon, clear } from '../lib/dom.js';
import * as api from '../lib/api.js';
import * as ui from '../lib/ui.js';
import * as parts from '../lib/parts.js';
import { can, go } from '../lib/state.js';
import { day, plural, titleCase } from '../lib/format.js';
import { issuePanel } from './licenses.js';

function orgPanel(kinds, org, done) {
  const f = ui.form([
    { name: 'name', label: 'Name', value: org ? org.name : '' },
    { name: 'kind', label: 'Kind', type: 'select', value: org ? org.kind : 'company', options: kinds.map((k) => ({ value: k, label: titleCase(k) })) },
    [{ name: 'contact_name', label: 'Contact person', value: org ? org.contact_name : '', optional: true },
      { name: 'contact_email', label: 'Contact e-mail', type: 'email', value: org ? org.contact_email : '', optional: true }],
    { name: 'notes', label: 'Notes', type: 'textarea', rows: 3, value: org ? org.notes : '', max: 2000 },
  ]);
  ui.panel({
    title: org ? 'Edit organisation' : 'Add an organisation', subtitle: org ? org.name : 'A customer: a college, a company, a team.', body: f.node,
    footer: (panel) => [
      ui.btn(org ? 'Save' : 'Add', { primary: true, onclick: async () => {
        f.clearErrors();
        const v = f.get();
        if (!v.name) return f.error('name', 'Give the organisation a name.');
        try {
          const r = org ? await api.patch('/api/orgs/' + org.id, v) : await api.post('/api/orgs', v);
          ui.toast(org ? 'Organisation saved' : 'Organisation added');
          panel.close();
          done(r.org);
        } catch (err) { if (err.code === 'bad_email') f.error('contact_email', err.message); else f.fail(err.message); }
        return null;
      } }),
      ui.btn('Cancel', { onclick: () => panel.close() }),
    ],
  });
}

export async function list(ctx) {
  const data = await api.get('/api/orgs');
  const page = h('div', { class: 'page' });
  let q = '';
  const count = h('span');
  const table = ui.dataTable({ id: 'orgs',
    rows: [], sort: 'name', onRow: (o) => go('#/orgs/' + o.id),
    empty: ui.empty('building', 'No organisations yet', 'Add a customer to keep its users, groups and licences together.'),
    columns: [
      { key: 'name', label: 'Organisation', value: (o) => o.name.toLowerCase(), render: (o) => h('a', { class: 'primary', href: '#/orgs/' + o.id }, o.name) },
      { key: 'kind', label: 'Kind', value: (o) => o.kind, render: (o) => titleCase(o.kind) },
      { key: 'contact', label: 'Contact', value: (o) => o.contact_name.toLowerCase(), render: (o) => (o.contact_name || o.contact_email ? h('span', null, o.contact_name, o.contact_email ? h('span', { class: 'sub' }, o.contact_email) : null) : '') },
      { key: 'users', label: 'Users', num: true, value: (o) => o.users }, { key: 'licenses', label: 'Licences', num: true, value: (o) => o.licenses },
      { key: 'groups', label: 'Groups', num: true, value: (o) => o.groups }, { key: 'created', label: 'Added', value: (o) => o.created, render: (o) => day(o.created) },
    ],
  });
  const apply = () => { const rows = data.orgs.filter((o) => !q || [o.name, o.contact_name, o.contact_email, o.kind].some((v) => v && v.toLowerCase().includes(q))); table.setRows(rows); clear(count, plural(rows.length, 'organisation')); };
  const find = ui.finder('Search organisations', (v) => { q = v; apply(); });
  clear(page,
    ui.crumbs([{ label: 'Dashboard', href: '#/' }, { label: 'Organisations' }]),
    ui.titlebar('Organisations', null, 'Your customers. An organisation holds users, groups and licences so that a college or a company can be managed as one.'),
    ui.cmdbar([can('directory.write') && { icon: 'plus', label: 'Add an organisation', onclick: () => orgPanel(data.kinds, null, () => ctx.reload()) },
      { icon: 'refresh', label: 'Refresh', onclick: () => go('#/orgs') }], count),
    h('div', { class: 'filters' }, find.node), table.node);
  apply();
  return page;
}

export async function detail(ctx, id) {
  let data = await api.get('/api/orgs/' + id);
  const kinds = (await api.get('/api/orgs')).kinds;
  const page = h('div', { class: 'page' });
  const head = h('div');
  const body = h('div');
  let tab = 'licenses';
  const reload = async () => { data = await api.get('/api/orgs/' + id + '?fresh=1'); draw(); };

  function draw() {
    const o = data.org;
    const seats = data.licenses.reduce((sum, l) => sum + (l.state === 'active' || l.state === 'cancelled' ? l.max_devices : 0), 0);
    const used = data.licenses.reduce((sum, l) => sum + l.places, 0);
    clear(head,
      ui.crumbs([{ label: 'Dashboard', href: '#/' }, { label: 'Organisations', href: '#/orgs' }, { label: o.name }]),
      h('div', { class: 'entity' }, h('div', { class: 'icon' }, icon('building', 28)),
        h('div', null, h('h1', null, o.name), h('div', { class: 'meta' }, ui.chip(titleCase(o.kind)), o.contact_name ? h('span', null, o.contact_name) : null, o.contact_email ? h('span', null, o.contact_email) : null))),
      ui.cmdbar([
        can('directory.write') && { icon: 'edit', label: 'Edit', onclick: () => orgPanel(kinds, o, () => reload()) },
        can('licenses.issue') && { icon: 'key', label: 'Issue licences', onclick: () => issuePanel({ reload }, { org_id: id }) },
        can('directory.write') && { icon: 'trash', label: 'Remove', danger: true, onclick: async () => {
          const ok = await ui.confirm({ title: 'Remove this organisation?', danger: true, confirm: 'Remove',
            text: h('span', null, h('b', null, o.name), ' is deleted. Its users, groups and licences stay and simply no longer belong to an organisation.') });
          if (!ok) return;
          try { await api.del('/api/orgs/' + id); ui.toast('Organisation removed'); go('#/orgs'); } catch (err) { ui.fail(err); }
        } },
        '|', { icon: 'refresh', label: 'Refresh', onclick: reload },
      ]),
      h('div', { class: 'section tiles' }, ui.tile('Licences', data.licenses.length, 'info'), ui.tile('Seats in use', used + ' / ' + seats, used > seats ? 'bad' : 'ok'),
        ui.tile('Users', data.users.length), ui.tile('Groups', data.groups.length)),
      o.notes ? h('p', { class: 'section muted' }, o.notes) : null,
      ui.tabs([{ id: 'licenses', label: 'Licences', count: data.licenses.length }, { id: 'users', label: 'Users', count: data.users.length }, { id: 'groups', label: 'Groups', count: data.groups.length }],
        (t) => { tab = t; drawTab(); }, tab).node);
    drawTab();
  }

  function drawTab() {
    if (tab === 'licenses') clear(body, ui.dataTable({
      key: (r) => r.hash, rows: data.licenses, onRow: (r) => go('#/licenses/' + r.hash), empty: ui.empty('key', 'No licences belong to this organisation yet'),
      columns: [
        { key: 'label', label: 'Licence', value: (r) => (r.label || r.hash).toLowerCase(), render: (r) => h('a', { class: 'primary', href: '#/licenses/' + r.hash }, parts.licenseName(r)) },
        { key: 'edition', label: 'Edition', value: (r) => r.edition, render: (r) => r.edition_label }, { key: 'state', label: 'State', value: (r) => r.state, render: parts.licenseState },
        { key: 'user', label: 'User', render: (r) => parts.person(r.user, 'Unassigned') }, { key: 'group', label: 'Group', render: (r) => (r.group ? r.group.name : '') },
        { key: 'devices', label: 'Devices', render: (r) => ui.seats(r.places, r.max_devices) }, { key: 'expires', label: 'Expires', value: (r) => r.expires || '9999', render: (r) => parts.expiry(r.expires) },
      ],
    }).node);
    else if (tab === 'users') clear(body, ui.dataTable({
      rows: data.users, onRow: (u) => go('#/users/' + u.id), empty: ui.empty('user', 'No users belong to this organisation yet'),
      columns: [
        { key: 'name', label: 'Name', value: (u) => u.name.toLowerCase(), render: (u) => h('a', { class: 'primary', href: '#/users/' + u.id }, u.name) },
        { key: 'email', label: 'E-mail', value: (u) => u.email }, { key: 'phone', label: 'Phone' },
        { key: 'state', label: 'Account', render: (u) => (u.status !== 'active' ? ui.status('bad', 'Disabled', 'block') : (u.registered ? ui.status('ok', 'Registered') : ui.status('off', 'Not registered yet', 'clock'))) },
        { key: 'licenses', label: 'Licences', num: true, value: (u) => u.licenses }, { key: 'devices', label: 'Devices', num: true, value: (u) => u.devices },
      ],
    }).node);
    else clear(body, data.groups.length ? h('div', { class: 'sectionbox section' }, data.groups.map((g) => h('div', { class: 'line' },
      h('div', { class: 'grow' }, h('a', { class: 't', href: '#/groups/' + g.id }, g.name), h('small', null, g.description)), ui.btn('Open', { sm: true, onclick: () => go('#/groups/' + g.id) }))))
      : ui.empty('layers', 'No groups belong to this organisation yet'));
  }
  clear(page, head, body);
  draw();
  return page;
}
