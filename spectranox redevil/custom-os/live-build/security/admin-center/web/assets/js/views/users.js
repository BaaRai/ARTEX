// Users: the people behind the licences. Most register themselves on their device right after the
// licence is verified; an administrator can also add or import them.
import { h, icon, clear } from '../lib/dom.js';
import * as api from '../lib/api.js';
import * as ui from '../lib/ui.js';
import * as parts from '../lib/parts.js';
import { can, go } from '../lib/state.js';
import { day, dateTime, ago, plural, csvCell, downloadText } from '../lib/format.js';
import { avatar, pictureDialog } from '../lib/avatar.js';
import { issuePanel } from './licenses.js';
import * as C from '../lib/charts.js';

function accountState(u) {
  if (u.status !== 'active') return ui.status('bad', 'Disabled', 'block');
  if (u.registered) return ui.status('ok', 'Registered');
  return ui.status('off', 'Not registered yet', 'clock');
}

function userForm(orgs, user) {
  return ui.form([
    { name: 'name', label: 'Name', value: user ? user.name : '', autocomplete: 'off' },
    [{ name: 'email', label: 'E-mail address', type: 'email', value: user ? user.email : '', optional: true },
      { name: 'phone', label: 'Phone', type: 'tel', value: user ? user.phone : '', optional: true, placeholder: '+919876543210', hint: 'With the country code.' }],
    { name: 'org_id', label: 'Organisation', type: 'select', value: user && user.org ? user.org.id : '', options: [{ value: '', label: 'None' }].concat(orgs.map((o) => ({ value: o.id, label: o.name }))) },
    { name: 'external_id', label: 'Your reference', value: user ? user.external_id : '', optional: true, placeholder: 'Roll number, customer number' },
    { name: 'notes', label: 'Notes', type: 'textarea', rows: 3, value: user ? user.notes : '', max: 2000 },
  ]);
}

function userPanel(orgs, user, done) {
  const f = userForm(orgs, user);
  ui.panel({
    title: user ? 'Edit user' : 'Add a user',
    subtitle: user ? user.name : 'Prepare an account for a person. They claim it when they register on their device with this e-mail address and the licence you give them.',
    body: f.node,
    footer: (panel) => [
      ui.btn(user ? 'Save' : 'Add', { primary: true, onclick: async () => {
        f.clearErrors();
        const v = f.get();
        if (!v.name) return f.error('name', 'Enter the person\u2019s name.');
        v.org_id = v.org_id || null;
        try {
          const r = user ? await api.patch('/api/users/' + user.id, v) : await api.post('/api/users', v);
          ui.toast(user ? 'User saved' : 'User added');
          panel.close();
          done(r.user);
        } catch (err) {
          if (err.code === 'bad_email' || err.code === 'duplicate') f.error('email', err.message);
          else if (err.code === 'bad_phone') f.error('phone', err.message);
          else f.fail(err.message);
        }
        return null;
      } }),
      ui.btn('Cancel', { onclick: () => panel.close() }),
    ],
  });
}

function importPanel(orgs, done) {
  const f = ui.form([
    { name: 'csv', label: 'List of people', type: 'textarea', rows: 12, placeholder: 'name,email,phone,reference\nAsha Rao,asha@example.com,+919876543210,R-014',
      hint: 'One person per line: name, e-mail, phone, your reference. Only the name is required. Paste from a spreadsheet saved as CSV.' },
    { name: 'org_id', label: 'Put them all in', type: 'select', options: [{ value: '', label: 'No organisation' }].concat(orgs.map((o) => ({ value: o.id, label: o.name }))) },
  ]);
  ui.panel({
    title: 'Import users', subtitle: 'Up to about 3,000 people at a time.', wide: true, body: f.node,
    footer: (panel) => [
      ui.btn('Import', { primary: true, onclick: async () => {
        f.clearErrors();
        const v = f.get();
        if (!v.csv) return f.error('csv', 'Paste the list first.');
        try {
          const r = await api.post('/api/users/import', { csv: v.csv, org_id: v.org_id || null });
          panel.setBody(ui.banner(r.added ? 'ok' : 'warn', h('b', null, plural(r.added, 'user') + ' added. '), r.skipped.length ? plural(r.skipped.length, 'line') + ' skipped:' : 'Nothing was skipped.'),
            r.skipped.length ? h('div', { class: 'tablewrap' }, h('table', { class: 'grid' }, h('thead', null, h('tr', null, h('th', null, 'Line'), h('th', null, 'Why it was skipped'))),
              h('tbody', null, r.skipped.map((s) => h('tr', null, h('td', null, String(s.line)), h('td', { class: 'wrap' }, s.why)))))) : null);
          panel.setFooter(ui.btn('Done', { primary: true, onclick: () => { panel.close(); done(); } }));
        } catch (err) { f.fail(err.message); }
        return null;
      } }),
      ui.btn('Cancel', { onclick: () => panel.close() }),
    ],
  });
}

export async function list(ctx) {
  const data = await api.get('/api/users');
  const orgs = data.orgs;
  const filter = { q: '', state: ctx.query.get('state') || (ctx.query.get('source') === 'website' ? 'website' : ''), org: '' };
  const page = h('div', { class: 'page' });
  const count = h('span');
  const matches = (u) => {
    if (filter.org && (!u.org || u.org.id !== filter.org)) return false;
    if (filter.state === 'registered' && !u.registered) return false;
    if (filter.state === 'website' && !u.website) return false;
    if (filter.state === 'pending' && (u.registered || u.status !== 'active')) return false;
    if (filter.state === 'disabled' && u.status === 'active') return false;
    if (filter.state === 'nolicence' && u.licenses > 0) return false;
    if (!filter.q) return true;
    return [u.name, u.email, u.phone, u.external_id, u.org && u.org.name].some((v) => v && String(v).toLowerCase().includes(filter.q));
  };
  const table = ui.dataTable({ id: 'users',
    rows: [], sort: 'name', onRow: (u) => go('#/users/' + u.id),
    empty: ui.empty('user', 'No users match', 'A user appears here when they register on their device, or when you add them.'),
    columns: [
      { key: 'name', label: 'Name', value: (u) => u.name.toLowerCase(), render: (u) => h('span', { class: 'withpic' }, avatar(u, 'user', 'sm'), h('span', null, h('a', { class: 'primary', href: '#/users/' + u.id }, u.name), u.external_id ? h('span', { class: 'sub' }, u.external_id) : null)) },
      { key: 'email', label: 'E-mail', value: (u) => u.email, render: (u) => (u.email ? h('span', null, u.email, u.email_verified ? h('span', { class: 'sub' }, 'verified') : null) : '') },
      { key: 'phone', label: 'Phone', value: (u) => u.phone, render: (u) => (u.phone ? h('span', { class: 'nowrap' }, u.phone) : '') },
      { key: 'org', label: 'Organisation', value: (u) => (u.org ? u.org.name.toLowerCase() : ''), render: (u) => (u.org ? h('a', { href: '#/orgs/' + u.org.id }, u.org.name) : '') },
      { key: 'state', label: 'Account', value: (u) => (u.status !== 'active' ? 2 : (u.registered ? 0 : 1)), render: accountState },
      { key: 'licenses', label: 'Licences', num: true, value: (u) => u.licenses },
      { key: 'devices', label: 'Devices', num: true, value: (u) => u.devices },
      { key: 'seen', label: 'Last seen', value: (u) => u.last_seen || '', render: (u) => (u.last_seen ? ago(u.last_seen) : '') },
    ],
  });
  const apply = () => { const rows = data.users.filter(matches); table.setRows(rows); clear(count, plural(rows.length, 'user')); };
  const find = ui.finder('Search by name, e-mail, phone or reference', (q) => { filter.q = q; apply(); });
  const s1 = ui.selectFilter('Account', [{ value: 'registered', label: 'registered' }, { value: 'website', label: 'registered on the website' }, { value: 'pending', label: 'not registered yet' }, { value: 'disabled', label: 'disabled' }, { value: 'nolicence', label: 'without a licence' }], (v) => { filter.state = v; apply(); });
  s1.value = filter.state;
  const s2 = ui.selectFilter('Organisation', orgs.map((o) => ({ value: o.id, label: o.name })), (v) => { filter.org = v; apply(); });
  clear(page,
    ui.crumbs([{ label: 'Dashboard', href: '#/' }, { label: 'Users' }]),
    ui.titlebar('Users', 'Active users', 'The people behind the licences. A person registers on the website with a verified phone number and sees their licences there; where the website is not connected, an account is made on the device after the licence is entered. The account is what a forgotten system password is reset with.'),
    C.graphCard({ key: 'accounts', title: 'New accounts per day', figure: 'accounts', rising: 'good', what: ['new account', 'new accounts'], by: 'by where they were made', unit: ['account', 'accounts'],
      empty: 'Nobody made an account in this period', compact: true }).node,
    ui.cmdbar([
      can('directory.write') && { icon: 'plus', label: 'Add a user', onclick: () => userPanel(orgs, null, () => ctx.reload()) },
      can('directory.write') && { icon: 'upload', label: 'Import users', onclick: () => importPanel(orgs, () => ctx.reload()) },
      { icon: 'refresh', label: 'Refresh', onclick: () => go('#/users') },
      { icon: 'download', label: 'Export', onclick: () => downloadText('spectranox-users.csv', ['name,email,phone,organisation,account,licences,devices,reference'].concat(
        data.users.filter(matches).map((u) => [u.name, u.email, u.phone, u.org ? u.org.name : '', u.status !== 'active' ? 'disabled' : (u.registered ? 'registered' : 'not registered'), u.licenses, u.devices, u.external_id].map(csvCell).join(','))).join('\r\n')) },
    ], count),
    h('div', { class: 'filters' }, find.node, s1, s2), table.node);
  apply();
  return page;
}

export async function detail(ctx, id) {
  let data = await api.get('/api/users/' + id);
  const orgs = (await api.get('/api/orgs')).orgs;
  const page = h('div', { class: 'page' });
  const head = h('div');
  const body = h('div');
  let tab = 'account';
  const reload = async () => { data = await api.get('/api/users/' + id + '?fresh=1'); draw(); };

  function commands() {
    const u = data.user;
    const items = [];
    if (can('directory.write')) {
      items.push({ icon: 'edit', label: 'Edit', onclick: () => userPanel(orgs, u, () => reload()) });
      items.push({ icon: 'user', label: u.picture ? 'Change picture' : 'Add a picture', onclick: () => pictureDialog({
        title: 'Picture of ' + u.name, person: u, kind: 'user',
        save: async (image) => (await api.put('/api/users/' + id + '/picture', { image })).picture,
        remove: () => api.del('/api/users/' + id + '/picture'),
        done: () => reload(),
      }) });
      if (u.status === 'active') items.push({ icon: 'block', label: 'Disable account', danger: true, onclick: async () => {
        const ok = await ui.confirm({ title: 'Disable this account?', danger: true, confirm: 'Disable',
          text: 'The person can no longer add a device to the account or reset a system password with it. Their licences and devices keep working: to stop those, suspend the licence or block the device.'
            + (data.licenses.some((l) => l.os_admin) ? ' A licence of this person stays an OS administrator until you remove that on its page.' : '') });
        if (!ok) return;
        try { await api.patch('/api/users/' + id, { status: 'disabled' }); ui.toast('Account disabled'); reload(); } catch (err) { ui.fail(err); }
      } });
      else items.push({ icon: 'play', label: 'Enable account', onclick: async () => { try { await api.patch('/api/users/' + id, { status: 'active' }); ui.toast('Account enabled'); reload(); } catch (err) { ui.fail(err); } } });
    }
    if (can('licenses.issue')) items.push({ icon: 'key', label: 'Issue a licence', onclick: () => issuePanel({ reload }, { user_id: id, org_id: u.org ? u.org.id : '' }) });
    if (can('directory.write')) items.push({ icon: 'trash', label: 'Remove', danger: true, onclick: async () => {
      const ok = await ui.confirm({ title: 'Remove this user?', danger: true, confirm: 'Remove',
        text: h('span', null, h('b', null, u.name), ' is deleted from this console. Their licences stay, assigned to nobody, and their devices ask for registration again. This cannot be undone.') });
      if (!ok) return;
      try { await api.del('/api/users/' + id); ui.toast('User removed'); go('#/users'); } catch (err) { ui.fail(err); }
    } });
    items.push('|', { icon: 'refresh', label: 'Refresh', onclick: reload });
    return ui.cmdbar(items);
  }

  function accountTab() {
    const u = data.user;
    const osAdmins = data.licenses.filter((l) => l.os_admin);
    return h('div', { class: 'cards' },
      ui.card('Account', ui.kv([
        ['Name', u.name], ['E-mail', u.email ? h('span', null, u.email, ' ', u.email_verified ? ui.chip('verified', 'green') : ui.chip('not verified')) : ''],
        ['Phone', u.phone ? h('span', null, u.phone, ' ', u.phone_verified ? ui.chip('verified', 'green') : ui.chip('not verified')) : ''],
        ['Organisation', u.org ? h('a', { href: '#/orgs/' + u.org.id }, u.org.name) : ''],
        ['OS administrator', osAdmins.length ? h('span', null, 'With ', osAdmins.map((l, i) => [i ? ', ' : '', h('a', { href: '#/licenses/' + l.hash }, parts.licenseName(l))])) : 'No'],
        ['Your reference', u.external_id], ['Notes', u.notes],
      ]), { w: 6 }),
      ui.card('Sign-in and recovery', h('div', null, ui.kv([
        ['Account', accountState(u)],
        ['How it was made', u.source === 'website' ? 'Registered on the website' : (u.source === 'device' ? 'Registered on a device' : 'Added by an administrator')],
        ['Signs in', u.website ? 'On the website, with the phone number' : (u.registered ? 'With the password chosen on the device' : '')],
        ['Created', dateTime(u.created)], ['Last seen', u.last_seen ? dateTime(u.last_seen) : ''],
      ]), h('p', { class: 'section muted' }, u.website
        ? 'The phone number was verified by the website\u2019s sign-in. This person sees their licences on their account page there and can get a recovery code for a forgotten system password; you can also issue one from one of their devices.'
        : (u.registered
          ? 'An address or a number is marked verified once a recovery code sent to it was used. To help this person reset a forgotten system password, open one of their devices and choose Recovery code.'
          : 'This person has not registered yet. When they sign in on the website with this phone number, or with this e-mail address once it is verified, this record becomes their account.'))), { w: 6 }));
  }

  function licencesTab() {
    return ui.dataTable({
      key: (r) => r.hash, rows: data.licenses, onRow: (r) => go('#/licenses/' + r.hash),
      empty: ui.empty('key', 'No licence is assigned to this user', can('licenses.issue') ? 'Use \u201cIssue a licence\u201d above, or assign an existing one from its page.' : null),
      columns: [
        { key: 'label', label: 'Licence', render: (r) => h('a', { class: 'primary', href: '#/licenses/' + r.hash }, parts.licenseName(r)) },
        { key: 'edition', label: 'Edition', render: (r) => r.edition_label }, { key: 'state', label: 'State', render: parts.licenseState },
        { key: 'devices', label: 'Devices', render: (r) => ui.seats(r.places, r.max_devices) },
        { key: 'expires', label: 'Expires', render: (r) => parts.expiry(r.expires) },
        { key: 'osadmin', label: 'OS administrator', render: (r) => parts.osAdmin(r) },
      ],
    }).node;
  }

  function devicesTab() {
    return ui.dataTable({
      key: (r) => r.hash + r.machine, rows: data.devices, onRow: (r) => go('#/devices/' + r.hash + '/' + r.machine),
      empty: ui.empty('device', 'No device is linked to this account', 'A device is linked when its user registers or signs in on it.'),
      columns: [
        { key: 'name', label: 'Device', render: (r) => h('span', null, h('a', { class: 'primary', href: '#/devices/' + r.hash + '/' + r.machine }, parts.deviceName(r)), h('span', { class: 'sub mono' }, r.machine)) },
        { key: 'license', label: 'Licence', render: (r) => h('a', { href: '#/licenses/' + r.hash }, r.license_label) },
        { key: 'linked', label: 'Linked', render: (r) => day(r.linked) }, { key: 'version', label: 'OS version' },
        { key: 'checkin', label: 'Last check-in', render: parts.checkin },
        { key: 'blocked', label: 'Access', render: (r) => (r.blocked ? ui.status('bad', 'Blocked', 'block') : ui.status('ok', 'Allowed')) },
      ],
    }).node;
  }

  function draw() {
    const u = data.user;
    clear(head,
      ui.crumbs([{ label: 'Dashboard', href: '#/' }, { label: 'Users', href: '#/users' }, { label: u.name }]),
      h('div', { class: 'entity' }, avatar(u, 'user', 'lg'),
        h('div', null, h('h1', null, u.name), h('div', { class: 'meta' }, accountState(u), u.email ? h('span', null, u.email) : null, u.phone ? h('span', null, u.phone) : null,
          u.org ? h('a', { href: '#/orgs/' + u.org.id }, u.org.name) : null))),
      commands(),
      ui.tabs([{ id: 'account', label: 'Account' }, { id: 'licenses', label: 'Licences', count: data.licenses.length }, { id: 'devices', label: 'Devices', count: data.devices.length }, { id: 'activity', label: 'Activity' }],
        (t) => { tab = t; drawTab(); }, tab).node);
    drawTab();
  }
  function drawTab() {
    if (tab === 'account') clear(body, accountTab());
    else if (tab === 'licenses') clear(body, licencesTab());
    else if (tab === 'devices') clear(body, devicesTab());
    else clear(body, h('div', { class: 'section' }, parts.activity(data.activity)));
  }
  clear(page, head, body);
  draw();
  return page;
}
