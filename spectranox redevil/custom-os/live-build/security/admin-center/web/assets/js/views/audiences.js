// Audiences: the groups an offer, a banner, a notice or a price can be for. Groups the
// administrator makes and fills, and groups the console works out by itself.
import { h, icon, clear } from '../lib/dom.js';
import * as api from '../lib/api.js';
import * as ui from '../lib/ui.js';
import { can, go } from '../lib/state.js';
import { day, dateTime, plural, shortId } from '../lib/format.js';

function groupPanel(group, done) {
  const f = ui.form([
    { name: 'name', label: 'Name', value: group ? group.name : '', maxlength: 60, placeholder: 'Batch 12, Early buyers, Partners' },
    { name: 'description', label: 'What it is for', value: group ? group.description : '', optional: true, maxlength: 200 },
  ]);
  ui.panel({
    title: group ? 'Rename the group' : 'New group', subtitle: 'Only administrators see the name. People in the group never do.', body: f.node,
    footer: (panel) => [
      ui.btn(group ? 'Save' : 'Make the group', { primary: true, onclick: async () => {
        f.clearErrors();
        const v = f.get();
        if (!v.name) return f.error('name', 'Give the group a name.');
        try {
          const r = group ? await api.patch('/api/audiences/' + group.id, v) : await api.post('/api/audiences', v);
          ui.toast(group ? 'Group saved' : 'Group made');
          panel.close();
          done(r);
        } catch (err) {
          if (err.code === 'cancelled') return null;
          const at = { bad_name: 'name', name_taken: 'name', bad_description: 'description' }[err.code];
          if (at) f.error(at, err.message); else f.fail(err.message);
        }
        return null;
      } }),
      ui.btn('Cancel', { onclick: () => panel.close() }),
    ],
  });
}

const usedBy = (g) => (g.used_by.length ? h('span', { title: g.used_by.join(', ') }, plural(g.used_by.length, 'thing')) : h('span', { class: 'muted' }, 'Nothing yet'));

export async function list() {
  const data = await api.get('/api/audiences');
  const canEdit = can('config.sign');
  const named = ui.dataTable({ id: 'audiences', rows: data.groups, sort: 'name', onRow: (g) => go('#/audiences/' + g.id),
    empty: ui.empty('users', 'No group yet', canEdit ? 'Make a group, add people, licences or computers to it, then choose it for an offer, a banner, a notice or a price.' : 'A super administrator can make one.'),
    columns: [
      { key: 'name', label: 'Group', value: (g) => g.name.toLowerCase(), render: (g) => h('span', null, h('a', { class: 'primary', href: '#/audiences/' + g.id }, g.name), g.description ? h('span', { class: 'sub' }, g.description) : null) },
      { key: 'people', label: 'People', num: true, value: (g) => g.people },
      { key: 'licences', label: 'Licences', num: true, value: (g) => g.licences },
      { key: 'devices', label: 'Computers', num: true, value: (g) => g.devices },
      { key: 'used', label: 'Used by', value: (g) => g.used_by.length, render: usedBy },
      { key: 'updated', label: 'Changed', value: (g) => g.updated, render: (g) => day(g.updated) },
    ] });
  const automatic = h('div', { class: 'sectionbox' }, data.automatic.map((g) => h('div', { class: 'line' },
    ui.iconTile(g.id.startsWith('edition:') ? 'box' : 'key'),
    h('div', { class: 'grow' }, h('div', { class: 't' }, g.name), h('small', null, g.description)),
    h('small', null, plural(g.licences, 'licence') + ', ' + plural(g.devices, 'computer')),
    g.used_by.length ? ui.chip('Used by ' + plural(g.used_by.length, 'thing'), 'blue') : null)));
  const page = h('div', { class: 'page' });
  clear(page,
    ui.crumbs([{ label: 'Dashboard', href: '#/' }, { label: 'Audiences' }]),
    ui.titlebar('Audiences', 'Who gets what', 'An offer, a banner, a notice or a price can be for everyone, for one person, or for groups. Make your own groups here. The console also keeps a few by itself: by edition, by whether a licence still works, and people without a paid licence.'),
    canEdit ? null : ui.banner('info', 'Only a super administrator can make and change groups.'),
    ui.cmdbar([canEdit && { icon: 'plus', label: 'New group', onclick: () => groupPanel(null, (r) => go('#/audiences/' + r.group)) },
      { icon: 'refresh', label: 'Refresh', onclick: () => go('#/audiences') }], plural(data.groups.length, 'group') + ' of your own'),
    h('div', { class: 'section' }, h('h2', null, 'Your groups'), named.node),
    h('div', { class: 'section' }, h('h2', null, 'Groups the console keeps by itself'),
      h('p', { class: 'help' }, 'Nobody fills these: a person is in them for as long as it is true. Somebody with two licences counts for the better one.'),
      automatic));
  return page;
}

function memberName(m) {
  if (m.kind === 'user') return h('span', null, h('a', { class: 'primary', href: '#/users/' + m.user.id }, m.user.name), m.user.email ? h('span', { class: 'sub' }, m.user.email) : null);
  if (m.kind === 'license') return h('span', null, m.license.known ? h('a', { class: 'primary', href: '#/licenses/' + m.license.hash }, 'Licence ' + (m.license.label || shortId(m.license.hash))) : h('span', { class: 'primary' }, 'A licence that is gone'), h('span', { class: 'sub mono' }, shortId(m.license.hash)));
  const d = m.device;
  return h('span', null, d.hash ? h('a', { class: 'primary', href: '#/devices/' + d.hash + '/' + d.machine }, d.name || 'Device ' + d.machine.slice(0, 8)) : h('span', { class: 'primary' }, 'Device ' + d.machine.slice(0, 8)), h('span', { class: 'sub mono' }, d.machine));
}

const KIND = { user: 'Person', license: 'Licence', device: 'Computer' };

export async function detail(ctx, id) {
  let data = await api.get('/api/audiences/' + id);
  const page = h('div', { class: 'page' });
  const canEdit = can('config.sign');
  const take = (r) => { data = { ...r, choices: r.choices || data.choices }; draw(); };

  function addPanel() {
    const c = data.choices || { people: [], licences: [] };
    const has = new Set(data.members.map((m) => m.kind + ':' + m.ref));
    const f = ui.form([
      { name: 'kind', label: 'Add', type: 'select', value: 'user', options: [{ value: 'user', label: 'People' }, { value: 'license', label: 'Licences' }, { value: 'device', label: 'A computer, by its device id' }] },
      { name: 'device', label: 'Device id', optional: true, plain: true, maxlength: 24, placeholder: '24 characters', hint: 'For a computer that has no licence yet. Its device id is shown on its licence screen.' },
    ]);
    const rowsOf = (kind) => (kind === 'user'
      ? c.people.filter((u) => !has.has('user:' + u.id)).map((u) => ({ id: u.id, main: u.name, sub: u.email }))
      : c.licences.filter((l) => !has.has('license:' + l.hash)).map((l) => ({ id: l.hash, main: l.label || shortId(l.hash), sub: l.edition_label + (l.user ? ', ' + l.user : '') })));
    let all = rowsOf('user');
    const table = ui.dataTable({ selectable: true, rows: all, pageSize: 10, cards: false, empty: ui.empty('list', 'Nobody left to add'),
      columns: [{ key: 'main', label: 'Name', value: (r) => r.main.toLowerCase(), render: (r) => h('span', null, h('span', { class: 'primary' }, r.main), r.sub ? h('span', { class: 'sub' }, r.sub) : null) }] });
    const find = ui.finder('Search', (q) => table.setRows(all.filter((r) => !q || (r.main + ' ' + r.sub).toLowerCase().includes(q))));
    const lists = h('div', null, h('div', { class: 'filters' }, find.node), table.node);
    const deviceField = f.controls.device.closest('.field');
    const show = () => {
      const kind = f.controls.kind.value;
      deviceField.hidden = kind !== 'device';
      lists.hidden = kind === 'device';
      if (kind !== 'device') { all = rowsOf(kind); find.input.value = ''; table.setRows(all); }
    };
    f.controls.kind.addEventListener('change', show);
    f.node.insertBefore(lists, f.node.lastChild);
    show();
    ui.panel({ title: 'Add to ' + data.group.name, subtitle: 'A person brings every computer of their licences with them.', body: f.node,
      footer: (panel) => [
        ui.btn('Add', { primary: true, onclick: async () => {
          f.clearErrors();
          const kind = f.controls.kind.value;
          let add;
          if (kind === 'device') {
            const ref = f.controls.device.value.trim().toLowerCase();
            if (!/^[0-9a-f]{24}$/.test(ref)) return f.error('device', 'A device id is 24 characters: the digits 0 to 9 and the letters a to f.');
            add = [{ kind, ref }];
          } else {
            add = table.selected().map((r) => ({ kind, ref: r.id }));
            if (!add.length) return f.fail('Tick at least one.');
          }
          try { take(await api.post('/api/audiences/' + id + '/members', { add })); ui.toast(plural(add.length, 'member') + ' added'); panel.close(); } catch (err) { if (err.code !== 'cancelled') f.fail(err.message); }
          return null;
        } }),
        ui.btn('Cancel', { onclick: () => panel.close() }),
      ] });
  }

  async function removeMembers(chosen) {
    const ok = await ui.confirm({ title: 'Take ' + plural(chosen.length, 'member') + ' out of this group?', confirm: 'Take out',
      text: 'They stop getting what is for this group at once. Nothing else about them changes.' });
    if (!ok) return;
    try { take(await api.post('/api/audiences/' + id + '/members', { remove: chosen.map((m) => ({ kind: m.kind, ref: m.ref })) })); ui.toast('Taken out of the group'); } catch (err) { if (err.code !== 'cancelled') ui.fail(err); }
  }

  async function removeGroup() {
    const g = data.group;
    if (g.used_by.length) {
      await ui.dialog({ title: 'This group is still in use', cancel: false, confirm: 'OK',
        text: h('span', null, h('b', null, g.name), ' is used by: ' + g.used_by.join(', ') + '. End or change those first, then remove the group.') });
      return;
    }
    const ok = await ui.confirm({ title: 'Remove this group?', danger: true, confirm: 'Remove',
      text: h('span', null, h('b', null, g.name), ' and its list of ' + plural(g.members, 'member') + ' are removed. The people, licences and computers themselves are not changed. This cannot be undone.') });
    if (!ok) return;
    try { await api.del('/api/audiences/' + id); ui.toast('Group removed'); go('#/audiences'); } catch (err) { if (err.code !== 'cancelled') ui.fail(err); }
  }

  function draw() {
    const g = data.group;
    const bar = h('div');
    const table = ui.dataTable({ id: 'audience-members', key: (m) => m.kind + ':' + m.ref, selectable: canEdit, rows: data.members, pageSize: 25, onSelect: () => drawBar(),
      empty: ui.empty('users', 'Nobody is in this group yet', canEdit ? 'Add people, licences or computers.' : null),
      columns: [
        { key: 'who', label: 'Member', render: memberName },
        { key: 'kind', label: 'Kind', value: (m) => m.kind, render: (m) => KIND[m.kind] },
        { key: 'added', label: 'Added', value: (m) => m.added, render: (m) => h('span', null, dateTime(m.added), m.added_by ? h('span', { class: 'sub' }, m.added_by) : null) },
      ] });
    function drawBar() {
      const chosen = table.selected();
      clear(bar, ui.cmdbar([
        canEdit && { icon: 'plus', label: 'Add members', onclick: addPanel },
        canEdit && chosen.length ? { icon: 'close', label: 'Take out of the group', danger: true, onclick: () => removeMembers(chosen) } : null,
      ], (chosen.length ? chosen.length + ' selected of ' : '') + plural(data.members.length, 'member')));
    }
    drawBar();
    clear(page,
      ui.crumbs([{ label: 'Dashboard', href: '#/' }, { label: 'Audiences', href: '#/audiences' }, { label: g.name }]),
      h('div', { class: 'entity' }, h('div', { class: 'icon' }, icon('users', 28)),
        h('div', null, h('h1', null, g.name), h('div', { class: 'meta' },
          h('span', null, plural(g.people, 'person', 'people') + ', ' + plural(g.licences, 'licence') + ', ' + plural(g.devices, 'computer')),
          g.description ? h('span', null, g.description) : null,
          h('span', null, g.used_by.length ? 'Used by: ' + g.used_by.join(', ') : 'Not used by anything yet')))),
      ui.cmdbar([
        canEdit && { icon: 'edit', label: 'Rename', onclick: () => groupPanel(g, take) },
        canEdit && { icon: 'trash', label: 'Remove', danger: true, onclick: removeGroup },
        '|', { icon: 'refresh', label: 'Refresh', onclick: async () => { take(await api.get('/api/audiences/' + id + '?fresh=1')); } },
      ]),
      h('div', { class: 'section' }, bar, table.node));
  }

  draw();
  return page;
}
