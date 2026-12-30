// Groups: one set of guardrails for many licences (a class, a team, a customer's lab).
import { h, icon, clear } from '../lib/dom.js';
import * as api from '../lib/api.js';
import * as ui from '../lib/ui.js';
import * as parts from '../lib/parts.js';
import { can, go } from '../lib/state.js';
import { day, dateTime, plural } from '../lib/format.js';
import { layerEditor, layerSummary } from '../lib/layers.js';
import { issuePanel } from './licenses.js';

async function groupPanel(group, done) {
  const here = ui.pageToken();
  const orgs = (await api.get('/api/orgs')).orgs;
  if (!here()) return;
  const f = ui.form([
    { name: 'name', label: 'Name', value: group ? group.name : '', placeholder: 'Batch 12, Red team, Exam lab' },
    { name: 'description', label: 'Description', value: group ? group.description : '', optional: true, maxlength: 500 },
    { name: 'org_id', label: 'Organisation', type: 'select', value: group && group.org ? group.org.id : '', options: [{ value: '', label: 'None' }].concat(orgs.map((o) => ({ value: o.id, label: o.name }))) },
  ]);
  ui.panel({
    title: group ? 'Edit group' : 'Add a group', subtitle: 'The name is shown to users on their device next to a rule that comes from this group.', body: f.node,
    footer: (panel) => [
      ui.btn(group ? 'Save' : 'Add', { primary: true, onclick: async () => {
        f.clearErrors();
        const v = f.get();
        if (!v.name) return f.error('name', 'Give the group a name.');
        v.org_id = v.org_id || null;
        try {
          const r = group ? await api.patch('/api/groups/' + group.id, v) : await api.post('/api/groups', v);
          ui.toast(group ? 'Group saved' : 'Group added');
          panel.close();
          done(r.group);
        } catch (err) { f.fail(err.message); }
        return null;
      } }),
      ui.btn('Cancel', { onclick: () => panel.close() }),
    ],
  });
}

export async function list(ctx) {
  const data = await api.get('/api/groups');
  const page = h('div', { class: 'page' });
  const table = ui.dataTable({ id: 'groups',
    rows: data.groups, sort: 'name', onRow: (g) => go('#/groups/' + g.id),
    empty: ui.empty('layers', 'No groups yet', 'A group gives many licences the same guardrails: add one, set its guardrails, then add licences to it.'),
    columns: [
      { key: 'name', label: 'Group', value: (g) => g.name.toLowerCase(), render: (g) => h('span', null, h('a', { class: 'primary', href: '#/groups/' + g.id }, g.name), g.description ? h('span', { class: 'sub' }, g.description) : null) },
      { key: 'org', label: 'Organisation', value: (g) => (g.org ? g.org.name.toLowerCase() : ''), render: (g) => (g.org ? h('a', { href: '#/orgs/' + g.org.id }, g.org.name) : '') },
      { key: 'members', label: 'Licences', num: true, value: (g) => g.members },
      { key: 'parts', label: 'Guardrails set', render: (g) => (g.parts.length ? h('span', null, g.parts.map((p) => [ui.chip({ policy: 'Scan targets', guardrails: 'AI rules', features: 'Capabilities', config: 'Configuration' }[p] || p, 'blue'), ' '])) : h('span', { class: 'muted' }, 'Nothing yet')) },
      { key: 'updated', label: 'Changed', value: (g) => g.updated || g.created, render: (g) => day(g.updated || g.created) },
    ],
  });
  clear(page,
    ui.crumbs([{ label: 'Dashboard', href: '#/' }, { label: 'Groups' }]),
    ui.titlebar('Groups', null, 'One set of guardrails for many licences. A licence is in at most one group; its devices get the group\u2019s guardrails within seconds of joining.'),
    ui.cmdbar([can('directory.write') && { icon: 'plus', label: 'Add a group', onclick: () => groupPanel(null, (g) => go('#/groups/' + g.id)) },
      { icon: 'refresh', label: 'Refresh', onclick: () => go('#/groups') }], plural(data.groups.length, 'group')),
    table.node);
  return page;
}

export async function detail(ctx, id) {
  let data = await api.get('/api/groups/' + id);
  const page = h('div', { class: 'page' });
  const head = h('div');
  const body = h('div');
  let tab = ctx.query.get('tab') || 'guardrails';
  const reload = async () => { data = await api.get('/api/groups/' + id + '?fresh=1'); draw(); };

  async function addMembers() {
    const here = ui.pageToken();
    const all = (await api.get('/api/licenses')).licenses.filter((l) => l.in_database && (!l.group || l.group.id !== id));
    if (!here()) return;
    let q = '';
    const table = ui.dataTable({
      key: (r) => r.hash, selectable: true, rows: all, pageSize: 25, empty: ui.empty('key', 'No other licences to add'),
      columns: [
        { key: 'label', label: 'Licence', value: (r) => (r.label || r.hash).toLowerCase(), render: (r) => h('span', null, parts.licenseName(r), h('span', { class: 'sub mono' }, r.key_hint)) },
        { key: 'edition', label: 'Edition', value: (r) => r.edition, render: (r) => r.edition_label },
        { key: 'owner', label: 'Assigned to', render: (r) => (r.user ? r.user.name : (r.org ? r.org.name : '')) },
        { key: 'group', label: 'Now in', render: (r) => (r.group ? r.group.name : '') },
      ],
    });
    const find = ui.finder('Search licences', (v) => { q = v; table.setRows(all.filter((r) => !q || [r.label, r.hash, r.key_hint, r.user && r.user.name, r.org && r.org.name].some((x) => x && String(x).toLowerCase().includes(q)))); });
    ui.panel({
      title: 'Add licences to ' + data.group.name, subtitle: 'A licence that is in another group moves to this one.', wide: true,
      body: h('div', null, h('div', { class: 'filters' }, find.node), table.node),
      footer: (panel) => [
        ui.btn('Add selected', { primary: true, onclick: async () => {
          const chosen = table.selected().map((r) => r.hash);
          if (!chosen.length) { ui.toast('Tick at least one licence.', 'bad'); return; }
          try { await api.post('/api/groups/' + id + '/members', { add: chosen }); ui.toast(plural(chosen.length, 'licence') + ' added'); panel.close(); reload(); } catch (err) { ui.fail(err); }
        } }),
        ui.btn('Cancel', { onclick: () => panel.close() }),
      ],
    });
  }

  function membersTab() {
    const table = ui.dataTable({
      key: (r) => r.hash, selectable: can('directory.write'), rows: data.members, onRow: (r) => go('#/licenses/' + r.hash),
      empty: ui.empty('key', 'No licences in this group yet', can('directory.write') ? 'Add licences, or issue new ones straight into it.' : null),
      onSelect: () => drawBar(),
      columns: [
        { key: 'label', label: 'Licence', value: (r) => (r.label || r.hash).toLowerCase(), render: (r) => h('a', { class: 'primary', href: '#/licenses/' + r.hash }, parts.licenseName(r)) },
        { key: 'edition', label: 'Edition', value: (r) => r.edition, render: (r) => r.edition_label }, { key: 'state', label: 'State', value: (r) => r.state, render: parts.licenseState },
        { key: 'user', label: 'User', render: (r) => parts.person(r.user, 'Unassigned') },
        { key: 'devices', label: 'Devices', render: (r) => ui.seats(r.places, r.max_devices) },
        { key: 'own', label: 'Own guardrails', render: (r) => (r.has_layer ? ui.chip('Yes', 'blue') : '') },
      ],
    });
    const bar = h('div');
    function drawBar() {
      const chosen = table.selected();
      clear(bar, ui.cmdbar([
        can('directory.write') && { icon: 'plus', label: 'Add licences', onclick: addMembers },
        can('licenses.issue') && { icon: 'key', label: 'Issue licences into this group', onclick: () => issuePanel({ reload }, { group_id: id, org_id: data.group.org ? data.group.org.id : '' }) },
        can('directory.write') && chosen.length ? { icon: 'close', label: 'Remove from group', danger: true, onclick: async () => {
          const ok = await ui.confirm({ title: 'Remove ' + plural(chosen.length, 'licence') + ' from this group?', confirm: 'Remove',
            text: 'Their devices stop carrying the group\u2019s guardrails within seconds. The licences themselves are not changed.' });
          if (!ok) return;
          try { await api.post('/api/groups/' + id + '/members', { remove: chosen.map((r) => r.hash) }); ui.toast('Removed from the group'); reload(); } catch (err) { ui.fail(err); }
        } } : null,
      ], (chosen.length ? chosen.length + ' selected of ' : '') + plural(data.members.length, 'licence')));
    }
    drawBar();
    return h('div', null, bar, table.node);
  }

  function guardrailsTab() {
    const save = ui.btn('Save', { primary: true, unavailable: true });
    const editor = layerEditor(data.catalog, data.layer, { readOnly: !can('guardrails.write'), canRedteam: can('guardrails.redteam'), onChange: (dirty) => { ui.setAvailable(save, dirty); } });
    save.addEventListener('click', async () => {
      ui.setAvailable(save, false);
      try {
        const r = await api.put('/api/groups/' + id + '/layer', { layer: editor.value() });
        ui.toast('Saved. ' + plural(r.updated, 'licence') + ' updated; connected devices follow within seconds.');
        await reload();
      } catch (err) { ui.setAvailable(save, true); ui.fail(err); }
    });
    return h('div', null,
      parts.writeBlocked(),
      h('p', { class: 'section muted' }, 'These settings apply to every device of the ' + plural(data.members.length, 'licence') + ' in this group, on top of the settings for all devices and for each licence\u2019s edition. A licence or a device can add its own.'),
      editor.node,
      can('guardrails.write') ? h('div', { class: 'savebar' }, h('span', { class: 'grow' }, 'Saving writes the group\u2019s settings into each of its licences.'), save) : null);
  }

  function draw() {
    const g = data.group;
    const summary = layerSummary(data.layer);
    clear(head,
      ui.crumbs([{ label: 'Dashboard', href: '#/' }, { label: 'Groups', href: '#/groups' }, { label: g.name }]),
      h('div', { class: 'entity' }, h('div', { class: 'icon' }, icon('layers', 28)),
        h('div', null, h('h1', null, g.name), h('div', { class: 'meta' }, h('span', null, plural(g.members, 'licence')),
          g.org ? h('a', { href: '#/orgs/' + g.org.id }, g.org.name) : null, g.description ? h('span', null, g.description) : null,
          h('span', null, summary.length ? 'Sets: ' + summary.join(', ') : 'No guardrails set yet')))),
      ui.cmdbar([
        can('directory.write') && { icon: 'edit', label: 'Edit', onclick: () => groupPanel(g, () => reload()) },
        can('directory.write') && { icon: 'trash', label: 'Remove', danger: true, onclick: async () => {
          const ok = await ui.confirm({ title: 'Remove this group?', danger: true, confirm: 'Remove',
            text: h('span', null, 'The ', plural(g.members, 'licence'), ' in ', h('b', null, g.name), ' keep working and stop carrying its guardrails within seconds. This cannot be undone.') });
          if (!ok) return;
          try { await api.del('/api/groups/' + id); ui.toast('Group removed'); go('#/groups'); } catch (err) { ui.fail(err); }
        } },
        '|', { icon: 'refresh', label: 'Refresh', onclick: reload },
      ]),
      ui.tabs([{ id: 'guardrails', label: 'Guardrails' }, { id: 'members', label: 'Licences', count: data.members.length }], (t) => { tab = t; drawTab(); }, tab).node);
    drawTab();
  }
  function drawTab() { clear(body, tab === 'members' ? membersTab() : guardrailsTab()); }
  clear(page, head, body);
  draw();
  return page;
}
