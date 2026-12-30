// Models and OS updates: what is published (signed with the console on the build PC) and where
// devices download it from. The download addresses can be changed here without signing.
import { h, icon, clear } from '../lib/dom.js';
import * as api from '../lib/api.js';
import * as ui from '../lib/ui.js';
import * as parts from '../lib/parts.js';
import { can, go } from '../lib/state.js';
import { day, dateTime, bytes, plural } from '../lib/format.js';

async function linksDialog(artifact, title, current, done) {
  const r = await ui.dialog({
    title: 'Download addresses', confirm: 'Save',
    text: h('span', null, 'For ', h('b', null, title), '. One https address per line; devices try them in order. A file is checked against its signed hash after download, so an address can be changed at any time.'),
    fields: [{ name: 'urls', label: 'Addresses', type: 'textarea', rows: 5, value: current.join('\n'), placeholder: 'https://files.example.com/...' }],
    onConfirm: async (v, f) => {
      const urls = v.urls.split(/\s+/).map((s) => s.trim()).filter(Boolean);
      if (!urls.length) { await api.del('/api/links/' + artifact); return true; }
      if (urls.some((u) => !u.startsWith('https://'))) return f.error('urls', 'Every address must start with https://');
      await api.put('/api/links/' + artifact, { urls });
      return true;
    },
  });
  if (r) { ui.toast('Addresses saved'); done(); }
}

export async function page(ctx) {
  const data = await api.get('/api/catalog');
  const root = h('div', { class: 'page' });
  const tierLabel = Object.fromEntries(data.tiers.map((t) => [t.id, t.label]));
  const editLinks = can('config.sign');

  const models = ui.dataTable({
    rows: data.models, sort: 'tier',
    empty: ui.empty('box', 'No model is published yet', 'Models are added from the build PC: manage.ps1 control catalog add \u2026 hashes the file, signs it and publishes it.'),
    columns: [
      { key: 'title', label: 'Model', value: (m) => m.title.toLowerCase(), render: (m) => h('span', null, h('span', { class: 'primary' }, m.title || m.id), h('span', { class: 'sub mono' }, m.id)) },
      { key: 'tier', label: 'Size', value: (m) => parseFloat(m.tier) || 0, render: (m) => tierLabel[m.tier] || m.tier },
      { key: 'version', label: 'Version', value: (m) => m.version },
      { key: 'released', label: 'Released', value: (m) => m.released, render: (m) => day(m.released) },
      { key: 'access', label: 'Who may download', render: (m) => (m.gated ? ui.chip('Licensed devices, through the gateway', 'amber') : m.reach) },
      { key: 'size', label: 'File', num: true, value: (m) => m.size || 0, render: (m) => bytes(m.size) },
      { key: 'urls', label: 'Addresses', render: (m) => {
        const n = m.urls.length + m.mirrors.length;
        const text = m.gated ? 'Held by the gateway' : plural(n, 'address', 'addresses');
        return editLinks && !m.gated ? h('button', { class: 'linkbtn', type: 'button', onclick: () => linksDialog(m.artifact, m.title || m.id, m.mirrors, () => ctx.reload()) }, text) : text;
      } },
    ],
  });

  const releases = data.releases.length ? h('div', { class: 'sectionbox' }, data.releases.map((r) => h('div', { class: 'line' },
    h('div', { class: 'grow' }, h('div', { class: 't' }, 'Version ' + r.version + ' on ' + r.channel), h('small', null, 'Published ' + dateTime(r.published) + ' \u00b7 ' + bytes(r.size) + ' \u00b7 revision ' + r.rev),
      r.notes ? h('small', null, r.notes) : null),
    r.mandatory ? ui.chip('Mandatory', 'amber') : ui.chip('Optional'),
    ui.chip('Offered to ' + (typeof r.rollout === 'number' ? r.rollout : 100) + '%', r.rollout === 100 || r.rollout === undefined || r.rollout === null ? 'green' : 'blue'),
    editLinks ? ui.btn(plural(r.urls.length + r.mirrors.length, 'address', 'addresses'), { sm: true, onclick: () => linksDialog(r.artifact, 'OS ' + r.version, r.mirrors, () => ctx.reload()) }) : null)))
    : ui.empty('download', 'No OS update is published', 'Build a bundle with manage.ps1 guard publish-update, then announce it with manage.ps1 control release publish.');

  clear(root,
    ui.crumbs([{ label: 'Dashboard', href: '#/' }, { label: 'Models and updates' }]),
    ui.titlebar('Models and updates', null, 'What devices can download. A model and an update are hashed and signed on the build PC, where the files are; this page shows what is live and lets you change where it is downloaded from.'),
    ui.cmdbar([{ icon: 'refresh', label: 'Refresh', onclick: () => go('#/catalog') }], data.catalog.rev ? 'Catalog revision ' + data.catalog.rev + ', ' + dateTime(data.catalog.issued) : 'No catalog published'),
    h('div', { class: 'section' }, h('h2', null, 'AI models'), models.node),
    h('div', { class: 'section' }, h('h2', null, 'OS updates'), h('p', { class: 'help' }, 'One release per channel. A device installs a bundle only when its hash and signature match the signed record.'), releases));
  return root;
}
