// Guardrails for every device: the baseline, the signed emergency switches, the editions (each a
// level of its own, opened on its own page), and a map of everything narrower (groups, licences
// and devices with their own).
import { h, icon, clear } from '../lib/dom.js';
import * as api from '../lib/api.js';
import * as ui from '../lib/ui.js';
import * as parts from '../lib/parts.js';
import { can, go } from '../lib/state.js';
import { dateTime, plural, shortId } from '../lib/format.js';
import { layerEditor, layerSummary } from '../lib/layers.js';
import { editionRules, includedCount } from './edition.js';

const PART_LABEL = { policy: 'Scan targets', guardrails: 'AI rules', features: 'Capabilities', config: 'Configuration' };
const KILL = {
  cloud: ['Stop Spectranox Cloud', 'Every device stops using your hosted models at once.'],
  byo: ['Stop the user\u2019s own API keys', 'OpenAI, Claude and custom servers are switched off on every device.'],
  downloads: ['Stop model downloads', 'No device downloads or updates a model.'],
};

export async function page(ctx) {
  let data = await api.get('/api/guardrails');
  const root = h('div', { class: 'page' });
  const body = h('div');
  let tab = ctx.query.get('tab') || 'baseline';
  const reload = async () => { data = await api.get('/api/guardrails?fresh=1'); drawTab(); };
  const signable = can('config.sign');

  function signNote() {
    if (!signable) return ui.banner('info', 'These settings are signed with the vendor key before devices accept them. Only a super administrator can change them.');
    if (!data.signing.available) return ui.banner('warn', h('b', null, 'This server cannot sign. '), data.signing.reason + '. Signed settings can be changed where the vendor key is (the console on the build PC, or this site running there).');
    if (!data.signed.published) return ui.banner('warn', h('b', null, 'No signed configuration is published yet. '), h('a', { href: '#/settings' }, 'Publish the first one under Settings.'));
    return ui.banner('info', 'Each change here is signed with the vendor key and gets a new revision (now ', h('b', null, String(data.signed.rev)), ', published ' + dateTime(data.signed.issued) + '). Devices check the signature and refuse anything older. You are asked for your password first.');
  }
  const signReady = () => signable && data.signing.available && data.signed.published;

  function baseline() {
    const save = ui.btn('Save for all devices', { primary: true, unavailable: true });
    const editor = layerEditor(data.catalog, data.layer, { parts: ['policy', 'guardrails'], readOnly: !can('guardrails.global'), onChange: (dirty) => { ui.setAvailable(save, dirty); } });
    save.addEventListener('click', async () => {
      const ok = await ui.confirm({ title: 'Change the guardrails of every device?', confirm: 'Save for all devices',
        text: h('span', null, 'This reaches ', h('b', null, plural(data.counts.devices, 'device')), ' on ', plural(data.counts.licenses, 'licence'), ' within seconds, and every device that activates later.') });
      if (!ok) return;
      ui.setAvailable(save, false);
      try { await api.put('/api/guardrails/layer', { layer: editor.value() }); ui.toast('Saved for all devices'); await reload(); } catch (err) { ui.setAvailable(save, true); ui.fail(err); }
    });
    return h('div', null, parts.writeBlocked(),
      h('p', { class: 'section muted' }, 'The baseline every device carries. Editions, groups, licences and single devices can add to it; nothing narrower can lift what is set here.'),
      editor.node,
      can('guardrails.global') ? h('div', { class: 'savebar' }, h('span', { class: 'grow' }, 'Applies to every device.'), save) : null);
  }

  function switches() {
    const s = data.signed;
    const ready = signReady();
    const set = async (body, sentence) => {
      try { await api.put('/api/guardrails/switches', body); ui.toast(sentence); await reload(); } catch (err) { if (err.code !== 'cancelled') ui.fail(err); await reload(); }
    };
    const killBox = h('div', { class: 'sectionbox' }, Object.entries(KILL).map(([name, [title, about]]) => {
      const sw = ui.switchBox(s.kill[name], null, async (on) => {
        const ok = await ui.confirm({ title: (on ? 'Switch on: ' : 'Switch off: ') + title + '?', danger: on, confirm: on ? 'Stop it everywhere' : 'Allow it again',
          text: on ? about + ' It stays off until you switch this back.' : 'Devices may use it again within seconds.' });
        if (!ok) { sw.input.checked = !on; return; }
        set({ kill: { [name]: on } }, on ? title + ': on' : title + ': off');
      }, !ready, title);
      return h('div', { class: 'line' }, h('div', { class: 'grow' }, h('div', { class: 't' }, title), h('small', null, about)), s.kill[name] ? ui.status('bad', 'Stopped') : ui.status('ok', 'Running'), sw.node);
    }));
    const version = h('input', { type: 'text', placeholder: 'None', disabled: !ready, 'aria-label': 'Minimum OS version', spellcheck: 'false' });
    version.style.width = '140px';
    version.value = s.min_version || '';
    const featBox = h('div', { class: 'sectionbox' }, data.catalog.features.map((f) => {
      const current = typeof s.features[f.id] === 'boolean' ? (s.features[f.id] ? 'on' : 'off') : '';
      const sel = h('select', { disabled: !ready, 'aria-label': f.label }, [['', 'Not set (each edition decides)'], ['on', 'On for every edition'], ['off', 'Off for every edition']].map(([v, l]) => h('option', { value: v, selected: v === current }, l)));
      sel.style.width = 'auto';
      sel.addEventListener('change', () => set({ features: { [f.id]: sel.value === '' ? null : sel.value === 'on' } }, f.label + ' updated'));
      return h('div', { class: 'line' }, h('div', { class: 'grow' }, h('div', { class: 't' }, f.label), h('small', null, f.about)), sel);
    }));
    return h('div', null, signNote(),
      h('div', { class: 'section' }, h('h2', null, 'Emergency switches'), h('p', { class: 'help' }, 'For an incident. Each one acts on every device within seconds.'), killBox),
      h('div', { class: 'section' }, h('h2', null, 'Minimum OS version'),
        h('div', { class: 'sectionbox' }, h('div', { class: 'line' }, h('div', { class: 'grow' }, h('div', { class: 't' }, 'Devices below this version are told an update is required'), h('small', null, 'For example 1.0.2. Empty: no minimum.')),
          version, ui.btn('Publish', { disabled: !ready, onclick: () => set({ min_version: version.value.trim() }, 'Minimum version published') })))),
      h('div', { class: 'section' }, h('h2', null, 'Capabilities for every edition'),
        h('p', { class: 'help' }, 'A capability set here applies to all editions unless an edition sets it itself. A group, a licence or a device can still set its own.'), featBox));
  }

  function editions() {
    const tierLabel = Object.fromEntries(data.tiers.map((t) => [t.id, t.label]));
    return h('div', null,
      h('p', { class: 'section muted' }, 'An edition is a level of its own: what is set for it holds on every licence of that edition, on top of the baseline. ' +
        'Open one to change its name, what it includes and its rules.'),
      h('div', { class: 'cards' }, data.editions.map((ed) => {
        const inc = includedCount(ed, data.catalog);
        const rules = editionRules(ed);
        return h('section', { class: 'card w4 edcard' },
          h('header', null, ui.iconTile('shield', ed.parts.length ? 'warn' : 'ok'),
            h('div', { class: 'grow' }, h('h2', null, ed.label), h('span', { class: 'sub' }, plural(ed.licenses, 'licence') + ' \u00b7 ' + plural(ed.devices, 'device')))),
          h('div', { class: 'body' }, ui.kv([
            ['Largest model', tierLabel[ed.max_tier] || String(ed.max_tier || '').toUpperCase()],
            ['Devices per licence', String(ed.max_devices)],
            ['Includes', inc.on === inc.of ? 'Every capability' : h('span', null, inc.on + ' of ' + inc.of, h('span', { class: 'sub' }, 'Without: ' + inc.off.join(', ')))],
            ['Own rules', rules ? h('span', null, ui.chip('Restricted', 'amber'), h('span', { class: 'sub' }, rules)) : h('span', null, ui.chip('None', 'green'), h('span', { class: 'sub' }, 'Only the baseline applies'))],
          ])),
          h('footer', null, h('a', { class: 'btn', href: '#/guardrails/editions/' + ed.id, 'aria-label': 'Open the ' + ed.label }, signReady() ? 'Open and change' : 'Open')));
      })));
  }

  function overrides() {
    const o = data.overrides;
    const chips = (list) => list.map((p) => [ui.chip(PART_LABEL[p] || p, 'blue'), ' ']);
    const group = (title, rows, emptyText) => h('div', { class: 'section' }, h('h2', null, title),
      rows.length ? h('div', { class: 'sectionbox' }, rows) : h('p', { class: 'help' }, emptyText));
    return h('div', null,
      h('p', { class: 'section muted' }, 'Everything that sets guardrails below the baseline. A device is governed by all five levels together: all devices, its edition, its group, its licence and itself.'),
      group('Editions', data.editions.filter((e) => e.parts.length).map((e) => h('div', { class: 'line' }, h('div', { class: 'grow' }, h('a', { class: 't', href: '#/guardrails/editions/' + e.id }, e.label), h('small', null, plural(e.licenses, 'licence'))), h('span', null, chips(e.parts)))),
        'No edition sets rules of its own.'),
      group('Groups', data.groups.filter((g) => g.parts.length).map((g) => h('div', { class: 'line' }, h('div', { class: 'grow' }, h('a', { class: 't', href: '#/groups/' + g.id }, g.name), h('small', null, plural(g.members, 'licence'))), h('span', null, chips(g.parts)))),
        'No group sets guardrails.'),
      group('Licences with their own settings', o.licenses.map((l) => h('div', { class: 'line' }, h('div', { class: 'grow' }, h('a', { class: 't', href: '#/licenses/' + l.hash + '?tab=guardrails' }, l.label || 'Licence ' + shortId(l.hash))), h('span', null, chips(l.parts)))),
        'No licence sets its own guardrails.'),
      group('Devices with their own settings', o.devices.map((d) => h('div', { class: 'line' }, h('div', { class: 'grow' }, h('a', { class: 't', href: '#/devices/' + d.hash + '/' + d.machine + '?tab=guardrails' }, d.name || 'Device ' + d.machine.slice(0, 8)), h('small', null, 'Licence ' + d.license_label)), h('span', null, chips(d.parts)))),
        'No device sets its own guardrails.'));
  }

  function checker() {
    const input = h('input', { type: 'text', placeholder: 'agency.gov, 203.0.113.7 or https://site.example', spellcheck: 'false', 'aria-label': 'Target to check' });
    const out = h('div');
    const who = h('select', { 'aria-label': 'Check for' }, [h('option', { value: '' }, 'A device with only the baseline')].concat(
      data.editions.map((e) => h('option', { value: e.id }, 'A device of the ' + e.label))));
    who.style.width = 'auto';
    const run = async () => {
      if (!input.value.trim()) return;
      try {
        const r = await api.post('/api/guardrails/check', who.value ? { target: input.value.trim(), edition: who.value } : { target: input.value.trim() });
        clear(out, h('div', { class: 'checkresult ' + (r.allowed ? 'yes' : 'no') }, icon(r.allowed ? 'ok' : 'block', 20),
          h('div', null, h('b', null, r.allowed ? 'Allowed' : 'Refused'), ': ', r.target, h('div', null, r.reason), r.rule ? h('div', null, 'Rule: ', h('span', { class: 'mono' }, r.rule)) : null)));
      } catch (err) { clear(out, ui.banner('bad', err.message)); }
    };
    input.addEventListener('keydown', (e) => { if (e.key === 'Enter') run(); });
    who.addEventListener('change', () => { if (input.value.trim()) run(); });
    return h('div', { class: 'section' }, h('h2', null, 'Check a target'),
      h('p', { class: 'help' }, 'The answer for a device that carries only the settings for all devices, or also the rules of one edition. To check one device with its group, licence and own settings, open the device and choose Guardrails, Check a target.'),
      h('div', { class: 'sectionbox' }, h('div', { class: 'pad' }, h('div', { class: 'addrow' }, who, input, ui.btn('Check', { primary: true, onclick: run })), out)));
  }

  function drawTab() {
    const views = { baseline, switches, editions, overrides, check: checker };
    clear(body, (views[tab] || baseline)());
  }

  const summary = layerSummary(data.layer);
  clear(root,
    ui.crumbs([{ label: 'Dashboard', href: '#/' }, { label: 'Guardrails' }]),
    ui.titlebar('Guardrails', 'All devices', 'What devices may scan and what their AI may do. Set here for every device; narrower levels are on each edition, group, licence and device. ' +
      (summary.length ? 'The baseline now sets: ' + summary.join(', ') + '.' : 'The baseline sets nothing yet.')),
    ui.tabs([{ id: 'baseline', label: 'Baseline for all devices' }, { id: 'switches', label: 'Emergency switches and capabilities' }, { id: 'editions', label: 'Editions' },
      { id: 'overrides', label: 'Who sets their own', count: data.editions.filter((e) => e.parts.length).length + data.groups.filter((g) => g.parts.length).length + data.overrides.licenses.length + data.overrides.devices.length },
      { id: 'check', label: 'Check a target' }], (t) => { tab = t; drawTab(); }, tab).node,
    body);
  drawTab();
  return root;
}
