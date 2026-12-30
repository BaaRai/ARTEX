// One edition: its name, what it includes and its own rules. An edition is a level of its own,
// between "all devices" and the groups; everything on this page is part of the signed
// configuration, so a change is signed with the vendor key before devices accept it.
import { h, clear } from '../lib/dom.js';
import * as api from '../lib/api.js';
import * as ui from '../lib/ui.js';
import * as parts from '../lib/parts.js';
import { can } from '../lib/state.js';
import { dateTime, plural, num } from '../lib/format.js';
import { layerEditor, layerSummary } from '../lib/layers.js';

// What an edition restricts, in a few words (for its card and its page).
export function editionRules(ed) {
  const bits = layerSummary(ed.layer);
  return bits.length ? bits.join(', ') : '';
}

export function includedCount(ed, catalog) {
  const gives = catalog.features.filter((f) => !f.limits);
  return { on: gives.filter((f) => ed.features[f.id] === true).length, of: gives.length,
    off: gives.filter((f) => ed.features[f.id] !== true).map((f) => f.label) };
}

export async function page(ctx, id) {
  let data = await api.get('/api/guardrails');
  const root = h('div', { class: 'page' });
  const signable = can('config.sign');

  function draw() {
    const ed = data.editions.find((e) => e.id === id);
    if (!ed) {
      clear(root, ui.crumbs([{ label: 'Dashboard', href: '#/' }, { label: 'Guardrails', href: '#/guardrails' }, { label: 'Editions', href: '#/guardrails?tab=editions' }]),
        ui.empty('shield', 'There is no such edition', null, h('a', { class: 'btn', href: '#/guardrails?tab=editions' }, 'All editions')));
      return;
    }
    const ready = signable && data.signing.available && data.signed.published;
    const inc = includedCount(ed, data.catalog);

    // ---- what it includes
    const name = h('input', { type: 'text', maxlength: 40, disabled: !ready, spellcheck: 'false' });
    name.value = ed.label;
    const tier = h('select', { disabled: !ready }, data.tiers.map((t) => h('option', { value: t.id, selected: t.id === ed.max_tier }, t.label)));
    const devices = h('input', { type: 'number', min: 1, max: 10000, disabled: !ready });
    devices.value = ed.max_devices;
    const switches = data.catalog.features.map((f) => {
      const sw = ui.switchBox(ed.features[f.id] === true, null, () => refresh(), !ready, f.label);
      return { id: f.id, limits: !!f.limits, was: ed.features[f.id] === true, input: sw.input,
        node: h('div', { class: 'line' }, h('div', { class: 'grow' }, h('div', { class: 't' }, f.label), h('small', null, f.about)), sw.node) };
    });
    const partName = { policy: 'scan targets', guardrails: 'AI rules', config: 'configuration' };

    // ---- its own rules
    let rulesChanged = false;
    const save = ui.btn('Publish for ' + ed.label, { primary: true, unavailable: true });
    const editor = layerEditor(data.catalog, ed.layer, { parts: ['policy', 'guardrails', 'config'], readOnly: !ready, onChange: (dirty) => { rulesChanged = dirty; refresh(); } });

    const changes = () => {
      const body = {};
      const label = name.value.trim().replace(/\s+/g, ' ');
      if (label !== ed.label) body.label = label;
      if (tier.value !== ed.max_tier) body.max_tier = tier.value;
      if (devices.value.trim() !== '' && Number(devices.value) !== ed.max_devices) body.max_devices = Number(devices.value);
      const feats = {};
      for (const s of switches) if (s.input.checked !== s.was) feats[s.id] = s.input.checked;
      if (Object.keys(feats).length) body.features = feats;
      if (rulesChanged) body.layer = editor.value();
      return body;
    };
    function refresh() { ui.setAvailable(save, Object.keys(changes()).length > 0); }
    for (const el of [name, devices]) el.addEventListener('input', refresh);
    tier.addEventListener('change', refresh);

    save.addEventListener('click', async () => {
      const body = changes();
      if (!Object.keys(body).length) return;
      const ok = await ui.confirm({ title: 'Publish the changes to the ' + ed.label + '?', confirm: 'Publish',
        text: h('span', null, 'This reaches ', h('b', null, plural(ed.devices, 'device')), ' on ', plural(ed.licenses, 'licence'),
          ' of this edition within seconds, and every licence of it issued later. A group, a licence or a device can add stricter rules but cannot lift these.') });
      if (!ok) return;
      ui.setAvailable(save, false);
      try {
        await api.put('/api/guardrails/editions/' + ed.id, body);
        ui.toast((body.label || ed.label) + ' published');
        data = await api.get('/api/guardrails?fresh=1');
        draw();
      } catch (err) { refresh(); if (err.code !== 'cancelled') ui.fail(err); }
    });

    const rules = editionRules(ed);
    let note;
    if (!signable) note = ui.banner('info', 'An edition is part of the signed configuration. Only a super administrator can change it.');
    else if (!data.signing.available) note = ui.banner('warn', h('b', null, 'This server cannot sign. '), data.signing.reason + '. Editions can be changed where the vendor key is.');
    else if (!data.signed.published) note = ui.banner('warn', h('b', null, 'No signed configuration is published yet. '), h('a', { href: '#/settings' }, 'Publish the first one under Settings.'));
    else note = ui.banner('info', 'A change here is signed with the vendor key (revision ', h('b', null, String(data.signed.rev)), ', published ' + dateTime(data.signed.issued) + ') and reaches devices within seconds. You are asked for your password first.');

    clear(root,
      ui.crumbs([{ label: 'Dashboard', href: '#/' }, { label: 'Guardrails', href: '#/guardrails' }, { label: 'Editions', href: '#/guardrails?tab=editions' }, { label: ed.label }]),
      ui.titlebar(ed.label, 'Edition', 'What every licence of this edition includes, and what its devices may scan and their AI may do. ' +
        'It sits between the settings for all devices and those of a group, a licence or a single device.'),
      parts.writeBlocked(), note,
      h('div', { class: 'kpiwrap' }, h('div', { class: 'kpis n4' },
        ui.tile('Licences of this edition', num(ed.licenses), 'info', '#/licenses?edition=' + ed.id),
        ui.tile('Devices', num(ed.devices), 'teal'),
        ui.tile('Included', inc.on + ' of ' + inc.of, inc.on === inc.of ? 'ok' : 'warn', null, inc.on === inc.of ? 'every capability' : 'capabilities'),
        ui.tile('Own rules', rules ? 'Restricted' : 'None', rules ? 'warn' : 'ok', null, rules ? ed.parts.map((p) => partName[p] || p).join(', ') : 'only the baseline applies'))),
      h('div', { class: 'section' }, h('h2', null, 'Name and size'),
        h('div', { class: 'sectionbox' }, h('div', { class: 'pad form' }, h('div', { class: 'row3' },
          ui.field('Name people see', name, 'On the device, on the website and in this console. Its id in commands stays \u201c' + ed.id + '\u201d.'),
          ui.field('Largest model size', tier, 'A licence can be given its own limit.'),
          ui.field('Devices per licence', devices, 'A licence can be given its own number.'))))),
      h('div', { class: 'section' }, h('h2', null, 'What it includes'),
        h('p', { class: 'help' }, 'Switched off here, a capability is missing on every licence of this edition unless its group, the licence or a device switches it on again.'),
        h('div', { class: 'sectionbox' }, switches.filter((s) => !s.limits).map((s) => s.node)),
        switches.some((s) => s.limits) ? h('div', { class: 'sectionbox gap' }, switches.filter((s) => s.limits).map((s) => s.node)) : null),
      h('div', { class: 'section' }, h('h2', null, 'Rules for this edition'),
        h('p', { class: 'help' }, rules ? 'Now set: ' + rules + '. ' : 'Nothing is set: devices of this edition follow the baseline for all devices. ',
          'Rules set here add to the baseline. Nothing narrower can lift them, so leave an edition that should have full access without rules.')),
      editor.node,
      ready ? h('div', { class: 'savebar' }, h('span', { class: 'grow' }, 'Signed, then published to every device of this edition.'), save) : null);
  }

  draw();
  return root;
}
