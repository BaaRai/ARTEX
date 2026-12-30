// Guardrails on the page: the editor for one layer (every device, an edition, a group, a licence,
// a device)
// and the read-only "result" for a licence or a device with the layer each setting comes from.
import { h, icon, clear } from './dom.js';
import * as ui from './ui.js';

const copy = (value) => JSON.parse(JSON.stringify(value || {}));

function sourceChips(names, labels) {
  const list = Array.isArray(names) ? names : (names ? [names] : []);
  return list.map((name) => h('span', { class: 'chip src' + (name === 'device' ? ' blue' : '') }, labels[name] || name));
}

function line(title, about, control) {
  return h('div', { class: 'line' }, h('div', { class: 'grow' }, h('div', { class: 't' }, title), about ? h('small', null, about) : null), control);
}

function selectOf(options, value, onchange, disabled, label) {
  const sel = h('select', { disabled: !!disabled, 'aria-label': label }, options.map((o) => h('option', { value: o.value, selected: o.value === value }, o.label)));
  sel.addEventListener('change', () => onchange(sel.value));
  sel.style.width = 'auto';
  sel.style.minWidth = '230px';
  return sel;
}

// A list of targets with an "add" box. Several can be pasted at once (commas, spaces, new lines).
function targetList(kind, items, onchange, disabled) {
  const box = h('div');
  const input = h('input', { type: 'text', placeholder: kind === 'allow' ? 'client.example, 203.0.113.0/24' : '*.gov, internal.example', spellcheck: 'false',
    'aria-label': kind === 'allow' ? 'Add permitted targets' : 'Add blocked targets', disabled: !!disabled });
  const addNow = () => {
    const parts = input.value.split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean);
    if (!parts.length) return;
    for (const p of parts) if (!items.includes(p)) items.push(p);
    input.value = '';
    draw(); onchange();
  };
  input.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); addNow(); } });
  const list = h('div', { class: 'taglist' });
  const draw = () => clear(list, items.length ? items.map((item, i) => h('span', { class: 'tag ' + kind }, item,
    disabled ? null : h('button', { type: 'button', 'aria-label': 'Remove ' + item, onclick: () => { items.splice(i, 1); draw(); onchange(); } }, icon('close', 12))))
    : h('span', { class: 'faint' }, 'None at this level'));
  draw();
  box.append(list, disabled ? '' : h('div', { class: 'addrow' }, input, ui.btn('Add', { sm: true, onclick: addNow })));
  box.style.display = 'grid';
  box.style.gap = '8px';
  box.style.marginTop = '8px';
  return box;
}

// A list of numeric user ids (uids) with an "add" box, for the red-team per-account grant.
function uidList(uids, onchange, disabled) {
  const box = h('div');
  const input = h('input', { type: 'text', placeholder: '1000', inputmode: 'numeric', spellcheck: 'false',
    'aria-label': 'Add a user id (uid)', disabled: !!disabled });
  const err = h('small', { class: 'bad' });
  const addNow = () => {
    clear(err);
    const parts = input.value.split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean);
    for (const u of parts) if (!/^[0-9]{1,10}$/.test(u)) { err.textContent = 'A user id is a number, for example 1000.'; return; }
    for (const u of parts) if (!uids.includes(u)) uids.push(u);
    input.value = '';
    draw(); onchange();
  };
  input.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); addNow(); } });
  const list = h('div', { class: 'taglist' });
  const draw = () => clear(list, uids.length ? uids.map((u, i) => h('span', { class: 'tag' }, 'uid ' + u,
    disabled ? null : h('button', { type: 'button', 'aria-label': 'Remove uid ' + u, onclick: () => { uids.splice(i, 1); draw(); onchange(); } }, icon('close', 12))))
    : h('span', { class: 'faint' }, 'No account at this level'));
  draw();
  box.append(list, disabled ? '' : h('div', { class: 'addrow' }, input, ui.btn('Add', { sm: true, onclick: addNow })), err);
  box.style.display = 'grid';
  box.style.gap = '8px';
  box.style.marginTop = '8px';
  return box;
}

export function layerEditor(catalog, initial, opts = {}) {
  const parts = opts.parts || ['policy', 'guardrails', 'features', 'config', 'redteam'];
  const ro = !!opts.readOnly;
  // Red team loosens, so it is editable only by a super administrator; everyone else sees it read-only.
  const rtRo = ro || opts.canRedteam === false;
  const layer = copy(initial);
  for (const part of ['policy', 'guardrails', 'features', 'config']) layer[part] = layer[part] || {};
  layer.redteam = layer.redteam || {};
  const g = layer.guardrails;
  g.tools = g.tools || {}; g.limits = g.limits || {}; g.locks = g.locks || {};
  const p = layer.policy;
  p.allow = p.allow || []; p.block = p.block || [];
  const rt = layer.redteam;
  rt.users = rt.users || {};
  const rtUsers = Object.keys(rt.users).filter((u) => rt.users[u] === true);
  const first = JSON.stringify(clean());
  const node = h('div');
  const changed = () => { if (opts.onChange) opts.onChange(JSON.stringify(clean()) !== first); };

  function clean() {
    const out = {};
    const pol = {};
    if (p.mode) pol.mode = p.mode;
    if (p.allow.length) pol.allow = p.allow.slice();
    if (p.block.length) pol.block = p.block.slice();
    if (p.enforcement) pol.enforcement = p.enforcement;
    if (p.allow_private === false) pol.allow_private = false;
    if (p.report_violations === true) pol.report_violations = true;
    if (p.note) pol.note = p.note;
    if (Object.keys(pol).length) out.policy = pol;
    const gr = {};
    const tools = Object.fromEntries(Object.entries(g.tools).filter(([, v]) => v === 'ask' || v === 'deny'));
    const limits = Object.fromEntries(Object.entries(g.limits).filter(([, v]) => Number.isInteger(v)));
    const locks = Object.fromEntries(Object.entries(g.locks).filter(([, v]) => v === true));
    if (Object.keys(tools).length) gr.tools = tools;
    if (Object.keys(limits).length) gr.limits = limits;
    if (Object.keys(locks).length) gr.locks = locks;
    if (g.note && Object.keys(gr).length) gr.note = g.note;
    if (Object.keys(gr).length) out.guardrails = gr;
    const feats = Object.fromEntries(Object.entries(layer.features).filter(([, v]) => typeof v === 'boolean'));
    if (Object.keys(feats).length) out.features = feats;
    const conf = {};
    if (layer.config.update_channel) conf.update_channel = layer.config.update_channel;
    if (layer.config.diagnostics) conf.diagnostics = layer.config.diagnostics;
    if (Object.keys(conf).length) out.config = conf;
    const rteam = {};
    if (rt.unrestricted === true) rteam.unrestricted = true;
    const us = {};
    for (const u of rtUsers) us[u] = true;
    if (Object.keys(us).length) rteam.users = us;
    if (Object.keys(rteam).length) { if (rt.ref) rteam.ref = rt.ref; out.redteam = rteam; }
    return out;
  }

  if (parts.includes('policy')) {
    const note = h('input', { type: 'text', maxlength: 500, disabled: ro, 'aria-label': 'Note shown to the user', placeholder: 'For example: scan only the site named in your authorisation letter' });
    note.value = p.note || '';
    note.addEventListener('input', () => { p.note = note.value.trim(); changed(); });
    const report = ui.switchBox(p.report_violations === true, null, (on) => { p.report_violations = on; changed(); }, ro, 'Report refused attempts');
    node.appendChild(h('div', { class: 'section' },
      h('h2', null, 'Scan targets'),
      h('p', { class: 'help' }, 'Which domains and addresses the security tools may be aimed at. Every level adds to the wider ones: a block and the strictest mode always win, and a narrower level can add permitted targets but never lift a block.'),
      h('div', { class: 'sectionbox' },
        line('Mode', 'Open: anything. Block list: anything except the blocked targets. Allow list: only the permitted targets.',
          selectOf([{ value: '', label: 'Not set at this level' }].concat(catalog.policy_modes.map((m) => ({ value: m.id, label: m.label }))), p.mode || '',
            (v) => { p.mode = v; changed(); }, ro, 'Scan mode')),
        h('div', { class: 'line' }, h('div', { class: 'grow' }, h('div', { class: 't' }, 'Permitted targets'),
          h('small', null, 'example.com covers its subdomains; *.example.com only the subdomains; =host.example.com that host only; also addresses, ranges and networks.'),
          targetList('allow', p.allow, changed, ro))),
        h('div', { class: 'line' }, h('div', { class: 'grow' }, h('div', { class: 't' }, 'Blocked targets'),
          h('small', null, 'A blocked target is refused whatever any other level permits.'),
          targetList('block', p.block, changed, ro))),
        line('How deep it is enforced', 'From the AI assistant only, to the tools typed by hand, to the machine\u2019s firewall.',
          selectOf([{ value: '', label: 'Not set at this level' }].concat(catalog.enforcements.map((e) => ({ value: e.id, label: e.label }))), p.enforcement || '',
            (v) => { p.enforcement = v; changed(); }, ro, 'Enforcement')),
        line('Private lab addresses', 'In allow-list mode the user\u2019s own lab network (10.x, 192.168.x, .local) stays reachable unless this is switched off.',
          selectOf([{ value: '', label: 'Allowed (default)' }, { value: 'no', label: 'Not allowed' }], p.allow_private === false ? 'no' : '',
            (v) => { p.allow_private = v === 'no' ? false : undefined; changed(); }, ro, 'Private lab addresses')),
        line('Report refused attempts', 'The device sends the tool, the target and the rule of every refused attempt.', report.node),
        h('div', { class: 'line' }, h('div', { class: 'grow' }, h('div', { class: 't' }, 'Note shown to the user'), note)))));
  }

  if (parts.includes('guardrails')) {
    const families = [];
    for (const tool of catalog.tools) {
      let family = families.find((f) => f.name === tool.family);
      if (!family) { family = { name: tool.family, tools: [] }; families.push(family); }
      family.tools.push(tool);
    }
    const toolBox = h('div', { class: 'sectionbox' });
    for (const family of families) {
      toolBox.appendChild(h('div', { class: 'family' }, family.name));
      for (const tool of family.tools) {
        const seg = ui.segmented([{ id: '', label: 'No restriction', cls: 'none' }, { id: 'ask', label: 'Ask first', cls: 'ask' }, { id: 'deny', label: 'Block', cls: 'deny' }],
          g.tools[tool.id] || '', (v) => { if (v) g.tools[tool.id] = v; else delete g.tools[tool.id]; changed(); }, ro, tool.label);
        toolBox.appendChild(line(tool.label, tool.id, seg.node));
      }
    }
    const limitBox = h('div', { class: 'sectionbox' });
    for (const limit of catalog.limits) {
      const input = h('input', { type: 'number', min: limit.min, max: limit.max, placeholder: 'No limit', disabled: ro, 'aria-label': limit.label });
      input.style.width = '130px';
      input.value = Number.isInteger(g.limits[limit.id]) ? g.limits[limit.id] : '';
      input.addEventListener('input', () => {
        const n = input.value.trim() === '' ? null : Number(input.value);
        if (n === null) delete g.limits[limit.id]; else g.limits[limit.id] = n;
        changed();
      });
      limitBox.appendChild(line(limit.label, limit.about + ' From ' + limit.min + ' to ' + limit.max + '.', input));
    }
    const lockBox = h('div', { class: 'sectionbox' });
    for (const lock of catalog.locks) {
      const sw = ui.switchBox(g.locks[lock.id] === true, null, (on) => { if (on) g.locks[lock.id] = true; else delete g.locks[lock.id]; changed(); }, ro, lock.label);
      lockBox.appendChild(line(lock.label, lock.about, sw.node));
    }
    const note = h('input', { type: 'text', maxlength: catalog.note_max, disabled: ro, 'aria-label': 'Note shown with a refusal', placeholder: 'For example: exam machine, ask your instructor' });
    note.value = g.note || '';
    note.addEventListener('input', () => { g.note = note.value.trim(); changed(); });
    lockBox.appendChild(h('div', { class: 'line' }, h('div', { class: 'grow' }, h('div', { class: 't' }, 'Note shown with a refusal'), note)));
    node.appendChild(h('div', { class: 'section' },
      h('h2', null, 'AI assistant rules'),
      h('p', { class: 'help' }, 'What the AI may do on the device. These are a ceiling over the user\u2019s own settings: the strictest rule of all levels applies, and nothing on the device can loosen it. \u201cAsk first\u201d means a person at the device confirms every run.'),
      toolBox,
      h('h2', { class: 'section' }, 'Limits'), limitBox,
      h('h2', { class: 'section' }, 'Protections the user cannot switch off'), lockBox));
  }

  if (parts.includes('features')) {
    const box = h('div', { class: 'sectionbox' });
    for (const feature of catalog.features) {
      const current = typeof layer.features[feature.id] === 'boolean' ? (layer.features[feature.id] ? 'on' : 'off') : '';
      box.appendChild(line(feature.label, feature.about,
        selectOf([{ value: '', label: 'Not set (inherit)' }, { value: 'on', label: 'On' }, { value: 'off', label: 'Off' }], current,
          (v) => { if (v === '') delete layer.features[feature.id]; else layer.features[feature.id] = v === 'on'; changed(); }, ro, feature.label)));
    }
    node.appendChild(h('div', { class: 'section' }, h('h2', null, 'Capabilities'),
      h('p', { class: 'help' }, 'Switched on or off for this level. For capabilities the most specific level that sets one wins: a device over its licence, a licence over its group, a group over the edition.'), box));
  }

  if (parts.includes('config')) {
    const channel = h('input', { type: 'text', placeholder: 'Inherit', disabled: ro, 'aria-label': 'Update channel', spellcheck: 'false' });
    channel.style.width = '230px';
    channel.value = layer.config.update_channel || '';
    channel.addEventListener('input', () => { layer.config.update_channel = channel.value.trim(); changed(); });
    node.appendChild(h('div', { class: 'section' }, h('h2', null, 'Configuration'),
      h('div', { class: 'sectionbox' },
        line('Update channel', 'For example stable or beta. Empty inherits.', channel),
        line('Diagnostics', 'When set here the user cannot change it on the device.',
          selectOf([{ value: '', label: 'Not set (inherit)' }].concat(catalog.diagnostics.map((d) => ({ value: d.id, label: d.label }))), layer.config.diagnostics || '',
            (v) => { layer.config.diagnostics = v; changed(); }, ro, 'Diagnostics')))));
  }

  if (parts.includes('redteam') && catalog.redteam) {
    const rc = catalog.redteam;
    const deviceSwitch = ui.switchBox(rt.unrestricted === true, null, (on) => { rt.unrestricted = on ? true : undefined; changed(); }, rtRo, 'Whole device unrestricted');
    const ref = h('input', { type: 'text', maxlength: rc.ref_max || 200, disabled: rtRo, spellcheck: 'false',
      'aria-label': rc.ref_label, placeholder: 'For example: engagement SOW-2026-114, authorized by client' });
    ref.value = rt.ref || '';
    ref.addEventListener('input', () => { rt.ref = ref.value.trim(); changed(); });
    const who = (rt.set_by || rt.set_at)
      ? h('small', { class: 'muted' }, 'Last set' + (rt.set_by ? ' by ' + rt.set_by : '') + (rt.set_at ? ' on ' + rt.set_at : '') + '.')
      : null;
    const box = h('div', { class: 'sectionbox' },
      line('This whole device', 'Every account on this machine runs the AI\u2019s tools unattended.', deviceSwitch.node),
      h('div', { class: 'line' }, h('div', { class: 'grow' }, h('div', { class: 't' }, 'Specific accounts (by user id)'),
        h('small', null, 'Only these accounts on the device run unattended. Use this instead of the whole-device switch to flag one operator.'),
        uidList(rtUsers, changed, rtRo))),
      h('div', { class: 'line' }, h('div', { class: 'grow' }, h('div', { class: 't' }, rc.ref_label),
        h('small', null, 'Recorded with the grant and shown in the audit log, so there is a record of what this was authorized for.'), ref)),
      who);
    node.appendChild(h('div', { class: 'section' },
      h('h2', null, rc.label),
      h('p', { class: 'help' }, rc.about),
      rtRo && opts.canRedteam === false ? ui.banner('warn', 'Only a super administrator can change red-team mode. You can see it here but not edit it.') : null,
      box));
  }
  return { node, value: clean, isEmpty: () => !Object.keys(clean()).length };
}

export function layerSummary(layer) {
  const bits = [];
  if (!layer) return bits;
  const p = layer.policy || {};
  if (p.mode) bits.push('scan mode ' + p.mode);
  if ((p.allow || []).length) bits.push(p.allow.length + ' permitted');
  if ((p.block || []).length) bits.push(p.block.length + ' blocked');
  const g = layer.guardrails || {};
  const tools = Object.keys(g.tools || {}).length;
  if (tools) bits.push(tools + ' AI tool rule' + (tools === 1 ? '' : 's'));
  if (Object.keys(g.limits || {}).length) bits.push('limits');
  if (Object.keys(g.locks || {}).length) bits.push(Object.keys(g.locks).length + ' lock' + (Object.keys(g.locks).length === 1 ? '' : 's'));
  const feats = Object.keys(layer.features || {}).length;
  if (feats) bits.push(feats + ' capabilit' + (feats === 1 ? 'y' : 'ies'));
  if (Object.keys(layer.config || {}).length) bits.push('configuration');
  const rt = layer.redteam || {};
  const rtUsers = Object.keys(rt.users || {}).length;
  if (rt.unrestricted) bits.push('red team (device)');
  else if (rtUsers) bits.push('red team (' + rtUsers + ' account' + (rtUsers === 1 ? '' : 's') + ')');
  return bits;
}

// The five levels as a strip, with a mark on each that sets something.
export function layerPath(eff, labels, here) {
  const steps = [['global', labels.global, 'Every device'], ['edition', eff.license.edition_label, 'Edition'], ['group', eff.group ? eff.group.name : 'No group', 'Group'],
    ['license', 'Licence', 'Its own settings'], ['device', 'This device', 'Its own settings']];
  const node = h('div', { class: 'layerpath' });
  for (const [id, title, sub] of steps) {
    if (id === 'device' && here !== 'device') continue;
    const set = Object.keys(eff.layers[id] || {}).length > 0;
    node.appendChild(h('div', { class: 'step' + (id === here ? ' here' : '') + (set ? ' set' : '') },
      h('b', null, title), h('small', null, set ? layerSummary(eff.layers[id]).join(', ') : (id === 'group' && !eff.group ? 'Not in a group' : sub + ': nothing set'))));
  }
  return node;
}

export function effectiveView(eff, catalog, here) {
  // A setting that comes from the edition says which edition that is.
  const L = { ...catalog.layer_labels, edition: eff.license.edition_label || catalog.layer_labels.edition };
  const toolLabel = Object.fromEntries(catalog.tools.map((t) => [t.id, t.label]));
  const modeLabel = Object.fromEntries(catalog.policy_modes.map((m) => [m.id, m.label]));
  const enfLabel = Object.fromEntries(catalog.enforcements.map((m) => [m.id, m.label]));
  const pol = eff.policy;
  const pf = eff.policy_from;
  const node = h('div');

  const targets = (kind) => {
    const rules = pol[kind];
    if (!rules.length) return h('span', { class: 'faint' }, 'None');
    return h('div', { class: 'rowlist' }, rules.map((rule) => h('div', { class: 'item' }, h('span', { class: 'tag ' + kind }, rule), h('span', { class: 'grow' }), sourceChips(pf[kind][rule], L))));
  };
  node.appendChild(h('div', { class: 'section' }, h('h2', null, 'Scan targets in force'),
    h('div', { class: 'sectionbox' }, h('div', { class: 'pad' }, ui.kv([
      ['Mode', h('span', null, ui.chip(modeLabel[pol.mode] || pol.mode, pol.mode === 'open' ? '' : (pol.mode === 'allowlist' ? 'amber' : 'blue')), ' ', sourceChips(pf.mode, L))],
      ['Permitted targets', targets('allow')],
      ['Blocked targets', targets('block')],
      ['Enforced by', h('span', null, enfLabel[pol.enforcement] || pol.enforcement, ' ', sourceChips(pf.enforcement, L))],
      ['Private lab addresses', pol.allow_private ? 'Allowed' : h('span', null, 'Not allowed ', sourceChips(pf.allow_private, L))],
      ['Refused attempts', pol.report_violations ? h('span', null, 'Reported to you ', sourceChips(pf.report_violations, L)) : 'Not reported'],
      pol.note ? ['Note to the user', h('span', null, pol.note, ' ', sourceChips(pf.note, L))] : ['Note to the user', ''],
    ])))));

  const gr = eff.guardrails;
  const gf = eff.guardrails_from;
  const toolRows = Object.entries(gr.tools);
  const rest = [];
  for (const [name, value] of Object.entries(gr.limits)) {
    const info = catalog.limits.find((x) => x.id === name);
    rest.push([info ? info.label : name, h('span', null, 'At most ' + value + ' ', sourceChips(gf.limits[name], L))]);
  }
  for (const name of Object.keys(gr.locks)) {
    const info = catalog.locks.find((x) => x.id === name);
    rest.push([info ? info.label : name, h('span', null, ui.status('ok', 'Locked on'), ' ', sourceChips(gf.locks[name], L))]);
  }
  if (gr.note) rest.push(['Note with a refusal', h('span', null, gr.note, ' ', sourceChips(gf.note, L))]);
  node.appendChild(h('div', { class: 'section' }, h('h2', null, 'AI assistant rules in force'),
    h('div', { class: 'sectionbox' }, h('div', { class: 'pad' },
      !gr.active ? h('span', { class: 'muted' }, 'No restrictions from you. The user\u2019s own guardrail settings on the device apply.')
        : h('div', null,
          toolRows.length ? h('div', { class: 'rowlist' }, toolRows.map(([tool, mode]) => h('div', { class: 'item' },
            h('div', { class: 'grow' }, h('div', { class: 't' }, toolLabel[tool] || tool), h('small', { class: 'mono' }, tool)),
            ui.chip(mode === 'deny' ? 'Blocked' : 'Ask first', mode === 'deny' ? 'red' : 'amber'), sourceChips(gf.tools[tool], L)))) : null,
          rest.length ? h('div', { class: toolRows.length ? 'section' : null }, ui.kv(rest)) : null)))));

  const rt = eff.redteam || {};
  const rtf = eff.redteam_from || { unrestricted: [], users: {} };
  const rtUsers = Object.keys(rt.users || {});
  if (rt.unrestricted || rtUsers.length) {
    const rows = [];
    if (rt.unrestricted) rows.push(['Whole device', h('span', null, ui.chip('Unrestricted', 'red'), ' ', sourceChips(rtf.unrestricted, L))]);
    if (rtUsers.length) rows.push(['Accounts', h('div', { class: 'rowlist' }, rtUsers.map((u) => h('div', { class: 'item' },
      h('span', { class: 'tag' }, 'uid ' + u), h('span', { class: 'grow' }), ui.chip('Unrestricted', 'red'), sourceChips((rtf.users || {})[u], L))))]);
    if (rt.ref) rows.push(['Authorization', rt.ref]);
    if (rt.set_by || rt.set_at) rows.push(['Set by', (rt.set_by || '') + (rt.set_at ? ' on ' + rt.set_at : '')]);
    node.appendChild(h('div', { class: 'section' }, h('h2', null, 'Red team / unrestricted in force'),
      h('div', { class: 'sectionbox' }, h('div', { class: 'pad' },
        h('p', { class: 'help' }, 'The AI runs its tools unattended on any target for this identity \u2014 the per-step confirmations and target-scope limits are lifted, like a bypass permission mode. The audit log stays on; every action is still recorded on the device.'),
        ui.kv(rows)))));
  }

  const feats = catalog.features.filter((f) => f.id in eff.features);
  node.appendChild(h('div', { class: 'section' }, h('h2', null, 'Capabilities in force'),
    h('div', { class: 'sectionbox' }, feats.map((f) => h('div', { class: 'line' },
      h('div', { class: 'grow' }, h('div', { class: 't' }, f.label), h('small', null, f.about)),
      eff.features[f.id] ? ui.status('ok', 'On') : ui.status('off', 'Off'), sourceChips(eff.features_from[f.id], L))))));

  node.appendChild(h('div', { class: 'section' }, h('h2', null, 'Configuration in force'),
    h('div', { class: 'sectionbox' }, h('div', { class: 'pad' }, ui.kv([
      ['Edition', h('a', { href: '#/guardrails/editions/' + eff.license.edition }, eff.license.edition_label)],
      ['Largest model size', h('span', null, String(eff.license.max_tier || '').toUpperCase(), ' ', sourceChips(eff.license.max_tier_from, L))],
      ['Update channel', h('span', null, eff.config.update_channel, ' ', sourceChips(eff.config_from.update_channel, L))],
      ['Diagnostics', h('span', null, eff.config.diagnostics, ' ', sourceChips(eff.config_from.diagnostics, L))],
    ])))));
  return node;
}
