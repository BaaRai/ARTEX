// Who something is for: everyone, some groups, or one person. One picker and one way of showing
// it, used by offers, banners, notices and plans. The server decides who is really in an audience
// (acenter/audience.py); this only collects the choice.
import { h, clear } from './dom.js';
import * as ui from './ui.js';
import { shortId } from './format.js';

// An audience as a table cell or a line of text shows it. `a` is what the server sends with a
// row: {kind, text, group_refs?, user?, license_ref?, device_ref?}.
export function audienceCell(a) {
  if (!a || a.kind === 'all') return h('span', null, 'Everyone');
  if (a.kind === 'groups') {
    const refs = a.group_refs || [];
    return h('span', { class: 'audcell' }, refs.length ? refs.map((g) => (g.known === false
      ? ui.chip('A removed group', 'red')
      : (g.automatic ? ui.chip(g.name, 'blue') : h('a', { class: 'chip', href: '#/audiences/' + g.id }, g.name)))) : ui.chip('Nobody', 'red'));
  }
  const lines = [];
  if (a.user) lines.push(h('a', { href: '#/users/' + a.user.id }, a.user.name || 'A person'));
  if (a.license_ref) lines.push(a.license_ref.known ? h('a', { href: '#/licenses/' + a.license_ref.hash }, 'Licence ' + (a.license_ref.label || shortId(a.license_ref.hash))) : h('span', null, 'Licence ' + shortId(a.license_ref.hash)));
  if (a.device_ref) lines.push(a.device_ref.hash ? h('a', { href: '#/devices/' + a.device_ref.hash + '/' + a.device_ref.machine }, a.device_ref.name || 'Device ' + a.device_ref.machine.slice(0, 8)) : h('span', { title: a.device_ref.machine }, 'Device ' + a.device_ref.machine.slice(0, 8)));
  return h('span', null, h('span', { class: 'primary' }, 'One person'), lines.map((l) => h('span', { class: 'sub' }, l)));
}

// The picker. choices: {groups, people, licences} from the server. value: an audience
// ({kind, groups?, user_id?, license?, device?}) or nothing. opts.all === false leaves "Everyone"
// out (a price of their own is never for everyone); opts.allLabel renames it.
export function audiencePicker(choices, value, opts = {}) {
  const lists = choices || { groups: [], people: [], licences: [] };
  const start = value && value.kind ? value : { kind: opts.all === false ? 'groups' : 'all' };
  const kinds = [];
  if (opts.all !== false) kinds.push({ value: 'all', label: opts.allLabel || 'Everyone' });
  kinds.push({ value: 'groups', label: 'Some groups' }, { value: 'person', label: 'One person only' });
  const kind = h('select', null, kinds.map((k) => h('option', { value: k.value, selected: k.value === start.kind }, k.label)));

  const chosen = new Set(start.kind === 'groups' ? start.groups || [] : []);
  const box = (g) => {
    const input = h('input', { type: 'checkbox', value: g.id, checked: chosen.has(g.id) });
    input.addEventListener('change', () => { if (input.checked) chosen.add(g.id); else chosen.delete(g.id); });
    return h('label', { class: 'check' }, input, h('span', { class: 't' }, g.name));
  };
  const named = lists.groups.filter((g) => !g.automatic);
  const automatic = lists.groups.filter((g) => g.automatic);
  const groupBox = h('div', { class: 'audgroups', role: 'group', 'aria-label': 'Groups' },
    h('div', { class: 'caps' }, 'Your groups'),
    named.length ? named.map(box) : h('p', { class: 'help' }, 'No group yet. ', h('a', { href: '#/audiences' }, 'Make one under Audiences.')),
    h('div', { class: 'caps' }, 'Worked out by the console'),
    automatic.map(box));

  const person = h('select', null, [h('option', { value: '' }, 'Not chosen')].concat(lists.people.map((u) => h('option', { value: u.id, selected: start.user_id === u.id }, u.name + (u.email ? ' (' + u.email + ')' : '')))));
  const licence = h('select', null, [h('option', { value: '' }, 'Not chosen')].concat(lists.licences.map((l) => h('option', { value: l.hash, selected: start.license === l.hash }, (l.label || shortId(l.hash)) + ', ' + l.edition_label + (l.user ? ', ' + l.user : '')))));
  const device = h('input', { type: 'text', maxlength: 24, placeholder: '24 characters', spellcheck: 'false', autocomplete: 'off' });
  device.value = start.kind === 'person' ? start.device || '' : '';
  const personBox = h('div', { class: 'audperson' },
    h('p', { class: 'help' }, 'Choose at least one: the person, their licence, or their computer. Only they get it.'),
    ui.field('Person', person), ui.field('Licence', licence),
    ui.field('Device id', device, 'For a computer that has no licence yet: the 24 characters of its device id.'));
  const groupsWrap = h('div', null, h('p', { class: 'help' }, 'Everybody who is in at least one of the ticked groups gets it.'), groupBox);
  const error = h('div', { class: 'error', hidden: true });
  const node = h('div', { class: 'audpicker' }, ui.field(opts.label || 'Who is it for', kind), groupsWrap, personBox, error);
  const show = () => { groupsWrap.hidden = kind.value !== 'groups'; personBox.hidden = kind.value !== 'person'; error.hidden = true; if (opts.onKind) opts.onKind(kind.value); };
  kind.addEventListener('change', show);
  show();

  return {
    node,
    kind: () => kind.value,
    // The audience as the server takes it.
    get() {
      if (kind.value === 'groups') return { kind: 'groups', groups: [...chosen] };
      if (kind.value === 'person') return { kind: 'person', user_id: person.value, license: licence.value, device: device.value.trim().toLowerCase() };
      return { kind: 'all' };
    },
    // What is still missing, in words, or '' when the choice is complete.
    problem() {
      const a = this.get();
      if (a.kind === 'groups' && !a.groups.length) return 'Tick at least one group.';
      if (a.kind === 'person' && !a.user_id && !a.license && !a.device) return 'Say who it is for: a person, a licence or a device id.';
      if (a.kind === 'person' && a.device && !/^[0-9a-f]{24}$/.test(a.device)) return 'A device id is 24 characters: the digits 0 to 9 and the letters a to f.';
      return '';
    },
    fail(message) { clear(error, message); error.hidden = false; node.scrollIntoView({ block: 'nearest' }); return false; },
  };
}

// Which server refusals are about the audience (the picker shows them).
export const AUDIENCE_CODES = ['bad_scope', 'bad_group', 'bad_target'];
