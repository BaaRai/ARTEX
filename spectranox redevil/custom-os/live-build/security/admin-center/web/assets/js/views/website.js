// Website: the door through which the product's website registers people and shows them their
// licence key (acenter/site.py). Who proves the person (Google's signed Firebase sign-in, or the
// website itself), what must be verified, what they get (the Free Edition licence), and the keys
// the website's server signs with.
import { h, icon, clear } from '../lib/dom.js';
import * as api from '../lib/api.js';
import * as ui from '../lib/ui.js';
import { dateTime, ago, num, plural } from '../lib/format.js';
import * as C from '../lib/charts.js';

// Who proves that a request is about this person. The choice moves trust: with "website" the
// website's key stands for every person.
const IDENTITY = [
  { value: 'firebase', title: 'Firebase sign-in, checked here',
    about: 'People sign in on the website with Firebase (phone by SMS, or Google). This server checks Google\u2019s signature on every sign-in itself, so a leaked website key alone cannot act for anybody.' },
  { value: 'website', title: 'The website\u2019s own sign-in',
    about: 'The website verifies the phone number itself, for example with a WhatsApp code, and vouches for the person in each signed request. Then the website\u2019s key stands for every person: limit it to the website server\u2019s address.' },
];

const SIGNUP = [
  { value: 'auto', label: 'Follow the website: ask only while it is not connected' },
  { value: 'ask', label: 'Always ask for an account on the device' },
  { value: 'off', label: 'Never ask on the device' },
];

export async function page(ctx) {
  let data = await api.get('/api/settings/site');
  const root = h('div', { class: 'page' });
  const body = h('div');
  // One graph for the whole visit: the page's sections are drawn again after each change, the
  // graph keeps its period and what it loaded.
  const graph = h('div', { class: 'section' }, C.graphCard({ key: 'free', title: 'Free licences per day', figure: 'free',
    what: ['Free Edition licence claimed', 'Free Edition licences claimed'], unit: ['licence', 'licences'],
    empty: 'No Free Edition licence was claimed in this period', compact: true, rising: 'good' }).node);
  const reload = async () => { data = await api.get('/api/settings/site'); draw(); };
  const run = async (fn, done) => {
    try { const r = await fn(); if (r && r.settings) data = r; if (done) ui.toast(done); draw(); return r; } catch (err) { if (err.code !== 'cancelled') ui.fail(err); return null; }
  };

  function state() {
    const s = data.settings;
    const local = /^http:\/\/(127\.|localhost|\[::1\])/.test(s.keys_url || '');
    const tiles = h('div', { class: 'kpiwrap' }, h('div', { class: 'kpis n4' },
      ui.tile('Accounts made on the website', num(data.figures.accounts), 'info', '#/users?source=website'),
      ui.tile('Free licences, last 24 hours', num(data.figures.free_last_day), data.figures.free_last_day >= s.free.daily_cap ? 'bad' : 'ok', null, 'of ' + num(s.free.daily_cap) + ' allowed in 24 hours'),
      ui.tile('Free licences in total', num(data.figures.free_total), 'teal'),
      ui.tile('Keys of the website', num(data.keys.filter((k) => k.enabled).length), data.keys.some((k) => k.enabled) ? 'violet' : 'warn', null, plural(data.keys.length, 'key') + ' made')));
    const notes = [];
    const vouches = s.identity === 'website';
    const open = data.keys.filter((k) => k.enabled && !k.allow_ips.length);
    if (!s.enabled) {
      notes.push(ui.banner('info', h('b', null, 'The website connection is closed. '), 'Nobody can register through the website until you choose who proves the person' + (vouches ? '' : ', enter the Firebase project') + ', create a key for the website\u2019s server and switch it on.'));
    } else if (!data.keys.some((k) => k.enabled)) {
      notes.push(ui.banner('warn', h('b', null, 'Open, but no key is switched on. '), 'The website\u2019s server cannot sign its requests until it has a key from the list below.'));
    } else if (vouches) {
      notes.push(ui.banner('ok', h('b', null, 'The website connection is open. '), 'The website vouches for each person with its own sign-in.'));
    } else {
      notes.push(ui.banner('ok', h('b', null, 'The website connection is open. '), 'Sign-ins of the Firebase project ', h('span', { class: 'mono' }, s.project_id), ' are accepted.'));
    }
    if (vouches && open.length) notes.push(ui.banner('warn', h('b', null, open.length === 1 ? 'The key \u201c' + open[0].name + '\u201d works from any address. ' : plural(open.length, 'key') + ' work from any address. '),
      'With the website vouching for people, whoever holds a key can act for any account. Limit each key to the website server\u2019s address (Addresses, below).'));
    if (local && !vouches) notes.push(ui.banner('info', h('b', null, 'Trial. '), 'Sign-ins are checked against a stand-in on this PC, not against Google.'));
    if (s.enabled && !data.can_issue && s.free.enabled) notes.push(ui.banner('warn', h('b', null, 'Licences cannot be issued from this server at the moment, '), 'so the Free Edition licence is not given out.'));
    if (data.google_keys.problem && !vouches) notes.push(ui.banner('bad', h('b', null, 'Google\u2019s public keys could not be fetched. '), data.google_keys.problem, ' Until they can, nobody\u2019s sign-in can be checked.'));
    return h('div', null, notes, tiles);
  }

  function rules() {
    const s = data.settings;
    let identity = s.identity || 'firebase';
    const f = ui.form([
      { name: 'enabled', type: 'toggle', label: 'Website connection', value: s.enabled, text: 'Open: the website may register people and show them their licences' },
      [{ name: 'key_window_min', label: 'A licence key may be shown for', type: 'number', value: s.key_window_min, min: 5, max: 1440,
        hint: 'Minutes after signing in. Later the person is asked to sign in again before a key is shown.' },
      { name: 'require_phone', type: 'toggle', label: 'Phone number', value: s.require_phone, text: 'A verified phone number is required' }],
      { name: 'require_email', type: 'toggle', label: 'E-mail address', value: s.require_email, text: 'A verified e-mail address is required too' },
    ]);
    const google = ui.form([
      [{ name: 'project_id', label: 'Firebase project ID', value: s.project_id, placeholder: 'spectranox-os', plain: true,
        hint: 'As the Firebase console shows it under Project settings. Sign-ins of any other project are refused.' },
      { name: 'keys_url', label: 'Address of Google\u2019s public keys', value: s.keys_url, optional: true, plain: true, placeholder: data.default_keys_url,
        hint: 'Leave empty: Google\u2019s own address is used.' }],
    ]);
    const googleBox = h('div', { class: 'section' }, h('h3', { class: 'sub-h' }, 'Firebase'), google.node);
    const checkKeys = ui.btn('Check Google\u2019s keys', { icon: 'refresh', onclick: async () => {
      const r = await run(() => api.post('/api/settings/site/check'));
      if (!r) return;
      if (r.ok) ui.toast(plural(r.state.keys, 'key') + ' fetched'); else ui.toast('Not fetched: ' + (r.problem || 'no answer'), 'bad');
      await reload();
    } });
    const help = h('p', { class: 'help' });
    const show = () => {
      googleBox.hidden = identity !== 'firebase';
      checkKeys.hidden = identity !== 'firebase';
      clear(help, identity === 'firebase'
        ? 'Every request about a person carries their Firebase sign-in, and this server checks Google\u2019s signature on it itself.'
        : 'Every request about a person says who they are: the website\u2019s own account id, the phone number it verified and when, the e-mail address and the last sign-in. This server believes the website\u2019s signed request.');
    };
    const choice = h('fieldset', { class: 'choices' }, h('legend', { class: 'label' }, 'Who proves the person'),
      IDENTITY.map((o) => {
        const input = h('input', { type: 'radio', name: 'site-identity', value: o.value, checked: o.value === identity });
        input.addEventListener('change', () => { if (input.checked) { identity = o.value; show(); } });
        return h('label', { class: 'check choice' }, input, h('span', { class: 't' }, o.title, h('small', null, o.about)));
      }));
    show();
    const free = ui.form([
      { name: 'enabled', type: 'toggle', label: 'Free Edition licence', value: s.free.enabled, text: 'Give one to every person who registers, once per verified phone number' },
      [{ name: 'edition', label: 'Which edition is the free one', type: 'select', value: s.free.edition, options: data.editions.map((e) => ({ value: e.id, label: e.label })) },
        { name: 'credits', label: 'Starting credits', type: 'number', value: s.free.credits, min: 0, max: 1000000 },
        { name: 'daily_cap', label: 'At most this many in 24 hours', type: 'number', value: s.free.daily_cap, min: 1, max: 100000, hint: 'A brake against registrations in bulk.' }],
    ]);
    const device = ui.form([
      { name: 'device_signup', label: 'Account page on the device, after the licence was entered', type: 'select', value: s.device_signup, options: SIGNUP,
        hint: 'Right now a device ' + (data.device_signup_now ? 'asks its user to create an account.' : 'does not ask: accounts are made on the website.') },
      { name: 'recovery', type: 'toggle', label: 'Forgotten system password', value: s.recovery, text: 'The account page on the website may give a one-time recovery code' },
    ]);
    const save = ui.btn('Save', { primary: true, onclick: async () => {
      for (const part of [f, free, device]) part.clearErrors();
      google.clearErrors();
      const a = f.get();
      const b = free.get();
      const c = device.get();
      if (a.key_window_min === null || b.credits === null || b.daily_cap === null) { ui.toast('Fill in the numbers first.', 'bad'); return; }
      const ids = identity === 'firebase' ? google.get() : {};
      await run(() => api.put('/api/settings/site', { ...a, ...ids, ...c, identity, free: b }), 'Saved');
    } });
    return h('div', null,
      h('div', { class: 'section' }, h('h2', null, 'Who may come in'), help,
        h('div', { class: 'sectionbox' }, h('div', { class: 'pad form' }, choice, googleBox, f.node))),
      h('div', { class: 'section' }, h('h2', null, 'What they get'),
        h('p', { class: 'help' }, 'Paid editions are given to an account by an administrator (Users, the person, Issue a licence) and then appear on their account page. The free one can be given automatically.'),
        h('div', { class: 'sectionbox' }, h('div', { class: 'pad' }, free.node))),
      h('div', { class: 'section' }, h('h2', null, 'On the device'),
        h('div', { class: 'sectionbox' }, h('div', { class: 'pad' }, device.node))),
      h('div', { class: 'savebar' }, h('span', { class: 'grow' }, 'You are asked for your password before it is saved.'), checkKeys, save));
  }

  async function createKey() {
    const made = await ui.dialog({
      title: 'Create a key for the website', confirm: 'Create',
      text: 'The website\u2019s server signs every request with this key. Its secret is shown once, right after this.',
      fields: [{ name: 'name', label: 'Name', placeholder: 'Website (production)', maxlength: 60 },
        { name: 'allow_ips', label: 'Only from these addresses', optional: true, plain: true, placeholder: '203.0.113.7, 203.0.113.0/24',
          hint: 'The address of the website\u2019s server, if it is fixed. Empty: from anywhere, with the right signature.' }],
      onConfirm: async (v) => api.post('/api/settings/site/keys', v),
    });
    if (!made) return;
    data = made;
    draw();
    const row = (label, value) => h('div', { class: 'field' }, h('span', { class: 'label' }, label),
      h('div', { class: 'keybox' }, h('span', { class: 'grow' }, value),
        h('button', { class: 'iconbtn', type: 'button', 'aria-label': 'Copy ' + label.toLowerCase(), onclick: () => ui.copyText(value, label + ' copied') }, icon('copy', 17))));
    await ui.dialog({
      title: 'Give these to the website\u2019s server', cancel: false, confirm: 'I have saved them',
      text: h('div', { class: 'form' },
        ui.banner('warn', h('b', null, 'The secret is shown only now. '), 'Keep it in the server\u2019s own configuration: never in a page, in JavaScript or in the code repository.'),
        row('Key ID', made.created.id), row('Secret', made.created.secret)),
    });
  }

  function keys() {
    const rows = data.keys.map((k) => h('div', { class: 'line' },
      ui.iconTile('key', k.enabled ? 'ok' : 'off'),
      h('div', { class: 'grow' }, h('div', { class: 't' }, k.name), h('small', { class: 'mono' }, k.id),
        h('small', null, 'Made ' + dateTime(k.created) + (k.created_by ? ' by ' + k.created_by : '') + ' \u00b7 ' + (k.last_used ? 'last used ' + ago(k.last_used) : 'never used')
          + (k.allow_ips.length ? ' \u00b7 only from ' + k.allow_ips.join(', ') : ''))),
      k.enabled ? ui.status('ok', 'On') : ui.status('off', 'Off'),
      ui.btn(k.enabled ? 'Switch off' : 'Switch on', { sm: true, attrs: { 'aria-label': (k.enabled ? 'Switch off ' : 'Switch on ') + k.name, 'data-focus': 'toggle:' + k.id }, onclick: () => run(() => api.patch('/api/settings/site/keys/' + k.id, { enabled: !k.enabled }), k.enabled ? 'Key switched off' : 'Key switched on') }),
      ui.btn('Addresses', { sm: true, attrs: { 'aria-label': 'Addresses of ' + k.name, 'data-focus': 'addresses:' + k.id }, onclick: async () => {
        const r = await ui.dialog({ title: 'Where ' + k.name + ' may be used from', confirm: 'Save',
          fields: [{ name: 'allow_ips', label: 'Only from these addresses', optional: true, plain: true, value: k.allow_ips.join(', '), placeholder: '203.0.113.7, 203.0.113.0/24', hint: 'Empty: from anywhere, with the right signature.' }],
          onConfirm: async (v) => api.patch('/api/settings/site/keys/' + k.id, { allow_ips: v.allow_ips }) });
        if (r) { data = r; draw(); ui.toast('Saved'); }
      } }),
      ui.btn('Remove', { sm: true, attrs: { 'aria-label': 'Remove ' + k.name, 'data-focus': 'remove:' + k.id }, onclick: async () => {
        const ok = await ui.confirm({ title: 'Remove the key ' + k.name + '?', danger: true, confirm: 'Remove',
          text: 'The website\u2019s server stops being accepted at once if it still signs with this key.' });
        if (ok) await run(() => api.del('/api/settings/site/keys/' + k.id), 'Key removed');
      } })));
    return h('div', { class: 'section' }, h('h2', null, 'Keys of the website\u2019s server'),
      h('p', { class: 'help' }, 'A key proves that a request comes from your website and not from somebody else. Make one for the live site and another for a test site; switch a key off the moment it may have leaked.'),
      h('div', { class: 'sectionbox' }, rows.length ? rows : ui.empty('key', 'No key yet', 'The website cannot connect without one.'),
        h('div', { class: 'line' }, h('span', { class: 'grow muted' }, 'You are asked for your password first.'),
          ui.btn('Create a key', { primary: true, icon: 'plus', onclick: createKey }))));
  }

  function developer() {
    const address = window.location.origin + data.prefix;
    return h('div', { class: 'section' }, h('h2', null, 'For whoever builds the website'),
      h('div', { class: 'sectionbox' }, h('div', { class: 'pad' }, ui.kv([
        ['Address', h('span', { class: 'mono' }, address)],
        ['Calls', 'ping, catalog, account, licences, free, recovery-code (all POST, JSON, signed)'],
        ['The person', data.settings.identity === 'website'
          ? h('span', null, 'Each call about a person sends ', h('span', { class: 'mono' }, 'person'), ': the website\u2019s account id, the verified phone number and when, the e-mail address, the last sign-in.')
          : h('span', null, 'Each call about a person sends ', h('span', { class: 'mono' }, 'id_token'), ': their Firebase sign-in, fresh from the browser.')],
        ['Description', h('span', null, 'SITE-API.md, next to the server: how a request is signed (with a PHP example), every call and every refusal.')],
        ['Trying it on one PC', h('span', { class: 'mono' }, 'python tests/trial.py --port 8791 --site-file site-trial.json')],
      ]))));
  }

  function draw() {
    clear(body, state(), graph, rules(), keys(), developer());
  }

  draw();
  clear(root,
    ui.crumbs([{ label: 'Dashboard', href: '#/' }, { label: 'Website' }]),
    ui.titlebar('Website', 'Registration and licence keys', 'People register on your website with a verified phone number and see their licence key there; the OS only takes the key. This page opens that door and sets its rules.'),
    body);
  return root;
}
