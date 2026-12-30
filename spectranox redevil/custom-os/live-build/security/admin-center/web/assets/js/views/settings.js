// Settings: how the console is connected, the checks an administrator can run, the addresses
// devices use, and how recovery codes reach users.
import { h, icon, clear } from '../lib/dom.js';
import * as api from '../lib/api.js';
import * as ui from '../lib/ui.js';
import { can, go, MODE_LABEL } from '../lib/state.js';
import { dateTime, plural } from '../lib/format.js';

const ENDPOINT_LABEL = {
  buy_url: 'Buy a licence', upgrade_url: 'Upgrade the edition', credits_url: 'Buy credits', account_url: 'Account page on the website',
  support_url: 'Support', docs_url: 'Documentation', privacy_url: 'Privacy',
};

export async function page(ctx) {
  let data = await api.get('/api/settings');
  const root = h('div', { class: 'page' });
  const body = h('div');
  const reload = async () => { data = await api.get('/api/settings?fresh=1'); draw(); };
  const run = async (fn, done) => { try { const r = await fn(); if (done) ui.toast(done); await reload(); return r; } catch (err) { if (err.code !== 'cancelled') ui.fail(err); return null; } };
  const sign = can('config.sign');

  // Where pictures (and later other files) are kept: the Bunny CDN, as Skills Uprise does.
  function filesBox() {
    const f = data.files;
    if (!f) return null;
    return h('div', { class: 'section' }, h('b', null, 'Files and pictures'), ui.kv([
      ['Kept on', f.configured ? h('span', null, ui.status('ok', 'Bunny CDN'), h('span', { class: 'sub mono' }, f.zone + ' / ' + f.folder))
        : h('span', null, ui.status('warn', 'Not set up'), h('span', { class: 'sub muted' },
          (f.problem ? f.problem + '. ' : '') + 'Profile pictures need the Bunny settings in bunny.json in the keys folder (' + data.service.keydir + ').'))],
    ]));
  }

  function connection() {
    const s = data.service;
    const live = s.mode === 'live';
    return h('div', { class: 'section' }, h('h2', null, 'Licence database'),
      h('div', { class: 'sectionbox' }, h('div', { class: 'pad' }, ui.kv([
        ['Mode', ui.status(live ? 'ok' : (s.mode === 'readonly' ? 'bad' : 'info'), MODE_LABEL[s.mode] || s.mode)],
        ['Where it writes', h('span', { class: 'mono' }, s.where)],
        ['Licence ledger', h('span', { class: 'mono' }, s.ledger)],
        ['Signing key', s.signing.available ? h('span', null, ui.status('ok', 'On this server'), h('span', { class: 'sub mono' }, 'sha256:' + s.signing.fingerprint))
          : h('span', null, ui.status('warn', 'Not available'), h('span', { class: 'sub muted' }, s.signing.reason))],
        data.errors.length ? ['Problems', h('span', null, data.errors.map((e) => h('div', null, e)))] : null,
      ].filter(Boolean)),
      !live && s.mode !== 'test' ? h('div', { class: 'section' }, ui.banner(s.mode === 'readonly' ? 'bad' : 'info', h('b', null, 'To go live: '),
        h('ol', { class: 'steps section' },
          h('li', null, h('div', null, 'In the Firebase console of the project open Project settings, Service accounts, and generate a new private key.')),
          h('li', null, h('div', null, 'Save the file as ', h('span', { class: 'mono' }, 'service-account.json'), ' in the keys folder (', h('span', { class: 'mono' }, s.keydir), '). It is a secret: never put it in the repository or in an image.')),
          h('li', null, h('div', null, 'Restart this console. It then reads and writes the database directly, and devices and their reports become visible.'))))) : null,
      filesBox(),
      data.import_files.length ? h('div', { class: 'section' }, h('b', null, 'Files waiting to be imported by hand'),
        h('p', { class: 'muted' }, 'In the Firebase console open the node of the same name under spectranox and use Import JSON. Importing replaces that node.'),
        h('div', { class: 'pre' }, data.import_files.join('\n'))) : null)));
  }

  function firstConfig() {
    const c = data.config;
    return h('div', { class: 'section' }, h('h2', null, 'Signed configuration'),
      h('div', { class: 'sectionbox' },
        h('div', { class: 'line' }, h('div', { class: 'grow' }, h('div', { class: 't' }, c.published ? 'Published: revision ' + c.rev : 'Not published yet'),
          h('small', null, c.published ? 'Issued ' + dateTime(c.issued) + '. Devices accept only a configuration signed with the vendor key and never an older revision.'
            : 'Until the first one is published, devices use the defaults baked into their image, and the signed settings in this console cannot be changed.')),
          !c.published && sign ? ui.btn('Publish the first configuration', { primary: true, disabled: !data.service.signing.available,
            onclick: () => run(() => api.post('/api/settings/init'), 'First configuration published') }) : (c.published ? ui.status('ok', 'In force') : null)),
        h('div', { class: 'line' }, h('div', { class: 'grow' }, h('div', { class: 't' }, 'Model catalog'), h('small', null, data.catalog.published ? 'Revision ' + data.catalog.rev : 'Not published yet')),
          ui.btn('Open', { sm: true, onclick: () => go('#/catalog') }))));
  }

  function checks() {
    const out = h('div');
    const doctor = async () => {
      clear(out, ui.loading('Trying the database from outside'));
      try {
        const r = await api.post('/api/settings/doctor');
        clear(out, h('div', { class: 'pad' }, r.checks.map((c) => h('div', { class: 'rowlist' }, h('div', { class: 'item' },
          ui.status(c.result === 'PASS' ? 'ok' : (c.result === 'SKIP' ? 'off' : 'bad'), c.result === 'PASS' ? 'Pass' : (c.result === 'SKIP' ? 'Skipped' : 'Fail')),
          h('div', { class: 'grow' }, h('div', { class: 't' }, c.name), h('small', null, c.text)))))));
      } catch (err) { clear(out, h('div', { class: 'pad' }, ui.banner('bad', err.message))); }
    };
    return h('div', { class: 'section' }, h('h2', null, 'Checks'),
      h('div', { class: 'sectionbox' },
        h('div', { class: 'line' }, h('div', { class: 'grow' }, h('div', { class: 't' }, 'Database rules'),
          h('small', null, 'Tries, without credentials, the reads that devices need and the writes that must be refused. It writes nothing that stays.')), ui.btn('Run the check', { onclick: doctor })),
        out,
        h('div', { class: 'line' }, h('div', { class: 'grow' }, h('div', { class: 't' }, 'Licences in the ledger'),
          h('small', null, data.unpublished ? plural(data.unpublished, 'licence') + ' in the ledger ' + (data.unpublished === 1 ? 'is' : 'are') + ' not in the database, so no device can activate ' + (data.unpublished === 1 ? 'it' : 'them') + '.'
            : 'Every licence of the ledger is in the database.')),
          ui.btn('Publish the ledger', { disabled: !data.unpublished, onclick: () => run(() => api.post('/api/settings/publish-ledger'), 'Ledger published') })),
        h('div', { class: 'line' }, h('div', { class: 'grow' }, h('div', { class: 't' }, 'Groups'), h('small', null, 'Makes sure every licence carries exactly the guardrails of its group. Also done at every start of the console.')),
          ui.btn('Check now', { onclick: async () => { const r = await run(() => api.post('/api/settings/reconcile')); if (r) ui.toast(r.changed ? plural(r.changed, 'licence') + ' corrected' : 'Everything was in order'); } }))));
  }

  function addresses() {
    const c = data.config;
    const ready = sign && c.published && data.service.signing.available;
    const inputs = {};
    const rows = Object.entries(ENDPOINT_LABEL).map(([name, label]) => {
      const input = h('input', { type: 'text', disabled: !ready, spellcheck: 'false', 'aria-label': label, placeholder: 'https://' });
      input.value = c.endpoints[name] || '';
      inputs[name] = input;
      return h('div', { class: 'line' }, h('div', { class: 'grow' }, h('div', { class: 't' }, label), h('small', { class: 'mono' }, name)), h('div', { class: 'grow' }, input));
    });
    const account = h('input', { type: 'text', disabled: !ready, spellcheck: 'false', 'aria-label': 'Account service address', placeholder: 'https://admin.example.com' });
    account.value = c.account.join(' ');
    return h('div', { class: 'section' }, h('h2', null, 'Addresses devices use'),
      h('p', { class: 'help' }, 'Signed, because they decide where a device sends a user to and where it sends account details. Devices pick a change up within seconds.'),
      h('div', { class: 'sectionbox' }, rows,
        h('div', { class: 'line' }, h('div', { class: 'grow' }, h('div', { class: 't' }, 'Account service (this console, as devices reach it)'),
          h('small', null, 'Where a device registers its user after the licence is verified and resets a forgotten password. It must be the public https address of this site.')),
          h('div', { class: 'grow' }, account)),
        sign ? h('div', { class: 'line' }, h('div', { class: 'grow muted' }, ready ? 'You are asked for your password before it is published.' : 'Needs the first signed configuration and the signing key on this server.'),
          ui.btn('Publish addresses', { primary: true, disabled: !ready, onclick: async () => {
            const endpoints = {};
            for (const [name, input] of Object.entries(inputs)) { const v = input.value.trim(); if (v && v !== (c.endpoints[name] || '')) endpoints[name] = v; }
            const body = {};
            if (Object.keys(endpoints).length) body.endpoints = endpoints;
            const urls = account.value.split(/\s+/).map((x) => x.trim()).filter(Boolean);
            if (urls.join(' ') !== c.account.join(' ')) body.account = urls;
            if (!Object.keys(body).length) { ui.toast('Nothing was changed.'); return; }
            await run(() => api.put('/api/settings/endpoints', body), 'Addresses published');
          } })) : null));
  }

  function delivery() {
    const d = data.delivery;
    const e = d.email || {};
    const s = d.sms || {};
    const ef = ui.form([
      { name: 'enabled', type: 'toggle', value: !!e.enabled, text: 'Send recovery codes by e-mail' },
      [{ name: 'host', label: 'Mail server (SMTP)', value: e.host || '', placeholder: 'smtp.example.com', plain: true }, { name: 'port', label: 'Port', type: 'number', value: e.port || 587, min: 1, max: 65535 }],
      [{ name: 'security', label: 'Encryption', type: 'select', value: e.security || 'starttls', options: [{ value: 'starttls', label: 'STARTTLS (port 587)' }, { value: 'ssl', label: 'SSL (port 465)' }] },
        { name: 'from', label: 'From', value: e.from || '', placeholder: 'Spectranox <no-reply@example.com>', plain: true }],
      [{ name: 'username', label: 'User name', value: e.username || '', plain: true, autocomplete: 'off' },
        { name: 'password', label: 'Password', type: 'password', autocomplete: 'new-password', placeholder: e.password ? 'Saved. Type to replace it' : '' }],
    ]);
    const sf = ui.form([
      { name: 'enabled', type: 'toggle', value: !!s.enabled, text: 'Send recovery codes by SMS' },
      [{ name: 'method', label: 'Request', type: 'select', value: s.method || 'POST', options: [{ value: 'POST', label: 'POST' }, { value: 'GET', label: 'GET' }] },
        { name: 'content_type', label: 'Body type', value: s.content_type || 'application/json', plain: true }],
      { name: 'url', label: 'Gateway address of your SMS provider', value: s.url || '', placeholder: 'https://api.provider.example/send?to={phone}', plain: true,
        hint: 'Use {phone}, {code} and {message} where the provider expects them.' },
      { name: 'body', label: 'Body', type: 'textarea', rows: 3, value: s.body || '', placeholder: '{"to": "{phone}", "text": "{message}"}' },
      { name: 'headers', label: 'Headers', type: 'textarea', rows: 2, placeholder: 'Authorization: Bearer \u2026',
        hint: s.headers && s.headers.length ? 'Saved: ' + s.headers.join(', ') + '. Leave empty to keep them; one \u201cName: value\u201d per line replaces them.' : 'One \u201cName: value\u201d per line, for the provider\u2019s key.' },
    ]);
    const save = async () => {
      const ev = ef.get();
      const sv = sf.get();
      const body = { email: { enabled: ev.enabled, host: ev.host, port: ev.port, security: ev.security, from: ev.from, username: ev.username },
        sms: { enabled: sv.enabled, method: sv.method, content_type: sv.content_type, url: sv.url, body: sv.body } };
      if (ev.password) body.email.password = ev.password;
      if (sv.headers) {
        const headers = {};
        for (const line of sv.headers.split('\n')) { const i = line.indexOf(':'); if (i > 0) headers[line.slice(0, i).trim()] = line.slice(i + 1).trim(); }
        body.sms.headers = headers;
      }
      await run(() => api.put('/api/settings/delivery', body), 'Saved');
    };
    const test = async (channel) => {
      const r = await ui.dialog({ title: 'Send a test ' + (channel === 'email' ? 'e-mail' : 'SMS'), confirm: 'Send',
        fields: [{ name: 'to', label: channel === 'email' ? 'To this address' : 'To this number', placeholder: channel === 'email' ? 'you@example.com' : '+919876543210', plain: true }],
        onConfirm: async (v) => { await api.post('/api/settings/delivery/test', { channel, to: v.to }); return true; } });
      if (r) ui.toast('Test sent. Check that it arrived.');
    };
    return h('div', { class: 'section' }, h('h2', null, 'Recovery codes to users'),
      h('p', { class: 'help' }, 'A user who forgot the system password enters the e-mail address and phone number of their account on the device; a one-time code is then sent to both. Without sending set up here, the helpdesk issues the code from the device\u2019s page instead.'),
      d.outbox ? ui.banner('info', h('b', null, 'Trial mode. '), 'Codes are written as files to ', h('span', { class: 'mono' }, d.outbox), ' instead of being sent.') : null,
      h('div', { class: 'cards' },
        h('section', { class: 'card w6' }, h('header', null, h('h2', null, 'E-mail')), h('div', { class: 'body' }, ef.node),
          h('footer', null, ui.btn('Send a test', { onclick: () => test('email') }))),
        h('section', { class: 'card w6' }, h('header', null, h('h2', null, 'SMS')), h('div', { class: 'body' }, sf.node),
          h('footer', null, ui.btn('Send a test', { onclick: () => test('sms') })))),
      h('div', { class: 'section' }, ui.btn('Save sending settings', { primary: true, onclick: save })));
  }

  function about() {
    const c = data.console;
    return h('div', { class: 'section' }, h('h2', null, 'This console'),
      h('div', { class: 'sectionbox' }, h('div', { class: 'pad' }, ui.kv([
        ['Version', c.version], ['Running since', dateTime(c.started)], ['One-time codes for administrators', c.mfa_policy === 'required' ? 'Required' : 'Optional (started with --mfa optional)'],
        ['Data folder', h('span', { class: 'mono' }, c.data_dir)], ['Public address', c.public_url ? h('span', { class: 'mono' }, c.public_url) : h('span', { class: 'muted' }, 'Not set')],
        ['Audit log', 'Entry ' + data.audit.seq + ', fingerprint ' + data.audit.hash.slice(0, 16) + '\u2026'],
      ])),
      h('div', { class: 'line' }, h('div', { class: 'grow muted' }, 'Back up the data folder: it holds the administrators, the users and the audit log. The keys folder holds the signing key and the licence ledger: back it up too, offline.'))));
  }

  function draw() {
    clear(body, connection(), firstConfig(), checks(), addresses(), delivery(), about());
  }
  clear(root,
    ui.crumbs([{ label: 'Dashboard', href: '#/' }, { label: 'Settings' }]),
    ui.titlebar('Settings', null, 'How this console is connected to the licence database, and the service-wide settings only a super administrator changes.'),
    body);
  draw();
  return root;
}
