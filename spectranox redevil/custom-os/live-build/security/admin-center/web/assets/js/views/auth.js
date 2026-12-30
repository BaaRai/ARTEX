// Before the console opens: the first set-up, signing in, the one-time code, and the two duties
// of a first sign-in (a password of your own, one-time codes).
import { h, icon, clear } from '../lib/dom.js';
import * as api from '../lib/api.js';
import * as ui from '../lib/ui.js';
import { appearance } from '../lib/prefs.js';

let needsCode = true;
export function setCodePolicy(required) { needsCode = required; }

function frame(title, lead, formNode, note) {
  const look = appearance();
  const points = [
    ['key', 'Licences, credits and seats for every customer, in one place'],
    ['shield', 'Guardrails for all devices, a group, one licence or one machine'],
    ['radar', 'Security alerts from every device, with rules you can tune'],
    ['history', 'Every change is recorded: who, what, when and from where'],
  ];
  return h('div', { class: 'auth' },
    h('section', { class: 'auth-art' },
      h('div', { class: 'auth-brand' }, h('img', { src: '/assets/img/shield-64.png', alt: '', width: 32, height: 37 }),
        h('img', { class: 'wordmark', src: '/assets/img/wordmark.png', alt: 'Spectranox' }), h('span', { class: 'product' }, look.product)),
      h('div', null, h('h1', null, 'Control every licence, user and device of Spectranox Security OS.'),
        h('p', { class: 'lead' }, (look.organisation ? look.organisation + '. ' : 'For the people who run the product. ') + (needsCode ? 'Sign-in needs a password and a one-time code.' : 'Sign in with your work account.')),
        h('ul', { class: 'auth-points' }, points.map(([name, text]) => h('li', null, icon(name, 20), h('span', null, text))))),
      h('div', { class: 'auth-foot' }, look.signin_note || 'Authorised administrators only. Activity is logged.')),
    h('section', { class: 'auth-form' }, h('div', { class: 'auth-card' }, h('h2', null, title), lead ? h('p', null, lead) : null, formNode,
      note ? h('p', { class: 'auth-note' }, note, look.support ? h('span', null, ' Help: ' + look.support) : null) : null)));
}

function submitForm(f, button, run) {
  let busy = false;
  return h('form', {
    novalidate: true,
    onsubmit: async (e) => {
      e.preventDefault();
      if (busy) return;
      busy = true;
      f.clearErrors();
      ui.setAvailable(button, false);          // dimmed while it works, and the keyboard stays on it
      try { await run(f.get()); } catch (err) { f.fail(err.message); } finally { busy = false; ui.setAvailable(button, true); }
    },
  }, f.node, button);
}

export function setupScreen(done) {
  const f = ui.form([
    { name: 'code', label: 'Set-up code', placeholder: 'XXXX-XXXX-XXXX-XXXX', plain: true,
      hint: 'Printed where the server was started, and kept in setup-code.txt in the console\u2019s data folder.' },
    { name: 'name', label: 'Your name', autocomplete: 'name' },
    { name: 'email', label: 'Work e-mail address', type: 'email', autocomplete: 'username' },
    { name: 'password', label: 'Password', type: 'password', autocomplete: 'new-password', hint: 'At least 12 characters. A sentence works well.' },
    { name: 'again', label: 'Password again', type: 'password', autocomplete: 'new-password' },
  ]);
  const button = ui.btn('Create the first super administrator', { primary: true, type: 'submit' });
  const node = submitForm(f, button, async (v) => {
    if (v.password !== v.again) { f.error('again', 'The two passwords are not the same.'); return; }
    await api.raw('POST', '/api/setup', { code: v.code, name: v.name, email: v.email, password: v.password });
    done();
  });
  return frame('Set up the console', 'No administrator exists yet. The first account is a super administrator.', node);
}

export function signInScreen(done, notice) {
  const f = ui.form([
    { name: 'email', label: 'E-mail address', type: 'email', autocomplete: 'username' },
    { name: 'password', label: 'Password', type: 'password', autocomplete: 'current-password' },
  ]);
  const button = ui.btn('Sign in', { primary: true, type: 'submit' });
  const holder = h('div');
  const node = submitForm(f, button, async (v) => {
    const result = await api.raw('POST', '/api/login', { email: v.email, password: v.password });
    if (result.mfa_required) clear(holder, codeStep(done));
    else done();
  });
  holder.appendChild(node);
  const page = frame('Sign in', 'Spectranox ' + appearance().product, holder,
    'Forgot your password or lost your authenticator? Ask another super administrator to reset it.');
  if (notice) holder.prepend(ui.banner('info', notice));
  setTimeout(() => f.focus(), 30);
  return page;
}

function codeStep(done) {
  const f = ui.form([{ name: 'code', label: 'One-time code', inputmode: 'numeric', autocomplete: 'one-time-code', plain: true,
    placeholder: '6 digits', hint: 'From your authenticator app. A recovery code works too.' }]);
  const button = ui.btn('Verify', { primary: true, type: 'submit' });
  const node = submitForm(f, button, async (v) => {
    try {
      await api.raw('POST', '/api/login/mfa', { code: v.code });
      done();
    } catch (err) {
      if (err.code === 'throttled' || err.code === 'signed_out') { done(err.message); return; }
      throw err;
    }
  });
  setTimeout(() => f.focus(), 30);
  return h('div', null, ui.banner('info', 'Your password is right. One more step.'), node);
}

// First sign-in duties: a password of your own, then one-time codes.
export function dutiesScreen(session, done) {
  if (session.duties.password) return passwordDuty(done);
  return mfaDuty(session, done);
}

function passwordDuty(done) {
  const f = ui.form([
    { name: 'current', label: 'Temporary password', type: 'password', autocomplete: 'current-password' },
    { name: 'password', label: 'New password', type: 'password', autocomplete: 'new-password', hint: 'At least 12 characters. A sentence works well.' },
    { name: 'again', label: 'New password again', type: 'password', autocomplete: 'new-password' },
  ]);
  const button = ui.btn('Save and continue', { primary: true, type: 'submit' });
  const node = submitForm(f, button, async (v) => {
    if (v.password !== v.again) { f.error('again', 'The two passwords are not the same.'); return; }
    await api.post('/api/account/password', { current: v.current, new: v.password });
    done();
  });
  return frame('Choose your own password', 'The password you were given works once. Replace it now.', node);
}

export function groupSecret(secret) {
  return secret.replace(/(.{4})/g, '$1 ').trim();
}

function mfaDuty(session, done) {
  const holder = h('div');
  const start = ui.form([{ name: 'password', label: 'Your password', type: 'password', autocomplete: 'current-password',
    hint: 'Confirms that it is you who adds the authenticator.' }]);
  const startBtn = ui.btn('Continue', { primary: true, type: 'submit' });
  holder.appendChild(submitForm(start, startBtn, async (v) => {
    const setup = await api.post('/api/account/mfa/start', { password: v.password });
    clear(holder, enrol(setup, done));
  }));
  return frame('Set up one-time codes', 'Every sign-in to this console needs a code from an authenticator app on your phone.', holder);
}

export function enrol(setup, done) {
  const f = ui.form([{ name: 'code', label: 'Code shown by the app', inputmode: 'numeric', plain: true, placeholder: '6 digits', autocomplete: 'one-time-code' }]);
  const button = ui.btn('Verify and switch on', { primary: true, type: 'submit' });
  const holder = h('div');
  const node = submitForm(f, button, async (v) => {
    const result = await api.post('/api/account/mfa/confirm', { code: v.code });
    clear(holder, recoveryCodes(result.recovery_codes, done));
  });
  clear(holder,
    h('ol', { class: 'steps' },
      h('li', null, h('div', null, 'Open an authenticator app (Microsoft Authenticator, Google Authenticator, Aegis, 1Password).')),
      h('li', null, h('div', null, 'Add an account by entering this set-up key (time-based, 6 digits):',
        h('div', { class: 'secret-box' }, groupSecret(setup.secret)),
        ui.btn('Copy the key', { subtle: true, sm: true, icon: 'copy', onclick: () => ui.copyText(setup.secret, 'Key copied') }))),
      h('li', null, h('div', null, 'Enter the code the app shows now.'))),
    node);
  return holder;
}

function recoveryCodes(codes, done) {
  const saved = h('input', { type: 'checkbox' });
  const go = ui.btn('Continue', { primary: true, disabled: true, onclick: () => done() });
  saved.addEventListener('change', () => { go.disabled = !saved.checked; });
  return h('div', { class: 'form' },
    ui.banner('ok', h('b', null, 'One-time codes are on. '), 'Keep these recovery codes somewhere safe: each one signs you in once if you lose your phone. They are shown only now.'),
    h('div', { class: 'code-grid' }, codes.map((c) => h('span', null, c))),
    h('div', null, ui.btn('Copy all', { subtle: true, sm: true, icon: 'copy', onclick: () => ui.copyText(codes.join('\n'), 'Recovery codes copied') })),
    h('label', { class: 'check' }, saved, h('span', { class: 't' }, 'I have saved these codes')),
    go);
}
