// My account: password, one-time codes and the places where I am signed in.
import { h, icon, clear } from '../lib/dom.js';
import * as api from '../lib/api.js';
import * as ui from '../lib/ui.js';
import { state, go } from '../lib/state.js';
import { dateTime, ago } from '../lib/format.js';
import { avatar, pictureDialog } from '../lib/avatar.js';
import { refreshAccount } from '../shell.js';
import { enrol } from './auth.js';

function browserName(agent) {
  const a = String(agent || '');
  const os = /Windows/.test(a) ? 'Windows' : (/Mac OS X/.test(a) ? 'macOS' : (/Android/.test(a) ? 'Android' : (/iPhone|iPad/.test(a) ? 'iOS' : (/Linux/.test(a) ? 'Linux' : ''))));
  const br = /Edg\//.test(a) ? 'Edge' : (/Firefox\//.test(a) ? 'Firefox' : (/Chrome\//.test(a) ? 'Chrome' : (/Safari\//.test(a) ? 'Safari' : 'A browser')));
  return br + (os ? ' on ' + os : '');
}

export async function page(ctx) {
  const me = state.session.admin;
  const sessions = (await api.get('/api/account/sessions')).sessions;
  const root = h('div', { class: 'page' });

  const changePassword = () => {
    const f = ui.form([
      { name: 'current', label: 'Current password', type: 'password', autocomplete: 'current-password' },
      { name: 'password', label: 'New password', type: 'password', autocomplete: 'new-password', hint: 'At least 12 characters. A sentence works well.' },
      { name: 'again', label: 'New password again', type: 'password', autocomplete: 'new-password' },
    ]);
    ui.panel({
      title: 'Change password', subtitle: 'You stay signed in here; every other place is signed out.', body: f.node,
      footer: (panel) => [
        ui.btn('Change', { primary: true, onclick: async () => {
          f.clearErrors();
          const v = f.get();
          if (v.password !== v.again) return f.error('again', 'The two passwords are not the same.');
          try { await api.post('/api/account/password', { current: v.current, new: v.password }); ui.toast('Password changed'); panel.close(); ctx.reload(); }
          catch (err) { if (err.code === 'weak_password') f.error('password', err.message); else if (err.code === 'wrong_login') f.error('current', err.message); else f.fail(err.message); }
          return null;
        } }),
        ui.btn('Cancel', { onclick: () => panel.close() }),
      ],
    });
  };

  const replaceCodes = () => {
    const fields = [{ name: 'password', label: 'Your password', type: 'password', autocomplete: 'current-password' }];
    if (me.mfa) fields.push({ name: 'code', label: 'A current one-time code', inputmode: 'numeric', plain: true, placeholder: '6 digits', hint: 'From the authenticator you use now, or a recovery code.' });
    const f = ui.form(fields);
    const p = ui.panel({
      title: me.mfa ? 'Move to a new authenticator' : 'Set up one-time codes',
      subtitle: me.mfa ? 'The old authenticator stops working once the new one is switched on.' : 'A code from an authenticator app on your phone, at every sign-in.',
      body: f.node,
      footer: (panel) => [
        ui.btn('Continue', { primary: true, onclick: async () => {
          f.clearErrors();
          try {
            const setup = await api.post('/api/account/mfa/start', f.get());
            panel.setBody(enrol(setup, () => { panel.close(); window.location.reload(); }));
            panel.setFooter();
          } catch (err) { f.fail(err.message); }
        } }),
        ui.btn('Cancel', { onclick: () => panel.close() }),
      ],
    });
    return p;
  };

  clear(root,
    ui.crumbs([{ label: 'Dashboard', href: '#/' }, { label: 'My account' }]),
    h('div', { class: 'entity' }, avatar(me, 'admin', 'lg'),
      h('div', null, h('h1', null, me.name), h('div', { class: 'meta' }, h('span', null, me.email), ui.chip(me.role_label, 'blue'), h('a', { href: '#/roles' }, 'What my role can do')))),
    h('div', { class: 'section' }, h('h2', null, 'Profile'),
      h('div', { class: 'sectionbox' },
        h('div', { class: 'line' }, avatar(me, 'admin'), h('div', { class: 'grow' }, h('div', { class: 't' }, 'Profile picture'),
          h('small', null, me.picture ? 'Shown beside your name to the administrators of this console.' : 'None yet: your initials are shown.')),
        ui.btn(me.picture ? 'Change picture' : 'Add a picture', { onclick: () => pictureDialog({
          title: 'Your profile picture', person: me, kind: 'admin',
          save: async (image) => (await api.put('/api/account/picture', { image })).picture,
          remove: () => api.del('/api/account/picture'),
          done: (tag) => { me.picture = tag; refreshAccount(); ctx.reload(); },
        }) })))),
    h('div', { class: 'section' }, h('h2', null, 'Sign-in'),
      h('div', { class: 'sectionbox' },
        h('div', { class: 'line' }, h('div', { class: 'grow' }, h('div', { class: 't' }, 'Password'), h('small', null, 'Last sign-in ' + (me.last_login ? dateTime(me.last_login) : 'now'))),
          ui.btn('Change password', { onclick: changePassword })),
        h('div', { class: 'line' }, h('div', { class: 'grow' }, h('div', { class: 't' }, 'One-time codes'),
          h('small', null, me.mfa ? 'On. A code from your authenticator app is asked at every sign-in and before sensitive actions.' : 'Off. Set them up so that a stolen password is not enough.')),
          me.mfa ? ui.status('ok', 'On') : ui.status('warn', 'Off'), ui.btn(me.mfa ? 'New authenticator' : 'Set up', { onclick: replaceCodes })))),
    h('div', { class: 'section' }, h('h2', null, 'Where you are signed in'),
      h('p', { class: 'help' }, 'A session ends by itself after 30 minutes without activity, and after 12 hours at the latest.'),
      h('div', { class: 'sectionbox' }, sessions.map((s) => h('div', { class: 'line' },
        h('div', { class: 'grow' }, h('div', { class: 't' }, browserName(s.agent), s.current ? ' (this one)' : ''),
          h('small', null, 'From ' + (s.ip || 'unknown') + ' \u00b7 signed in ' + dateTime(s.created * 1000) + ' \u00b7 active ' + ago(s.seen * 1000))),
        s.current ? ui.status('ok', 'Current') : ui.btn('Sign out', { sm: true, onclick: async () => {
          try { await api.del('/api/account/sessions/' + s.id); ui.toast('Signed out there'); ctx.reload(); } catch (err) { ui.fail(err); }
        } }))))));
  return root;
}
