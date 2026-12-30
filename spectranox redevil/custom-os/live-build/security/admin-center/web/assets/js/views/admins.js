// Administrators of this console, and what each role may do.
import { h, icon, clear } from '../lib/dom.js';
import * as api from '../lib/api.js';
import * as ui from '../lib/ui.js';
import { state, go } from '../lib/state.js';
import { dateTime, ago, plural } from '../lib/format.js';
import { avatar } from '../lib/avatar.js';

function showPassword(title, name, password) {
  return ui.dialog({ title, cancel: false, confirm: 'Done', text: h('div', null,
    h('p', null, 'Give this temporary password to ', h('b', null, name), ' over a channel you trust. It works once: they choose their own at the first sign-in, then set up one-time codes.'),
    h('div', { class: 'keybox' }, h('span', { class: 'grow' }, password), h('button', { class: 'iconbtn', type: 'button', 'aria-label': 'Copy password', onclick: () => ui.copyText(password, 'Password copied') }, icon('copy', 16))),
    h('p', { class: 'muted' }, 'It is not shown again.')) });
}

export async function page(ctx) {
  const data = await api.get('/api/admins');
  const root = h('div', { class: 'page' });
  const roleLabel = Object.fromEntries(data.roles.map((r) => [r.id, r.label]));
  const run = async (fn, done) => { try { const r = await fn(); if (done) ui.toast(done); ctx.reload(); return r; } catch (err) { if (err.code !== 'cancelled') ui.fail(err); return null; } };

  const add = () => {
    const f = ui.form([
      { name: 'name', label: 'Name' }, { name: 'email', label: 'Work e-mail address', type: 'email' },
      { name: 'role', label: 'Role', type: 'select', value: 'helpdesk', options: data.roles.map((r) => ({ value: r.id, label: r.label })) },
      h('div', { class: 'hint' }, h('a', { href: '#/roles' }, 'What each role can do')),
    ]);
    ui.panel({
      title: 'Add an administrator', subtitle: 'They get a temporary password from you and choose their own at the first sign-in.', body: f.node,
      footer: (panel) => [
        ui.btn('Add', { primary: true, onclick: async () => {
          f.clearErrors();
          const v = f.get();
          if (!v.name) return f.error('name', 'Enter the name.');
          try {
            const r = await api.post('/api/admins', v);
            panel.close();
            await showPassword('Administrator added', r.admin.name, r.temporary_password);
            ctx.reload();
          } catch (err) { if (err.code === 'cancelled') return null; if (err.code === 'bad_email' || err.code === 'duplicate') f.error('email', err.message); else f.fail(err.message); }
          return null;
        } }),
        ui.btn('Cancel', { onclick: () => panel.close() }),
      ],
    });
  };

  const manage = (a) => {
    const mine = a.id === data.me;
    const f = ui.form([
      { name: 'name', label: 'Name', value: a.name },
      { name: 'role', label: 'Role', type: 'select', value: a.role, disabled: mine, options: data.roles.map((r) => ({ value: r.id, label: r.label })),
        hint: mine ? 'You cannot change your own role.' : 'A changed role signs the person out; the new one applies at the next sign-in.' },
    ]);
    ui.panel({
      title: a.name, subtitle: a.email,
      body: h('div', null, f.node,
        h('div', { class: 'section' }, ui.kv([['Status', a.status === 'active' ? (a.locked ? ui.status('warn', 'Locked after wrong passwords') : ui.status('ok', 'Active')) : ui.status('bad', 'Disabled', 'block')],
          ['One-time codes', a.mfa ? ui.status('ok', 'Set up') : ui.status('warn', 'Not set up yet')], ['Password', a.must_change ? 'Temporary, must be changed' : 'Their own'],
          ['Last sign-in', a.last_login ? dateTime(a.last_login) : 'Never'], ['Added', dateTime(a.created)]])),
        mine ? ui.banner('info', 'This is you. Change your own password and one-time codes under My account.') : h('div', { class: 'section sectionbox' },
          h('div', { class: 'line' }, h('div', { class: 'grow' }, h('div', { class: 't' }, 'Reset password'), h('small', null, 'Gives a new temporary password and signs them out everywhere.')),
            ui.btn('Reset', { sm: true, onclick: async () => {
              const ok = await ui.confirm({ title: 'Reset the password of ' + a.name + '?', confirm: 'Reset' });
              if (!ok) return;
              try { const r = await api.post('/api/admins/' + a.id + '/reset-password'); await showPassword('Password reset', a.name, r.temporary_password); ctx.reload(); } catch (err) { if (err.code !== 'cancelled') ui.fail(err); }
            } })),
          h('div', { class: 'line' }, h('div', { class: 'grow' }, h('div', { class: 't' }, 'Remove one-time codes'), h('small', null, 'For a lost phone. They set codes up again at the next sign-in.')),
            ui.btn('Remove', { sm: true, disabled: !a.mfa, onclick: async () => {
              const ok = await ui.confirm({ title: 'Remove the one-time codes of ' + a.name + '?', danger: true, confirm: 'Remove', text: 'Make sure it is really them who asks: until they set codes up again, their password alone signs them in.' });
              if (ok) run(() => api.post('/api/admins/' + a.id + '/reset-mfa'), 'One-time codes removed');
            } })),
          a.locked ? h('div', { class: 'line' }, h('div', { class: 'grow' }, h('div', { class: 't' }, 'Unlock'), h('small', null, 'Locked after several wrong passwords.')),
            ui.btn('Unlock', { sm: true, onclick: () => run(() => api.patch('/api/admins/' + a.id, { unlock: true }), 'Account unlocked') })) : null,
          h('div', { class: 'line' }, h('div', { class: 'grow' }, h('div', { class: 't' }, a.status === 'active' ? 'Disable' : 'Enable'), h('small', null, a.status === 'active' ? 'Signs them out at once and refuses their sign-in.' : 'They can sign in again.')),
            ui.btn(a.status === 'active' ? 'Disable' : 'Enable', { sm: true, onclick: () => run(() => api.patch('/api/admins/' + a.id, { status: a.status === 'active' ? 'disabled' : 'active' }), a.status === 'active' ? 'Administrator disabled' : 'Administrator enabled') })),
          a.picture ? h('div', { class: 'line' }, avatar(a, 'admin'), h('div', { class: 'grow' }, h('div', { class: 't' }, 'Remove their picture'), h('small', null, 'If it is not suitable. They can add another one.')),
            ui.btn('Remove', { sm: true, onclick: async () => {
              const ok = await ui.confirm({ title: 'Remove the picture of ' + a.name + '?', confirm: 'Remove' });
              if (ok) run(() => api.del('/api/admins/' + a.id + '/picture'), 'Picture removed');
            } })) : null,
          h('div', { class: 'line' }, h('div', { class: 'grow' }, h('div', { class: 't' }, 'Remove'), h('small', null, 'Deletes the account. What they did stays in the audit log.')),
            ui.btn('Remove', { sm: true, danger: true, onclick: async () => {
              const ok = await ui.confirm({ title: 'Remove ' + a.name + '?', danger: true, confirm: 'Remove', text: 'This cannot be undone.' });
              if (ok) run(() => api.del('/api/admins/' + a.id), 'Administrator removed');
            } })))),
      footer: (panel) => [
        ui.btn('Save', { primary: true, onclick: async () => {
          const v = f.get();
          const body = {};
          if (v.name && v.name !== a.name) body.name = v.name;
          if (!mine && v.role !== a.role) body.role = v.role;
          if (!Object.keys(body).length) { panel.close(); return; }
          if (mine) { ui.toast('Ask another super administrator to change your account.', 'bad'); return; }
          try { await api.patch('/api/admins/' + a.id, body); ui.toast('Saved'); panel.close(); ctx.reload(); } catch (err) { if (err.code !== 'cancelled') f.fail(err.message); }
        } }),
        ui.btn('Close', { onclick: () => panel.close() }),
      ],
    });
  };

  const table = ui.dataTable({ id: 'admins',
    rows: data.admins, sort: 'name', onRow: manage,
    columns: [
      { key: 'name', label: 'Administrator', value: (a) => a.name.toLowerCase(), render: (a) => h('span', { class: 'withpic' }, avatar(a, 'admin', 'sm'), h('span', null, h('span', { class: 'primary' }, a.name, a.id === data.me ? ' (you)' : ''), h('span', { class: 'sub' }, a.email))) },
      { key: 'role', label: 'Role', value: (a) => a.role, render: (a) => ui.chip(roleLabel[a.role] || a.role, a.role === 'super_admin' ? 'amber' : 'blue') },
      { key: 'status', label: 'Status', value: (a) => a.status, render: (a) => (a.status !== 'active' ? ui.status('bad', 'Disabled', 'block') : (a.locked ? ui.status('warn', 'Locked') : ui.status('ok', 'Active'))) },
      { key: 'mfa', label: 'One-time codes', value: (a) => (a.mfa ? 1 : 0), render: (a) => (a.mfa ? ui.status('ok', 'Set up') : ui.status('warn', 'Not set up')) },
      { key: 'last', label: 'Last sign-in', value: (a) => a.last_login || '', render: (a) => (a.last_login ? ago(a.last_login) : h('span', { class: 'faint' }, 'Never')) },
    ],
  });
  clear(root,
    ui.crumbs([{ label: 'Dashboard', href: '#/' }, { label: 'Administrators' }]),
    ui.titlebar('Administrators', null, 'The people who can sign in to this console. Give each the smallest role that does their job. One-time codes are ' + (data.mfa_policy === 'required' ? 'required for everyone.' : 'optional on this server.')),
    ui.cmdbar([{ icon: 'plus', label: 'Add an administrator', onclick: add }, { icon: 'lock', label: 'Roles', onclick: () => go('#/roles') }, { icon: 'refresh', label: 'Refresh', onclick: () => go('#/admins') }],
      plural(data.admins.length, 'administrator')),
    table.node);
  return root;
}

export async function roles(ctx) {
  const data = await api.get('/api/roles');
  const mine = state.session.admin.role;
  const root = h('div', { class: 'page' });
  const has = (role, perm) => role.permissions.includes(perm);
  const table = h('div', { class: 'tablewrap' }, h('table', { class: 'grid' },
    h('thead', null, h('tr', null, h('th', { scope: 'col' }, 'What'), data.roles.map((r) => h('th', { scope: 'col' }, r.label, r.id === mine ? ' (you)' : '')))),
    h('tbody', null, data.permissions.map((p) => h('tr', null,
      h('td', { class: 'wrap' }, p.label, data.elevated.includes(p.id) ? h('span', { class: 'sub' }, 'Asks for the password again') : null),
      data.roles.map((r) => h('td', null, has(r, p.id) ? ui.status('ok', 'Yes') : h('span', { class: 'faint' }, 'No'))))))));
  clear(root,
    ui.crumbs([{ label: 'Dashboard', href: '#/' }, { label: 'Roles' }]),
    ui.titlebar('Roles', null, 'What each kind of administrator can do. Your role: ' + state.session.admin.role_label + '.'),
    h('div', { class: 'cards' }, data.roles.map((r) => h('section', { class: 'card w4' }, h('header', null, h('h2', null, r.label), h('span', { class: 'grow' }), r.id === mine ? ui.chip('Your role', 'blue') : null),
      h('div', { class: 'body' }, r.about)))),
    h('div', { class: 'section' }, h('h2', null, 'In detail'), table));
  return root;
}
