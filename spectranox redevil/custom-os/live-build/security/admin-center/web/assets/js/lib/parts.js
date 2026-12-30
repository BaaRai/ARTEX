// Pieces several pages share: how a licence state, a check-in or an audit entry is shown, and the
// forms that are opened from more than one place.
import { h, icon } from './dom.js';
import * as api from './api.js';
import * as ui from './ui.js';
import { LICENSE_STATE, CHECKIN, service } from './state.js';
import { ago, dateTime, day, daysUntil, shortId } from './format.js';
import { audiencePicker, audienceCell, AUDIENCE_CODES } from './audience.js';

export function licenseState(row) {
  const [kind, label] = LICENSE_STATE[row.state] || ['off', row.state];
  const node = ui.status(kind, label);
  if (row.state_reason) node.title = row.state_reason;
  return node;
}

export function checkin(row) {
  const [kind, label] = CHECKIN[row.checkin] || ['off', row.checkin];
  return h('span', null, ui.status(kind, row.last_checkin ? ago(row.last_checkin) : label));
}

export function expiry(value) {
  if (!value) return h('span', { class: 'muted' }, 'No end date');
  const left = daysUntil(value);
  if (left !== null && left <= 0) return h('span', null, day(value), h('span', { class: 'sub' }, ui.chip('ended', 'red')));
  if (left !== null && left <= 30) return h('span', null, day(value), h('span', { class: 'sub' }, ui.chip(left + (left === 1 ? ' day left' : ' days left'), 'amber')));
  return day(value);
}

export function person(user, fallback) {
  if (!user) return h('span', { class: 'faint' }, fallback || 'Nobody');
  return h('span', null, h('a', { href: '#/users/' + user.id }, user.name), user.email ? h('span', { class: 'sub' }, user.email) : null);
}

export function licenseName(lic) {
  return lic.label || 'Licence ' + shortId(lic.hash);
}

// "OS administrator" of a licence, as one line: yes, no, or yes but not while the licence is not working.
export function osAdmin(lic) {
  if (!lic.os_admin) return 'No';
  const works = lic.state === 'active' || lic.state === 'cancelled';
  return h('span', null, ui.chip('Yes', 'blue'), works ? null : h('span', { class: 'sub muted' }, 'Has no effect until the licence works again'));
}

export function deviceName(dev) {
  return dev.name || 'Device ' + dev.machine.slice(0, 8);
}

export function writeBlocked() {
  const svc = service();
  if (svc.mode !== 'readonly') return null;
  return ui.banner('warn', h('b', null, 'Read-only. '), 'This console has no credentials for the licence database, so nothing can be changed. ',
    h('a', { href: '#/settings' }, 'Settings explains what to add.'));
}

export function exportNote() {
  const svc = service();
  if (svc.mode !== 'export') return null;
  return ui.banner('info', h('b', null, 'Export mode. '), 'There is no service-account key on this server, so changes are not sent to devices. They are kept in a local mirror and written as import files to ',
    h('span', { class: 'mono' }, svc.export_dir), '. Devices and their reports are not visible in this mode. ', h('a', { href: '#/settings' }, 'How to go live'));
}

export function activity(entries) {
  if (!entries) return ui.empty('lock', 'Your role cannot see the audit log');
  if (!entries.length) return ui.empty('list', 'No activity recorded yet');
  return h('div', { class: 'tablewrap' }, h('table', { class: 'grid' },
    h('thead', null, h('tr', null, ['When', 'Who', 'What', 'Result'].map((t) => h('th', { scope: 'col' }, t)))),
    h('tbody', null, entries.map((e) => h('tr', null,
      h('td', { class: 'nowrap' }, dateTime(e.ts)),
      h('td', null, e.actor || h('span', { class: 'faint' }, 'System')),
      h('td', { class: 'wrap' }, e.summary),
      h('td', null, e.outcome === 'ok' ? ui.status('ok', 'Done') : ui.status(e.outcome === 'denied' ? 'warn' : 'bad', e.outcome === 'denied' ? 'Refused' : 'Failed')))))));
}

// "Post a notice" for everyone, some editions, one licence, or (opts.choices) some groups or one person.
export function noticePanel(opts, done) {
  const limits = opts.limits || { title: 120, body: 2000 };
  const fields = [
    { name: 'title', label: 'Title', maxlength: limits.title },
    { name: 'body', label: 'Text', type: 'textarea', max: limits.body, rows: 5, hint: 'Plain text. Shown as a pop-up on the desktop and kept under Settings, Notices.' },
    [{ name: 'severity', label: 'Severity', type: 'select', options: [{ value: 'info', label: 'Information' }, { value: 'warning', label: 'Warning' }, { value: 'critical', label: 'Critical (stays on screen until opened)' }] },
      { name: 'days', label: 'Show for (days)', type: 'number', min: 1, max: 3650, optional: true, placeholder: 'Until removed' }],
    opts.license ? null : { name: 'editions', label: 'Who gets it', type: 'checks', hint: 'Tick none for every device.',
      options: (opts.editions || []).map((e) => ({ value: e.id, label: e.label })) },
    [{ name: 'url', label: 'Link', optional: true, placeholder: 'https://', plain: true },
      { name: 'url_label', label: 'Link button text', optional: true, maxlength: 60 }],
    { name: 'popup', label: 'Pop-up', type: 'toggle', value: true, text: 'Show a pop-up on the desktop' },
  ];
  const f = ui.form(fields);
  // Groups or one person: such a notice does not go through the licence database but through the
  // website, to each computer it is for.
  let who = null;
  if (!opts.license && opts.choices) {
    const editions = f.controls.editions.boxes[0] ? f.controls.editions.boxes[0].node.closest('.field') : null;
    const note = h('p', { class: 'help' }, 'A notice for groups or one person reaches a computer through the website, the next time the computer asks, not within seconds.');
    who = audiencePicker(opts.choices, null, { label: 'Who gets it', allLabel: 'Everyone, or whole editions', onKind: (kind) => { if (editions) editions.hidden = kind !== 'all'; note.hidden = kind === 'all'; } });
    (editions || f.node.lastChild).before(who.node, note);
    note.hidden = true;
  }
  const p = ui.panel({
    title: opts.license ? 'Send a notice to this licence' : 'Post a notice',
    subtitle: opts.license ? 'Only the devices of ' + opts.licenseLabel + ' receive it.' : (opts.choices ? 'For everyone, whole editions, some groups or one person.' : 'Connected devices show it within seconds.'),
    body: f.node,
    footer: (panel) => [
      ui.btn('Post', { primary: true, onclick: async () => {
        f.clearErrors();
        const v = f.get();
        if (!v.title) return f.error('title', 'Give the notice a title.');
        if (!v.body) return f.error('body', 'Write the text of the notice.');
        if (v.url && !v.url.startsWith('https://')) return f.error('url', 'The link must start with https://');
        const body = { title: v.title, body: v.body, severity: v.severity, popup: v.popup };
        if (v.days) body.days = v.days;
        if (v.url) { body.url = v.url; if (v.url_label) body.url_label = v.url_label; }
        if (who && who.kind() !== 'all') {
          if (who.problem()) return who.fail(who.problem());
          body.audience = who.get();
        } else if (opts.license) body.license = opts.license; else if (v.editions.length) body.editions = v.editions;
        try {
          await api.post('/api/notices', body);
          ui.toast('Notice posted');
          panel.close();
          done();
        } catch (err) { if (who && AUDIENCE_CODES.includes(err.code)) who.fail(err.message); else f.fail(err.message); }
        return null;
      } }),
      ui.btn('Cancel', { onclick: () => panel.close() }),
    ],
  });
  return p;
}

export function noticeList(notices, canRemove, onRemove) {
  if (!notices.length) return ui.empty('megaphone', 'No notices');
  const sev = { info: ['info', 'Information'], warning: ['warn', 'Warning'], critical: ['bad', 'Critical'] };
  return h('div', { class: 'sectionbox' }, notices.map((n) => h('div', { class: 'line' },
    h('div', { class: 'grow' }, h('div', { class: 't' }, n.title), h('small', null, n.body),
      h('small', null, 'Posted ' + dateTime(n.created) + (n.expires ? ' \u00b7 shown until ' + dateTime(n.expires) : '') +
        (n.editions && n.editions.length ? ' \u00b7 ' + (n.edition_labels || n.editions).join(', ') : '') +
        (n.license ? ' \u00b7 one licence' + (n.license_label ? ' (' + n.license_label + ')' : '') : (!n.editions || !n.editions.length ? ' \u00b7 every device' : '')))),
    ui.status((sev[n.severity] || sev.info)[0], (sev[n.severity] || sev.info)[1]),
    canRemove ? ui.btn('Take back', { sm: true, onclick: async () => {
      const ok = await ui.confirm({ title: 'Take this notice back?', text: h('span', null, h('b', null, n.title), ' disappears from devices.'), confirm: 'Take back', danger: true });
      if (!ok) return;
      try { await api.del('/api/notices/' + encodeURIComponent(n.id) + api.query({ license: n.license })); ui.toast('Notice taken back'); onRemove(); } catch (err) { ui.fail(err); }
    } }) : null)));
}

export function hashRow(label, value) {
  return [label, h('span', null, h('span', { class: 'mono' }, value), ' ',
    h('button', { class: 'linkbtn', type: 'button', onclick: () => ui.copyText(value) }, icon('copy', 14)))];
}

// Notices for some groups or one person (kept by the console, passed on by the website).
export function targetedNoticeList(notices, canRemove, onRemove) {
  const sev = { info: ['info', 'Information'], warning: ['warn', 'Warning'], critical: ['bad', 'Critical'] };
  return h('div', { class: 'sectionbox' }, notices.map((n) => h('div', { class: 'line' },
    h('div', { class: 'grow' }, h('div', { class: 't' }, n.title), h('small', null, n.body),
      h('small', null, 'Posted ' + dateTime(n.created) + (n.created_by ? ' by ' + n.created_by : '') + (n.ends ? ' \u00b7 last day ' + day(n.ends) : '') +
        (n.ended_at ? ' \u00b7 taken back ' + dateTime(n.ended_at) : ''))),
    audienceCell(n.audience),
    n.state === 'ended' ? ui.status('off', 'Not shown any more') : ui.status((sev[n.severity] || sev.info)[0], (sev[n.severity] || sev.info)[1]),
    canRemove && n.state !== 'ended' ? ui.btn('Take back', { sm: true, attrs: { 'aria-label': 'Take back ' + n.title }, onclick: async () => {
      const ok = await ui.confirm({ title: 'Take this notice back?', text: h('span', null, h('b', null, n.title), ' is not shown any more, from the next time a computer asks.'), confirm: 'Take back', danger: true });
      if (!ok) return;
      try { await api.del('/api/notices/' + encodeURIComponent(n.id) + '?targeted=1'); ui.toast('Notice taken back'); onRemove(); } catch (err) { ui.fail(err); }
    } }) : null)));
}
