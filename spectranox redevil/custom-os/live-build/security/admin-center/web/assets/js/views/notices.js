// Notices: messages to users, to everyone, to some editions, to one licence, to some groups or to one person.
import { h, clear } from '../lib/dom.js';
import * as api from '../lib/api.js';
import * as ui from '../lib/ui.js';
import * as parts from '../lib/parts.js';
import { can, go } from '../lib/state.js';
import { plural } from '../lib/format.js';

export async function page(ctx) {
  const data = await api.get('/api/notices');
  const root = h('div', { class: 'page' });
  clear(root,
    ui.crumbs([{ label: 'Dashboard', href: '#/' }, { label: 'Notices' }]),
    ui.titlebar('Notices', null, 'A notice pops up on connected devices within seconds and stays under Settings, Notices. The system adds its own (update ready, licence expiring, credits low).'),
    parts.writeBlocked(),
    ui.cmdbar([
      can('notices.write') && { icon: 'plus', label: 'Post a notice', onclick: () => parts.noticePanel({ editions: data.editions, limits: data.limits, choices: data.choices }, () => ctx.reload()) },
      { icon: 'refresh', label: 'Refresh', onclick: () => go('#/notices') },
    ], plural(data.notices.length, 'notice') + ' live'),
    data.trusted_link_hosts.length ? h('p', { class: 'section muted' }, 'A link in a notice is shown as a button only when it points to: ' + data.trusted_link_hosts.join(', ') + '.') : null,
    h('div', { class: 'section' }, parts.noticeList(data.notices, can('notices.write'), () => ctx.reload())),
    data.targeted.length ? h('div', { class: 'section' }, h('h2', null, 'For some groups or one person'),
      h('p', { class: 'help' }, 'These are kept by this console and reach a computer through the website. Until the website passes them on, they are shown to nobody.'),
      parts.targetedNoticeList(data.targeted, can('notices.write'), () => ctx.reload())) : null);
  if (ctx.query.get('new') === '1' && can('notices.write')) {          // opened from search or a shortcut
    const here = ui.pageToken();
    setTimeout(() => { if (here()) parts.noticePanel({ editions: data.editions, limits: data.limits, choices: data.choices }, () => go('#/notices')); }, 60);
  }
  return root;
}
