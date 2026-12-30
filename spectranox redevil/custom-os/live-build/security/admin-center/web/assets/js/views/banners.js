// Banners: a short strip the OS shows on the plans screen, the licence screen or the desktop, for
// some days, for everyone, some groups or one person. Its button opens only what is on a fixed list.
import { h, clear } from '../lib/dom.js';
import * as api from '../lib/api.js';
import * as ui from '../lib/ui.js';
import { can } from '../lib/state.js';
import { day, dateTime } from '../lib/format.js';
import { audiencePicker, audienceCell, AUDIENCE_CODES } from '../lib/audience.js';

const STATE = { active: ['ok', 'Running now', 'ok'], scheduled: ['info', 'Coming up', 'clock'], ended: ['off', 'Ended', 'block'] };
const PLACE = { plans: 'Plans screen', licence: 'Licence screen', desktop: 'Desktop' };
const STYLE = { info: 'Information', offer: 'Offer', warning: 'Warning' };

function days(b) {
  if (b.starts && b.ends) return day(b.starts) + ' to ' + day(b.ends);
  if (b.ends) return 'Until ' + day(b.ends);
  if (b.starts) return 'From ' + day(b.starts) + ', no last day';
  return 'No last day';
}

// How the strip looks on a computer (the colours there are the OS's own).
export function strip(b) {
  return h('div', { class: 'bannerstrip ' + (STYLE[b.style] ? b.style : 'info') },
    h('div', { class: 'grow' }, h('b', null, b.title || 'Title'), h('small', null, b.text || 'Text')),
    b.button_label ? h('span', { class: 'pillbtn' }, b.button_label) : null);
}

function bannerPanel(data, banner, done) {
  const lim = data.limits;
  const targets = [{ value: '', label: 'No button' }, { value: 'plans', label: 'The plans screen' }]
    .concat(data.editions.map((e) => ({ value: 'edition:' + e.id, label: 'Buying the ' + e.label })), [{ value: 'notices', label: 'The notices' }]);
  const f = ui.form([
    { name: 'title', label: 'Title', value: banner ? banner.title : '', maxlength: lim.title, placeholder: 'New Year offer', hint: 'At most ' + lim.title + ' characters.' },
    { name: 'text', label: 'Text', value: banner ? banner.text : '', maxlength: lim.text, placeholder: 'Security Edition for less until 5 January.', hint: 'One line, at most ' + lim.text + ' characters. Plain words: no web address.' },
    [{ name: 'style', label: 'Look', type: 'select', value: banner ? banner.style : 'info', options: Object.entries(STYLE).map(([value, label]) => ({ value, label })) },
      { name: 'target', label: 'Button opens', type: 'select', value: banner ? banner.target : '', options: targets }],
    { name: 'button_label', label: 'Text on the button', value: banner ? banner.button_label : '', optional: true, maxlength: lim.button, placeholder: 'See the plans' },
    { name: 'places', label: 'Where it shows', type: 'checks', value: banner ? banner.places : ['plans'], options: Object.entries(PLACE).map(([value, label]) => ({ value, label })) },
    [{ name: 'starts', label: 'First day', type: 'date', value: banner ? banner.starts || '' : '', optional: true, min: banner ? null : data.today },
      { name: 'ends', label: 'Last day', type: 'date', value: banner ? banner.ends || '' : '', optional: true, min: data.today }],
    h('p', { class: 'help' }, 'No first day: it shows from now. No last day: it shows until you end it. A day ends at midnight in India.'),
  ]);
  const who = audiencePicker(data.choices, banner ? banner.audience : null);
  const preview = h('div');
  const labelField = f.controls.button_label.closest('.field');
  const redraw = () => {
    labelField.hidden = !f.controls.target.value;
    clear(preview, h('p', { class: 'help' }, 'About how it looks:'), strip({ title: f.controls.title.value, text: f.controls.text.value, style: f.controls.style.value, button_label: f.controls.target.value ? f.controls.button_label.value : '' }));
  };
  for (const name of ['title', 'text', 'style', 'target', 'button_label']) f.controls[name].addEventListener('input', redraw);
  f.node.insertBefore(who.node, f.node.lastChild);
  f.node.insertBefore(preview, f.node.lastChild);
  redraw();

  ui.panel({
    title: banner ? 'Change the banner' : 'New banner', subtitle: 'A short strip on the computers it is for.', body: f.node,
    footer: (panel) => [
      ui.btn(banner ? 'Save' : 'Start the banner', { primary: true, onclick: async () => {
        f.clearErrors();
        const v = f.get();
        if (!v.title) return f.error('title', 'Give the banner a title.');
        if (!v.text) return f.error('text', 'Write the text of the banner.');
        if (!v.places.length) return f.error('places', 'Tick at least one place.');
        if (v.target && !v.button_label) return f.error('button_label', 'Give the button a text, for example See the plans.');
        if (v.starts && v.ends && v.ends < v.starts) return f.error('ends', 'The last day is before the first day.');
        if (who.problem()) return who.fail(who.problem());
        const body = { title: v.title, text: v.text, style: v.style, target: v.target, button_label: v.target ? v.button_label : '', places: v.places, starts: v.starts, ends: v.ends, audience: who.get() };
        try {
          const r = banner ? await api.patch('/api/banners/' + banner.id, body) : await api.post('/api/banners', body);
          ui.toast(banner ? 'Banner saved' : 'Banner started');
          panel.close();
          done(r);
        } catch (err) {
          if (err.code === 'cancelled') return null;
          const at = { bad_title: 'title', bad_text: 'text', bad_button: 'button_label', bad_opens: 'target', bad_places: 'places', bad_date: 'ends' }[err.code];
          if (AUDIENCE_CODES.includes(err.code)) who.fail(err.message); else if (at) f.error(at, err.message); else f.fail(err.message);
        }
        return null;
      } }),
      ui.btn('Cancel', { onclick: () => panel.close() }),
    ],
  });
}

export async function page(ctx) {
  let data = await api.get('/api/banners');
  const root = h('div', { class: 'page' });
  const canEdit = can('config.sign');
  let show = ctx.query.get('show') || 'open';
  const take = (r) => { data = { ...r, choices: r.choices || data.choices }; draw(); };
  const reload = async () => { data = await api.get('/api/banners?fresh=1'); draw(); };

  async function endNow(b) {
    const ok = await ui.confirm({ title: 'End this banner now?', danger: true, confirm: 'End now',
      text: h('span', null, h('b', null, b.title), ' disappears from every computer the next time it asks. An ended banner cannot be started again; make a new one instead.') });
    if (!ok) return;
    try { take(await api.post('/api/banners/' + b.id + '/end')); ui.toast('Banner ended'); } catch (err) { if (err.code !== 'cancelled') ui.fail(err); }
  }

  function table() {
    const rows = data.banners.filter((b) => show === 'all' || (show === 'open' ? b.state !== 'ended' : b.state === show));
    const columns = [
      { key: 'title', label: 'Banner', value: (b) => b.title.toLowerCase(), wrap: true, render: (b) => strip(b) },
      { key: 'where', label: 'Shows on', wrap: true, render: (b) => h('span', null, b.places.map((p) => PLACE[p] || p).join(', '), b.target_label ? h('span', { class: 'sub' }, 'Button opens: ' + b.target_label) : null) },
      { key: 'whom', label: 'For', value: (b) => b.audience.kind, render: (b) => audienceCell(b.audience) },
      { key: 'days', label: 'Days', wrap: true, value: (b) => b.ends || '9999', render: (b) => h('span', null, days(b), b.ended_at ? h('span', { class: 'sub' }, 'Ended by hand ' + dateTime(b.ended_at)) : null) },
      { key: 'state', label: 'State', value: (b) => b.state, render: (b) => ui.status(...STATE[b.state]) },
    ];
    if (canEdit) {
      columns.push({ key: 'do', label: '', render: (b) => (b.state === 'ended' ? '' : h('span', { class: 'rowbtns' },
        ui.btn('Change', { sm: true, attrs: { 'aria-label': 'Change ' + b.title, 'data-focus': 'change:' + b.id }, onclick: () => bannerPanel(data, b, take) }),
        ui.btn('End now', { sm: true, danger: true, attrs: { 'aria-label': 'End ' + b.title + ' now', 'data-focus': 'end:' + b.id }, onclick: () => endNow(b) }))) });
    }
    return h('div', { class: 'bannertable' }, ui.dataTable({ id: 'banners', rows, pageSize: 25,
      empty: ui.empty('flag', show === 'ended' ? 'No banner has ended yet' : 'No banner is running',
        canEdit ? 'Start one with New banner: for example a strip on the plans screen that points to a running offer.' : 'A super administrator can start one.'),
      columns }).node);
  }

  function draw() {
    const c = data.counts;
    clear(root,
      ui.crumbs([{ label: 'Dashboard', href: '#/' }, { label: 'Banners' }]),
      ui.titlebar('Banners', 'A strip that draws attention', 'A banner is a short strip on the plans screen, the licence screen or the desktop: for everyone, for some groups or for one person, for the days you choose. Its button can open the plans, the purchase of one edition or the notices, and never a web address.'),
      canEdit ? null : ui.banner('info', 'Only a super administrator can start and change banners.'),
      ui.banner('info', h('b', null, 'Not on computers yet. '), 'Banners reach a computer through the website. Until the website passes them on, they are kept here and shown to nobody.'),
      h('div', { class: 'kpiwrap' }, h('div', { class: 'kpis n4' },
        ui.tile('Running now', c.active, c.active ? 'ok' : null), ui.tile('Coming up', c.scheduled, 'info'), ui.tile('Ended', c.ended))),
      ui.cmdbar([canEdit && { icon: 'plus', label: 'New banner', onclick: () => bannerPanel(data, null, take) },
        '|', { icon: 'refresh', label: 'Refresh', onclick: reload }]),
      h('div', { class: 'section' },
        ui.tabs([{ id: 'open', label: 'Running and coming up', count: c.active + c.scheduled || null }, { id: 'ended', label: 'Ended', count: c.ended || null }, { id: 'all', label: 'All' }],
          (t) => { show = t; draw(); }, show).node,
        table()));
  }

  draw();
  return root;
}
