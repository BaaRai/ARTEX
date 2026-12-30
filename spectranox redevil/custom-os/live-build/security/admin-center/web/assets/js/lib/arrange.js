// A list somebody puts in their own order and hides parts of: the menu, the cards of the
// dashboard. Rows move with the buttons (keyboard and touch) or by dragging (mouse).
import { h, icon, clear } from './dom.js';

// groups: [{id, label, movable, items: [{id, label, sub, icon, hidden, fixed, extra}]}]
// opts.onChange(groups) is called after every change with the new arrangement.
export function arrangeList(groups, opts = {}) {
  const state = groups.map((g) => ({ ...g, items: g.items.map((item) => ({ ...item })) }));
  const node = h('div', { class: 'reorder' });
  let dragged = null;
  let refocus = null;                       // the button that was used: it gets the keyboard back after the list is redrawn

  const changed = () => { draw(); if (opts.onChange) opts.onChange(state); };
  const move = (list, from, to) => {
    if (to < 0 || to >= list.length) return;
    const [x] = list.splice(from, 1);
    list.splice(to, 0, x);
    changed();
  };
  const small = (name, label, onclick, disabled, pressed, key) => h('button', {
    class: 'iconbtn sm' + (pressed === undefined ? ' bare' : ''), type: 'button', 'aria-label': label, title: label, disabled: !!disabled,
    'aria-pressed': pressed === undefined ? null : String(pressed), 'data-k': key, onclick: () => { refocus = key; onclick(); },
  }, icon(name, 15));

  const draw = () => {
    const out = [];
    state.forEach((group, gi) => {
      if (group.label) {
        out.push(h('div', { class: 'row group' }, h('span', { class: 't caps' }, group.label),
          group.movable === false ? null : small('up', 'Move the group ' + group.label + ' up', () => move(state, gi, gi - 1), gi === 0, undefined, 'g.' + group.id + '.up'),
          group.movable === false ? null : small('down', 'Move the group ' + group.label + ' down', () => move(state, gi, gi + 1), gi === state.length - 1, undefined, 'g.' + group.id + '.down')));
      }
      group.items.forEach((item, i) => {
        const row = h('div', { class: 'row' + (item.hidden ? ' off' : ''), draggable: 'true' },
          h('span', { class: 'faint' }, icon('grip', 16)),
          item.icon ? h('span', { class: 'icontile' }, icon(item.icon, 17)) : null,
          h('span', { class: 't' }, item.label, item.sub ? h('small', null, item.sub) : null),
          item.extra ? item.extra(item, changed) : null,
          small('up', 'Move ' + item.label + ' up', () => move(group.items, i, i - 1), i === 0, undefined, item.id + '.up'),
          small('down', 'Move ' + item.label + ' down', () => move(group.items, i, i + 1), i === group.items.length - 1, undefined, item.id + '.down'),
          item.fixed ? null : small(item.hidden ? 'eyeoff' : 'eye', item.hidden ? 'Show ' + item.label : 'Hide ' + item.label, () => { item.hidden = !item.hidden; changed(); }, false, !item.hidden, item.id + '.eye'));
        row.addEventListener('dragstart', (e) => { dragged = { gi, i }; row.classList.add('dragging'); e.dataTransfer.effectAllowed = 'move'; e.dataTransfer.setData('text/plain', item.id); });
        row.addEventListener('dragend', () => { dragged = null; row.classList.remove('dragging'); });
        row.addEventListener('dragover', (e) => { if (dragged && dragged.gi === gi) { e.preventDefault(); row.classList.add('over'); } });
        row.addEventListener('dragleave', () => row.classList.remove('over'));
        row.addEventListener('drop', (e) => {
          e.preventDefault();
          row.classList.remove('over');
          if (!dragged || dragged.gi !== gi || dragged.i === i) return;
          const from = dragged.i;
          dragged = null;
          move(group.items, from, i);
        });
        out.push(row);
      });
    });
    clear(node, out);
    if (refocus) {
      const key = refocus;
      refocus = null;
      let target = node.querySelector('[data-k="' + key + '"]');
      if (target && target.disabled) target = node.querySelector('[data-k="' + key.replace(/\.(up|down)$/, (m) => (m === '.up' ? '.down' : '.up')) + '"]');
      if (target) target.focus();
    }
  };
  draw();
  return { node, get: () => state };
}
