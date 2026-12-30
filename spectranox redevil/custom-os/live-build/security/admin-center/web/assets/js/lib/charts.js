// Graphs, drawn as SVG on the console's own look.
//
//   dayChart    one column per day, its parts stacked (severity, edition, outcome...), with a hover
//               card, a keyboard reading (arrow keys), a legend that shows or hides a part and a
//               table view of the same numbers
//   sparkline   a small trend line for a figure tile
//   ranked      horizontal bars, longest first, each with its number
//   period      the 7 / 30 / 90 days control that scopes the graphs below it
//   graphCard   a page's graph: the total, the graph per day and what there was most of, scoped
//               by one period control in the card's header, and folded away when not wanted
//
// Colours come from charts.css by class (the content-security policy blocks inline style
// attributes); a part keeps its colour whatever else is shown or hidden. Numbers are counted per
// local day by the server (GET /api/stats, acenter/stats.py).
import { h, icon, clear } from './dom.js';
import { num, csvCell, downloadText } from './format.js';
import * as api from './api.js';
import { segmented, card, fail } from './ui.js';

const SVG = 'http://www.w3.org/2000/svg';
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const WEEKDAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
// Parts that mean the same thing wherever they appear: red is serious, amber needs a look, blue is routine.
const FIXED = { urgent: 'c-urgent', medium: 'c-medium', low: 'c-low', ok: 'c-low', denied: 'c-medium', failed: 'c-urgent', other: 'c-other' };
export const RANGES = [7, 30, 90];

function svg(tag, attrs, ...kids) {
  const el = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v !== null && v !== undefined && v !== false) el.setAttribute(k, String(v));
  for (const kid of kids.flat()) if (kid !== null && kid !== undefined) el.appendChild(typeof kid === 'string' ? document.createTextNode(kid) : kid);
  return el;
}

// ---------- days ----------
function parts(label) {
  const [y, m, d] = label.split('-').map(Number);
  return { y, m, d, wd: new Date(Date.UTC(y, m - 1, d)).getUTCDay() };
}
export function dayShort(label) { const p = parts(label); return p.d + ' ' + MONTHS[p.m - 1]; }
export function dayLong(label) { const p = parts(label); return WEEKDAYS[p.wd] + ' ' + p.d + ' ' + MONTHS[p.m - 1] + ' ' + p.y; }
export function periodWords(days) { return days === 1 ? 'today' : 'the last ' + days + ' days'; }

// The browser's offset from UTC, in minutes east, for the server to count local days.
export function tz() { return -new Date().getTimezoneOffset(); }
export function statsPath(figures, days, license) {
  return '/api/stats?figures=' + figures.join(',') + '&days=' + days + '&tz=' + tz() + (license ? '&license=' + license : '');
}

// A word that follows a number: [one, many] (or one word for both).
export function word(n, w) { return Array.isArray(w) ? (n === 1 ? w[0] : w[1]) : (w || ''); }

// The change against the period just before: "4 more than the 30 days before", with an arrow.
// rising: 'good' (more is better), 'bad' (more is worse) or nothing (neither).
export function delta(now, before, days, rising, fmt = num) {
  const diff = (now || 0) - (before || 0);
  const tone = !diff || !rising ? 'flat' : ((diff > 0) === (rising === 'good') ? 'good' : 'bad');
  const words = diff ? fmt(Math.abs(diff)) + (diff > 0 ? ' more' : ' fewer') + ' than the ' + days + ' days before'
    : 'the same as the ' + days + ' days before';
  return h('span', { class: 'delta ' + tone, title: fmt(now || 0) + ' now, ' + fmt(before || 0) + ' in the ' + days + ' days before' },
    diff ? icon(diff > 0 ? 'up' : 'down', 14) : null, words);
}

// Colour classes for a figure's parts, in the order the server sends them.
export function colours(series) {
  let n = 0;
  return series.map((x) => FIXED[x.id] || ('c-' + ((n++ % 8) + 1)));
}

function niceStep(rough) {
  if (rough <= 1) return 1;
  const mag = 10 ** Math.floor(Math.log10(rough));
  for (const f of [1, 2, 5, 10]) if (f * mag >= rough) return f * mag;
  return 10 * mag;
}
function scale(max) {
  const step = niceStep(max / 4);
  return { step, top: Math.max(step, Math.ceil(max / step) * step) };
}

// A column whose top corners are rounded (the end of the data) and whose foot is square (the baseline).
function column(x, y, w, hgt, r) {
  if (r <= 0) return `M${x},${y}h${w}v${hgt}h${-w}Z`;
  return `M${x},${y + hgt}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + hgt}Z`;
}

// ---------- the period control ----------
// One control above the graphs it scopes; the choice is kept per page in this browser.
export function storedPeriod(key, fallback = 30) {
  let stored = 0;
  try { stored = Number(localStorage.getItem('spx.period.' + key)); } catch (e) { /* storage blocked */ }
  return RANGES.includes(stored) ? stored : fallback;
}
export function period(key, onchange, fallback = 30) {
  const value = storedPeriod(key, fallback);
  const control = segmented(RANGES.map((d) => ({ id: d, label: d + ' days' })), value, (d) => {
    try { localStorage.setItem('spx.period.' + key, String(d)); } catch (e) { /* private window: not kept */ }
    onchange(d);
  }, false, 'Period');
  control.node.classList.add('period');
  return control;
}

// ---------- the day chart ----------
// opts: unit (what is counted: [one, many]), empty (text when nothing happened), height, format,
//       label (what the graph shows, for screen readers), compact (smaller, for a dashboard card),
//       tools (more buttons for the row beside the Table button).
export function dayChart(opts = {}) {
  const fmt = opts.format || num;
  const height = opts.height || (opts.compact ? 150 : 210);
  const st = { days: [], series: [], cls: [], hidden: new Set(), at: -1, table: false, drawn: false, width: 0, pending: true };
  const legend = h('div', { class: 'legend', role: 'group', 'aria-label': 'Parts shown' });
  const swap = h('button', { class: 'btn sm subtle viewswap', type: 'button', 'aria-pressed': 'false' });
  const live = h('div', { class: 'sr', 'aria-live': 'polite' });
  const tip = h('div', { class: 'tip', hidden: true, 'aria-hidden': 'true' });    // read out by the live line instead
  const plot = h('div', { class: 'plot', tabindex: '0', role: 'group', 'aria-roledescription': 'graph' });
  const table = h('div', { class: 'charttable', hidden: true });
  const node = h('div', { class: 'chart' + (opts.compact ? ' compact' : '') },
    h('div', { class: 'charttop' }, legend, swap, opts.tools || null), plot, table, live);

  const visible = () => st.series.map((x, i) => [x, st.cls[i]]).filter(([x]) => !st.hidden.has(x.id));
  const totalOf = (i, list = visible()) => list.reduce((sum, [x]) => sum + (x.values[i] || 0), 0);
  const everything = () => st.series.reduce((sum, x) => sum + x.values.reduce((a, b) => a + b, 0), 0);

  function drawSwap() {
    clear(swap, icon(st.table ? 'chart' : 'list', 15), st.table ? 'Graph' : 'Table');
    swap.setAttribute('aria-pressed', String(st.table));
    swap.title = st.table ? 'Show the graph' : 'Show the numbers as a table';
  }
  swap.addEventListener('click', () => { st.table = !st.table; drawSwap(); plot.hidden = st.table; table.hidden = !st.table; if (st.table) drawTable(); });

  function drawLegend() {
    clear(legend);
    if (st.series.length < 2) return;
    // Edition names lose their last word in the legend ("Free", "Security"...), so that it fits on
    // one line in half a card; the caption above says "by edition", the hover card and the table
    // keep the full names.
    const short = st.series.every((x) => / Edition$/.test(x.label));
    st.series.forEach((x, i) => {
      const on = !st.hidden.has(x.id);
      legend.appendChild(h('button', {
        type: 'button', class: 'key ' + st.cls[i], 'aria-pressed': String(on),
        title: on ? 'Hide ' + x.label : 'Show ' + x.label,
        onclick: () => {
          if (on && st.hidden.size === st.series.length - 1) return;      // one part always stays
          if (on) st.hidden.add(x.id); else st.hidden.delete(x.id);
          drawLegend(); draw(); if (st.table) drawTable();
        },
      }, h('i', { class: 'sw' }), short ? x.label.replace(/ Edition$/, '') : x.label));
    });
  }

  function drawTable() {
    const list = visible();
    const many = list.length > 1;
    const rows = st.days.map((d, i) => [d, i]).reverse();
    clear(table, h('div', { class: 'tablewrap flat' }, h('table', { class: 'grid' },
      h('thead', null, h('tr', null, h('th', null, 'Day'), list.map(([x]) => h('th', { class: 'num' }, x.label)), many ? h('th', { class: 'num' }, 'All') : null)),
      h('tbody', null, rows.map(([d, i]) => h('tr', null, h('td', null, dayLong(d)),
        list.map(([x]) => h('td', { class: 'num' }, fmt(x.values[i] || 0))), many ? h('td', { class: 'num' }, h('b', null, fmt(totalOf(i, list)))) : null))))));
  }

  function words(i) {
    const list = visible();
    const day = (i === st.days.length - 1 ? 'Today, ' : '') + dayLong(st.days[i]);
    const each = list.map(([x]) => x.label + ' ' + fmt(x.values[i] || 0));
    const sum = totalOf(i, list);
    return day + ': ' + (list.length > 1 ? each.join(', ') + '. In all ' + fmt(sum) : fmt(sum) + ' ' + word(sum, opts.unit));
  }

  function showTip(i, geo) {
    st.at = i;
    const list = visible();
    clear(tip, h('div', { class: 'd' }, (i === st.days.length - 1 ? 'Today \u00b7 ' : '') + dayLong(st.days[i])),
      list.slice().reverse().map(([x, cls]) => h('div', { class: 'r ' + cls + ((x.values[i] || 0) ? '' : ' zero') }, h('i', { class: 'sw' }), h('b', null, fmt(x.values[i] || 0)), h('span', null, list.length > 1 || !opts.unit ? x.label : word(x.values[i] || 0, opts.unit)))),
      list.length > 1 ? h('div', { class: 'r sum' }, h('i', { class: 'sw none' }), h('b', null, fmt(totalOf(i, list))), h('span', null, 'in all')) : null);
    tip.hidden = false;
    const cx = geo.left + geo.step * (i + 0.5);
    const room = plot.clientWidth;
    const w = tip.offsetWidth || 170;
    let left = cx + geo.step / 2 + 10;
    if (left + w > room - 4) left = cx - geo.step / 2 - 10 - w;
    tip.style.left = Math.max(4, left) + 'px';
    tip.style.top = Math.max(0, geo.top - 4) + 'px';
    const band = plot.querySelector('.band');
    if (band) { band.setAttribute('x', String(geo.left + geo.step * i)); band.setAttribute('visibility', 'visible'); }
  }
  function hideTip() {
    st.at = -1;
    tip.hidden = true;
    const band = plot.querySelector('.band');
    if (band) band.setAttribute('visibility', 'hidden');
  }

  let geo = null;
  function draw() {
    // Drawn once the graph has its width on the page; until then the resize watch waits for it.
    const width = Math.floor(plot.clientWidth);
    if (!width) { st.pending = true; return; }
    st.pending = false;
    st.width = width;
    const list = visible();
    const n = st.days.length;
    if (!n) { clear(plot); return; }
    const totals = st.days.map((_, i) => totalOf(i, list));
    const { step, top } = scale(Math.max(0, ...totals));
    const marks = [];
    for (let v = 0; v <= top; v += step) marks.push(v);
    const left = Math.max(...marks.map((v) => fmt(v).length)) * 7 + 12;
    const m = { l: left, r: 4, t: 8, b: 24 };
    const pw = width - m.l - m.r;
    const ph = height - m.t - m.b;
    const stepX = pw / n;
    const barW = Math.max(2, Math.min(24, Math.floor(stepX * 0.64)));
    const y = (v) => m.t + ph - (v / top) * ph;
    geo = { left: m.l, step: stepX, top: m.t, width: pw };

    const root = svg('svg', { width, height, class: st.drawn ? '' : 'rise', 'aria-hidden': 'true', focusable: 'false' });
    root.style.setProperty('--base', (m.t + ph) + 'px');     // where columns grow from: the baseline
    root.appendChild(svg('rect', { class: 'band', x: m.l, y: m.t, width: stepX, height: ph, rx: 4, visibility: 'hidden' }));
    for (const v of marks) {
      const yy = Math.round(y(v)) + 0.5;
      root.appendChild(svg('line', { class: v === 0 ? 'base' : 'grid', x1: m.l, x2: width - m.r, y1: yy, y2: yy }));
      root.appendChild(svg('text', { class: 'ylab', x: m.l - 8, y: yy + 4, 'text-anchor': 'end' }, fmt(v)));
    }
    const every = Math.max(1, Math.ceil(58 / stepX));
    for (let i = n - 1; i >= 0; i -= every) {
      const cx = m.l + stepX * (i + 0.5);
      const last = i === n - 1;
      if (!last && cx - 22 < m.l - 4) break;
      root.appendChild(svg('text', { class: 'xlab', x: last ? width - m.r : cx, y: height - 6, 'text-anchor': last ? 'end' : 'middle' },
        last ? 'Today' : dayShort(st.days[i])));
    }
    const bars = svg('g', { class: 'cols' });
    for (let i = 0; i < n; i++) {
      const x = Math.round(m.l + stepX * i + (stepX - barW) / 2);
      let base = y(0);
      const filled = list.filter(([ser]) => (ser.values[i] || 0) > 0);
      filled.forEach(([ser, cls], j) => {
        const full = ((ser.values[i] || 0) / top) * ph;
        const gap = j > 0 ? 2 : 0;
        const hgt = Math.max(1.5, full - gap);
        const r = j === filled.length - 1 ? Math.min(4, barW / 2, hgt) : 0;
        bars.appendChild(svg('path', { class: 'bar ' + cls, d: column(x, base - full, barW, hgt, r) }));
        base -= full;
      });
    }
    root.appendChild(bars);
    if (!everything()) {
      root.appendChild(svg('text', { class: 'emptynote', x: m.l + pw / 2, y: m.t + ph / 2, 'text-anchor': 'middle' },
        opts.empty || 'Nothing in this period'));
    }
    clear(plot, root, tip);
    st.drawn = true;
    plot.setAttribute('aria-label', (opts.label || 'Graph') + ', ' + periodWords(n) + '. ' +
      (everything() ? 'In all ' + fmt(everything()) + ' ' + word(everything(), opts.unit) + '. Use the arrow keys to read each day, or show the table.'
        : (opts.empty || 'Nothing in this period') + '.'));
    if (st.at >= 0 && st.at < n) showTip(st.at, geo);
  }

  // Pointer: the whole column (and the space around it) is the target, not only the bar. A tap
  // on a touch screen opens the day's card, which stays until a tap somewhere else.
  const pick = (e) => {
    if (!geo || !st.days.length || st.pending) return;
    const box = plot.getBoundingClientRect();
    const i = Math.floor((e.clientX - box.left - geo.left) / geo.step);
    if (i < 0 || i >= st.days.length) { hideTip(); return; }
    if (i !== st.at) showTip(i, geo);
  };
  plot.addEventListener('pointermove', pick);
  plot.addEventListener('pointerdown', pick);
  plot.addEventListener('pointerleave', (e) => { if (e.pointerType !== 'touch' && document.activeElement !== plot) hideTip(); });
  plot.addEventListener('focus', () => { if (geo && st.days.length && st.at < 0) { showTip(st.days.length - 1, geo); live.textContent = words(st.at); } });
  plot.addEventListener('blur', hideTip);
  plot.addEventListener('keydown', (e) => {
    if (!geo || !st.days.length) return;
    const n = st.days.length;
    let i = st.at < 0 ? n - 1 : st.at;
    if (e.key === 'ArrowLeft') i = Math.max(0, i - 1);
    else if (e.key === 'ArrowRight') i = Math.min(n - 1, i + 1);
    else if (e.key === 'Home') i = 0;
    else if (e.key === 'End') i = n - 1;
    else if (e.key === 'Escape') { hideTip(); return; }
    else return;
    e.preventDefault();
    showTip(i, geo);
    live.textContent = words(i);
  });

  const watch = new ResizeObserver(() => {
    if (!node.isConnected) { watch.disconnect(); return; }
    if (st.days.length && !plot.hidden && (st.pending || Math.floor(plot.clientWidth) !== st.width)) draw();
  });
  watch.observe(plot);
  drawSwap();

  return {
    node,
    // figure: one figure of GET /api/stats ({series: [{id, label, values}]}); days: its day labels.
    set(figure, days) {
      const ids = (figure.series || []).map((x) => x.id).join();
      if (ids !== st.series.map((x) => x.id).join()) st.hidden.clear();
      st.series = figure.series || [];
      st.cls = colours(st.series);
      st.days = days || [];
      if (st.at >= st.days.length) st.at = -1;
      node.classList.remove('loading');
      drawLegend();
      draw();
      if (st.table) drawTable();
    },
    loading(on = true) { node.classList.toggle('loading', on); },
    get total() { return everything(); },
    // The numbers as CSV, oldest day first: the day, each part shown, and (with several) all.
    csv() {
      const list = visible();
      const many = list.length > 1;
      const head = ['day'].concat(list.map(([x]) => x.label), many ? ['all'] : []);
      const rows = st.days.map((d, i) => [d].concat(list.map(([x]) => x.values[i] || 0), many ? [totalOf(i, list)] : []));
      return [head].concat(rows).map((r) => r.map(csvCell).join(',')).join('\n') + '\n';
    },
  };
}

// The day totals of a figure (all its parts together), oldest first.
export function daily(figure) {
  const series = (figure && figure.series) || [];
  if (!series.length) return [];
  return series[0].values.map((_, i) => series.reduce((sum, x) => sum + (x.values[i] || 0), 0));
}

// ---------- the small trend line of a figure tile ----------
// values: one number per day, oldest first. Decorative beside the tile's own words, so it is
// hidden from screen readers; the caption under it says what it shows.
export function sparkline(values, cls = 'c-1') {
  const box = h('div', { class: 'spark ' + cls, 'aria-hidden': 'true' });
  let width = 0;
  const draw = () => {
    width = Math.floor(box.clientWidth);
    if (!width) return;
    const hgt = 34;
    const top = Math.max(1, ...values);
    const n = values.length;
    const x = (i) => 3 + (n > 1 ? (i / (n - 1)) * (width - 8) : (width - 8) / 2);
    const y = (v) => 4 + (hgt - 8) * (1 - v / top);
    const pts = values.map((v, i) => [x(i), y(v)]);
    const line = pts.map(([px, py], i) => (i ? 'L' : 'M') + px.toFixed(1) + ',' + py.toFixed(1)).join('');
    const area = line + `L${x(n - 1).toFixed(1)},${hgt}L${x(0).toFixed(1)},${hgt}Z`;
    const last = pts[pts.length - 1];
    clear(box, svg('svg', { width, height: hgt, focusable: 'false' },
      svg('path', { class: 'sarea', d: area }), svg('path', { class: 'sline', d: line }),
      last ? svg('circle', { class: 'sdot', cx: last[0], cy: last[1], r: 3.5 }) : null));
  };
  const watch = new ResizeObserver(() => {
    if (!box.isConnected) { watch.disconnect(); return; }
    if (Math.floor(box.clientWidth) !== width) draw();
  });
  watch.observe(box);
  return box;
}

// ---------- ranked bars ----------
// rows: [{label, value, href?, sub?}]; the longest bar is the largest value, every bar says its number.
export function ranked(rows, opts = {}) {
  const fmt = opts.format || num;
  const list = rows.filter((r) => r.value > 0).sort((a, b) => b.value - a.value).slice(0, opts.limit || 8);
  if (!list.length) return h('p', { class: 'muted' }, opts.empty || 'Nothing to show.');
  const top = list[0].value;
  return h('div', { class: 'ranked' + (opts.cls ? ' ' + opts.cls : '') }, list.map((r) => {
    const fill = h('i', { class: 'fill' });
    fill.style.setProperty('--w', Math.max(2, (r.value / top) * 100).toFixed(1) + '%');
    const label = r.href ? h('a', { href: r.href, title: r.label }, r.label) : h('span', { title: r.label }, r.label);
    return h('div', { class: 'rank' }, h('div', { class: 'what' }, label, r.sub ? h('small', null, r.sub) : null),
      h('div', { class: 'track' }, fill), h('b', null, fmt(r.value)));
  }));
}

// ---------- a page's graph card ----------
// opts: key (keeps this page's period and folding), title, figure (an id of GET /api/stats),
//       what (words after the total: ["new alert", "new alerts"]), by ("by severity"), unit, empty, label,
//       license (one licence's figures), format, compact (a lower graph, for a list page),
//       rank: {title, empty, href(row), sub(row), limit} for the list beside the graph, from the
//       figure's "top"; rising: 'good' or 'bad' colours the change against the period before.
export function graphCard(opts) {
  let shown = null;
  let chart = null;
  const save = h('button', { class: 'btn sm subtle viewswap', type: 'button', title: 'Download the numbers as a CSV file', disabled: true,
    onclick: () => { if (shown) downloadText('spectranox-' + opts.key + '-' + shown.range + '-days.csv', chart.csv()); } },
  icon('download', 15), 'Export');
  chart = dayChart({ unit: opts.unit, empty: opts.empty, label: opts.label || opts.title, format: opts.format, compact: opts.compact, tools: save });
  const fmt = opts.format || num;
  const total = h('span', { class: 'total' }, '\u2013');
  const words = h('span', { class: 'what' });
  const change = h('span', { class: 'change' });
  const note = h('p', { class: 'graphnote', hidden: true });
  const side = opts.rank ? h('div', { class: 'rankside' }) : null;
  const body = h('div', { class: 'graphsplit' + (side ? '' : ' one') },
    h('div', { class: 'main' }, h('div', { class: 'graphhead' }, total, words, change), note, chart.node), side);
  const foldKey = 'spx.graphs.' + opts.key;
  let folded = false;
  try { folded = localStorage.getItem(foldKey) === 'folded'; } catch (e) { /* storage blocked */ }
  let asked = 0;
  let loaded = 0;
  let node = null;
  const load = async (days) => {
    const mine = ++asked;
    chart.loading(true);
    try {
      const data = await api.get(statsPath([opts.figure], days, opts.license));
      if (mine !== asked) return;
      const fig = data.figures[opts.figure];
      if (!fig) { node.remove(); return; }              // this role may not see what it counts
      loaded = days;
      shown = data;
      save.disabled = false;
      total.textContent = fmt(fig.total);
      words.textContent = word(fig.total, opts.what || opts.unit) + (opts.by ? ' ' + opts.by : '') + ' in ' + periodWords(data.range);
      clear(change, delta(fig.total, fig.before, data.range, opts.rising, fmt));
      note.hidden = !fig.problem;
      note.textContent = fig.problem ? 'Device reports could not be read, so only this console\u2019s events are counted: ' + fig.problem : '';
      chart.set(fig, data.days);
      if (side) {
        clear(side, h('h3', null, opts.rank.title), ranked((fig.top || []).map((r) => ({ label: r.label, value: r.value,
          href: opts.rank.href ? opts.rank.href(r) : null, sub: opts.rank.sub ? opts.rank.sub(r) : null })),
          { empty: opts.rank.empty, format: fmt, limit: opts.rank.limit || 6 }));
      }
    } catch (err) {
      chart.loading(false);
      fail(err);
    }
  };
  const control = period(opts.key, load);
  const fold = h('button', { class: 'iconbtn', type: 'button' });
  const drawFold = () => {
    clear(fold, icon(folded ? 'down' : 'up', 18));
    fold.setAttribute('aria-expanded', String(!folded));
    fold.setAttribute('aria-label', folded ? 'Show the graph' : 'Fold the graph away');
    fold.title = fold.getAttribute('aria-label');
    body.hidden = folded;
    control.node.hidden = folded;
    node.classList.toggle('folded', folded);
  };
  fold.addEventListener('click', () => {
    folded = !folded;
    try { localStorage.setItem(foldKey, folded ? 'folded' : 'open'); } catch (e) { /* not kept */ }
    drawFold();
    if (!folded && loaded !== control.get()) load(control.get());
  });
  node = card(opts.title, body, { w: 12, tools: [control.node, fold] });
  node.classList.add('graphcard');
  drawFold();
  if (!folded) load(control.get());
  return { node, reload: () => { if (!folded) load(control.get()); } };
}
