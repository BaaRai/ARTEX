// Building the page. Everything that came from the server or from a device is put into the page as
// TEXT (textContent, attribute values), never as markup, so nothing a device reports can run here.

const SVG = 'http://www.w3.org/2000/svg';

export function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  if (props) {
    for (const [key, value] of Object.entries(props)) {
      if (value === null || value === undefined || value === false) continue;
      if (key === 'class') el.className = value;
      else if (key === 'text') el.textContent = value;
      else if (key === 'dataset') Object.assign(el.dataset, value);
      else if (key.startsWith('on') && typeof value === 'function') el.addEventListener(key.slice(2), value);
      else if (key === 'for') el.htmlFor = value;
      else if (key === 'value' || key === 'checked' || key === 'disabled' || key === 'selected' || key === 'readOnly') el[key] = value;
      else if (value === true) el.setAttribute(key, '');
      else el.setAttribute(key, String(value));
    }
  }
  add(el, kids);
  return el;
}

export function add(el, kids) {
  for (const kid of kids) {
    if (kid === null || kid === undefined || kid === false) continue;
    if (Array.isArray(kid)) add(el, kid);
    else if (kid instanceof Node) el.appendChild(kid);
    else el.appendChild(document.createTextNode(String(kid)));
  }
  return el;
}

// Parts of a page are drawn again after a change. If the keyboard focus was on something inside
// the part that is redrawn, the same control of the new drawing gets it, so nobody who works
// without a mouse is thrown back to the top of the page by a sort, a tab or a refresh.
const FOCUSABLE = 'button, a[href], input, select, textarea, summary, [tabindex]';

export function focusName(el) {
  if (!el || !el.getAttribute) return '';
  const own = el.getAttribute('data-focus') || el.getAttribute('aria-label');
  if (own) return own;
  if (el.labels && el.labels[0]) return el.labels[0].textContent.trim();
  if (el.matches('input, select, textarea')) return el.getAttribute('placeholder') || el.getAttribute('name') || '';
  return (el.textContent || '').trim().slice(0, 80);
}

function rememberFocus(container) {
  const active = document.activeElement;
  if (!active || active === document.body || active === container || !container.contains(active)) return null;
  const name = focusName(active);
  if (!name) return null;
  const same = [...container.querySelectorAll(FOCUSABLE)].filter((el) => el.tagName === active.tagName && focusName(el) === name);
  return { name, tag: active.tagName, index: Math.max(0, same.indexOf(active)) };
}

// The control with this name inside the container (the n-th of them when several share it).
export function findByFocusName(container, name, tag, index = 0) {
  const same = [...container.querySelectorAll(FOCUSABLE)].filter((el) => !el.disabled && (!tag || el.tagName === tag) && focusName(el) === name);
  return same[Math.min(index, same.length - 1)] || null;
}

export function clear(el, ...kids) {
  const memo = rememberFocus(el);
  el.replaceChildren();
  add(el, kids);
  if (memo && el.isConnected) {
    // The same control of the new drawing; when it is gone (a "Close" that became "Reopen"), the
    // page or panel it was in, so the next Tab continues there and not at the top of the document.
    const target = findByFocusName(el, memo.name, memo.tag, memo.index) || el.closest('[tabindex]');
    if (target) target.focus({ preventScroll: true });
  }
  return el;
}

// Icons: drawn here as plain line shapes, 24 by 24.
const ICONS = {
  home: ['M3 11.5 12 4l9 7.5', 'M5.5 10v9.5h13V10', 'M10 19.5v-5h4v5'],
  user: ['M12 4.4a3.6 3.6 0 1 0 0 7.2 3.6 3.6 0 0 0 0-7.2Z', 'M4.5 20c.6-3.6 3.6-5.6 7.5-5.6s6.900 2 7.500 5.600'],
  users: ['M9 5a3.200 3.200 0 1 0 0 6.400A3.200 3.200 0 0 0 9 5Z', 'M2.800 19.500c.500-3.200 3-5 6.200-5s5.700 1.800 6.200 5', 'M16 5.400a3 3 0 0 1 0 5.800', 'M17.600 14.800c2 .500 3.300 2.200 3.700 4.700'],
  building: ['M5 20.500V4.500h9v16', 'M14 9.500h5v11', 'M3 20.500h18', 'M8 8h3M8 11.500h3M8 15h3'],
  layers: ['M12 3.500 3.500 8l8.500 4.500L20.500 8 12 3.500Z', 'M3.500 12l8.500 4.500 8.500-4.500', 'M3.500 16l8.500 4.500 8.500-4.500'],
  key: ['M8 14.500a3.500 3.500 0 1 0 0-7 3.500 3.500 0 0 0 0 7Z', 'M11.500 11H21', 'M17.500 11v3', 'M20.500 11v2'],
  device: ['M3.500 5h17v11h-17z', 'M8.500 20h7', 'M12 16v4'],
  shield: ['M12 3.500 5 6v5.500c0 4.300 2.900 7.300 7 9 4.100-1.700 7-4.700 7-9V6l-7-2.500Z', 'M9 12l2.200 2.200L15.200 10'],
  bell: ['M6 16.500V11a6 6 0 1 1 12 0v5.500l1.500 2h-15l1.500-2Z', 'M10 20.500a2.200 2.200 0 0 0 4 0'],
  box: ['M12 3.500 20 7.500v9l-8 4-8-4v-9l8-4Z', 'M4 7.500l8 4 8-4', 'M12 11.500v9'],
  chart: ['M4 20V4', 'M4 20h16', 'M8 16v-4', 'M12 16V8', 'M16 16v-6'],
  list: ['M8 6h12M8 12h12M8 18h12', 'M4 6h.010M4 12h.010M4 18h.010'],
  admin: ['M10 4.500a3.400 3.400 0 1 0 0 6.800 3.400 3.400 0 0 0 0-6.800Z', 'M3.500 20c.500-3.400 3-5.400 6.500-5.400 1 0 1.900.150 2.700.450', 'M17.500 13l3.500 1.300v2.600c0 2-1.400 3.400-3.500 4.200-2.100-.800-3.500-2.200-3.500-4.200v-2.600l3.500-1.300Z'],
  settings: ['M4 7h10.200M17.800 7H20M4 12h4.200M11.800 12H20M4 17h12.200M19.800 17H20', 'M16 5.200a1.800 1.800 0 1 0 0 3.600 1.800 1.800 0 0 0 0-3.600Z', 'M10 10.200a1.800 1.800 0 1 0 0 3.600 1.800 1.800 0 0 0 0-3.600Z', 'M18 15.200a1.800 1.800 0 1 0 0 3.600 1.800 1.800 0 0 0 0-3.600Z'],
  search: ['M10.500 4a6.500 6.500 0 1 0 0 13 6.500 6.500 0 0 0 0-13Z', 'M15.500 15.500 20 20'],
  plus: ['M12 5v14M5 12h14'],
  refresh: ['M19.500 12a7.500 7.500 0 1 1-2.200-5.300', 'M19.500 4.500v4h-4'],
  download: ['M12 4v11', 'M7.500 11 12 15.500 16.500 11', 'M5 19.500h14'],
  upload: ['M12 15.500V4.500', 'M7.500 9 12 4.500 16.500 9', 'M5 19.500h14'],
  edit: ['M4.500 19.500l1-4L16 5l3 3L8.500 18.500l-4 1Z', 'M14 7l3 3'],
  trash: ['M5 7h14', 'M9.500 7V4.500h5V7', 'M6.500 7l.800 12.500h9.400L17.500 7', 'M10 10.500v6M14 10.500v6'],
  more: ['M6 12h.010M12 12h.010M18 12h.010'],
  close: ['M6 6l12 12M18 6 6 18'],
  check: ['M5 12.500l4.500 4.500L19 7.500'],
  ok: ['M12 3.500a8.500 8.500 0 1 0 0 17 8.500 8.500 0 0 0 0-17Z', 'M8.500 12.200l2.400 2.400 4.600-4.800'],
  warning: ['M12 4 21 19.500H3L12 4Z', 'M12 10v4.500', 'M12 17h.010'],
  info: ['M12 3.500a8.500 8.500 0 1 0 0 17 8.500 8.500 0 0 0 0-17Z', 'M12 11v5.500', 'M12 7.800h.010'],
  block: ['M12 3.500a8.500 8.500 0 1 0 0 17 8.500 8.500 0 0 0 0-17Z', 'M6.200 6.200l11.600 11.600'],
  error: ['M12 3.500a8.500 8.500 0 1 0 0 17 8.500 8.500 0 0 0 0-17Z', 'M9 9l6 6M15 9l-6 6'],
  pause: ['M12 3.500a8.500 8.500 0 1 0 0 17 8.500 8.500 0 0 0 0-17Z', 'M10 8.500v7M14 8.500v7'],
  play: ['M8 5.500v13l10-6.500-10-6.500Z'],
  lock: ['M6.500 11h11v9h-11z', 'M8.500 11V8a3.500 3.500 0 0 1 7 0v3'],
  copy: ['M9 9h10.500v11H9z', 'M5 15.500V4.500h10'],
  eye: ['M2.500 12s3.500-6.500 9.500-6.500 9.500 6.500 9.500 6.500-3.500 6.500-9.500 6.500S2.500 12 2.500 12Z', 'M12 9.200a2.800 2.800 0 1 0 0 5.600 2.800 2.800 0 0 0 0-5.600Z'],
  filter: ['M4 5.500h16l-6 7.500v5.500l-4 2V13L4 5.500Z'],
  right: ['M9.500 5.500 16 12l-6.500 6.500'],
  down: ['M5.500 9.500 12 16l6.500-6.500'],
  left: ['M14.500 5.500 8 12l6.500 6.500'],
  collapse: ['M11 6l-6 6 6 6M18 6l-6 6 6 6'],
  expand: ['M13 6l6 6-6 6M6 6l6 6-6 6'],
  external: ['M14 4.500h5.500V10', 'M19.500 4.500 11 13', 'M17 14v5.500H4.500V7H10'],
  clock: ['M12 3.500a8.500 8.500 0 1 0 0 17 8.500 8.500 0 0 0 0-17Z', 'M12 7.500V12l3 2'],
  sync: ['M4.500 9a7.500 7.500 0 0 1 13.300-3', 'M18 3v3.500h-3.500', 'M19.500 15a7.500 7.500 0 0 1-13.300 3', 'M6 21v-3.500h3.500'],
  mail: ['M3.500 6h17v12h-17z', 'M3.500 7l8.500 6 8.500-6'],
  phone: ['M8 3.500h8v17H8z', 'M11 17.500h2'],
  signout: ['M14 4.500H5.500v15H14', 'M10 12h10.500', 'M17 8.500l3.500 3.500-3.500 3.500'],
  help: ['M12 3.500a8.500 8.500 0 1 0 0 17 8.500 8.500 0 0 0 0-17Z', 'M9.500 9.500a2.500 2.500 0 1 1 3.500 2.300c-.700.400-1 .900-1 1.700', 'M12 16.800h.010'],
  coins: ['M12 5c4 0 7 1.100 7 2.500S16 10 12 10 5 8.900 5 7.500 8 5 12 5Z', 'M5 7.500V12c0 1.400 3 2.500 7 2.500s7-1.100 7-2.500V7.500', 'M5 12v4.500C5 17.900 8 19 12 19s7-1.100 7-2.500V12'],
  target: ['M12 3.500a8.500 8.500 0 1 0 0 17 8.500 8.500 0 0 0 0-17Z', 'M12 8.500a3.500 3.500 0 1 0 0 7 3.500 3.500 0 0 0 0-7Z', 'M12 1.500v3M12 19.500v3M1.500 12h3M19.500 12h3'],
  link: ['M10 14a4 4 0 0 0 5.700 0l3-3a4 4 0 0 0-5.700-5.700l-1 1', 'M14 10a4 4 0 0 0-5.700 0l-3 3a4 4 0 0 0 5.700 5.700l1-1'],
  send: ['M4 12 20 4.500l-5 15.500-3.500-6.500L4 12Z'],
  globe: ['M12 3.500a8.500 8.500 0 1 0 0 17 8.500 8.500 0 0 0 0-17Z', 'M3.500 12h17', 'M12 3.500c2.500 2.500 3.800 5.300 3.800 8.500s-1.300 6-3.800 8.500c-2.500-2.500-3.800-5.300-3.800-8.500s1.300-6 3.800-8.500Z'],
  megaphone: ['M4 10v4h3l8 4.500v-13L7 10H4Z', 'M18 9.500a3.500 3.500 0 0 1 0 5'],
  switch: ['M3.500 8.500h11', 'M11.500 5.500l3 3-3 3', 'M20.500 15.500h-11', 'M12.500 12.500l-3 3 3 3'],
  menu: ['M4 6.500h16M4 12h16M4 17.500h16'],
  sidebar: ['M4 5h16v14H4z', 'M9.500 5v14', 'M6.200 8.500h1.200M6.200 11.500h1.200'],
  dashboard: ['M4 4.500h7v7H4z', 'M13 4.500h7v4.500h-7z', 'M13 11.500h7v8h-7z', 'M4 14h7v5.500H4z'],
  sun: ['M12 7.500a4.500 4.500 0 1 0 0 9 4.500 4.500 0 0 0 0-9Z', 'M12 2.500v2M12 19.500v2M4.600 4.600l1.400 1.400M18 18l1.400 1.400M2.500 12h2M19.500 12h2M4.600 19.400 6 18M18 6l1.400-1.400'],
  moon: ['M19.500 14.200A8 8 0 0 1 9.800 4.500a7.800 7.800 0 1 0 9.700 9.700Z'],
  radar: ['M12 3.500 5 6v5.500c0 4.300 2.900 7.300 7 9 4.100-1.700 7-4.700 7-9V6l-7-2.500Z', 'M12 8.500v4.200', 'M12 15.600h.010'],
  pulse: ['M3 12h4l2.500-6.500 4 13L16 12h5'],
  plug: ['M9 3.500v4.500M15 3.500v4.500', 'M6.500 8h11v3.500a5.500 5.500 0 0 1-11 0V8Z', 'M12 17v3.500'],
  sliders: ['M5 4.500v6M5 14.500v5', 'M12 4.500v3M12 11.500v8', 'M19 4.500v9M19 17.500v2', 'M3 10.500h4M10 7.500h4M17 13.500h4'],
  palette: ['M12 3.500a8.500 8.500 0 1 0 0 17c1.300 0 2-.900 2-2 0-1.300-1-1.700-1-2.800 0-1 .800-1.700 1.800-1.700H17a3.500 3.500 0 0 0 3.500-3.500c0-3.900-3.800-7-8.500-7Z', 'M7.800 11.500h.010M10 7.800h.010M14.500 7.800h.010'],
  grip: ['M9 6h.010M9 12h.010M9 18h.010M15 6h.010M15 12h.010M15 18h.010'],
  up: ['M5.500 14.500 12 8l6.500 6.500'],
  eyeoff: ['M4 4l16 16', 'M9.900 5.800A9.800 9.800 0 0 1 12 5.500c6 0 9.500 6.500 9.500 6.500a17 17 0 0 1-3 3.800', 'M6.300 7.800A16.500 16.500 0 0 0 2.500 12s3.500 6.500 9.500 6.500c1.600 0 3-.400 4.300-1', 'M10 10a2.800 2.800 0 0 0 4 4'],
  columns: ['M4 5h16v14H4z', 'M9.300 5v14M14.700 5v14'],
  pin: ['M9 4.500h6l-1 5 3 3.500H7l3-3.500-1-5Z', 'M12 13v7'],
  bolt: ['M13 3 5 13.500h6L10.500 21 19 10.500h-6L13 3Z'],
  flag: ['M5.500 21V4', 'M5.500 4.500h11l-2 4 2 4h-11'],
  history: ['M4.500 12a7.500 7.500 0 1 0 2.200-5.300', 'M4.500 4.500v4h4', 'M12 8v4.200l2.800 1.800'],
  inbox: ['M4 13.500 6.500 5h11L20 13.500V19H4v-5.500Z', 'M4 13.500h4.500l1 2h5l1-2H20'],
  wand: ['M5 19 16 8', 'M14.500 4.500v3M13 6h3', 'M19 10v3M17.500 11.500h3', 'M8 4.500v2M7 5.500h2'],
  enter: ['M19 5.500v6.500a2 2 0 0 1-2 2H5.500', 'M9 10.500 5.500 14 9 17.500'],
};

export function icon(name, size = 18) {
  const svg = document.createElementNS(SVG, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('width', size);
  svg.setAttribute('height', size);
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', name === 'more' || name === 'list' || name === 'grip' ? '2.6' : '1.85');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  for (const d of ICONS[name] || ICONS.info) {
    const path = document.createElementNS(SVG, 'path');
    path.setAttribute('d', d);
    svg.appendChild(path);
  }
  return svg;
}
