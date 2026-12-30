// The menu: what is in it, and how one administrator has arranged it for themself.
//
// The built-in order is below. An administrator can move items inside their group, move whole
// groups, hide items, and choose which four sit on the tab bar of a phone. That arrangement is
// kept on the server (lib/prefs.js), so the menu on a desk and the tab bar on a phone follow the
// same choice. Hiding is about tidiness only: a hidden page still opens from search and links,
// and what somebody may see is decided by their role on the server.
import { can } from './state.js';
import { prefs } from './prefs.js';

export const GROUPS = [
  { id: 'overview', label: 'Overview', items: [
    { id: 'home', label: 'Dashboard', short: 'Home', icon: 'dashboard', href: '#/' },
    { id: 'security', label: 'Security alerts', short: 'Alerts', icon: 'radar', href: '#/security', perm: 'soc.read', badge: 'alerts' },
  ] },
  { id: 'licensing', label: 'Licensing', items: [
    { id: 'licenses', label: 'Licences', icon: 'key', href: '#/licenses', perm: 'licenses.read' },
    { id: 'devices', label: 'Devices', icon: 'device', href: '#/devices', perm: 'devices.read' },
    { id: 'credits', label: 'Credits', icon: 'coins', href: '#/credits', perm: 'licenses.read' },
  ] },
  { id: 'sales', label: 'Plans and offers', items: [
    { id: 'plans', label: 'Plans', icon: 'list', href: '#/plans', perm: 'licenses.read' },
    { id: 'offers', label: 'Offers', icon: 'bolt', href: '#/offers', perm: 'licenses.read' },
    { id: 'banners', label: 'Banners', icon: 'flag', href: '#/banners', perm: 'licenses.read' },
    { id: 'audiences', label: 'Audiences', short: 'Groups', icon: 'users', href: '#/audiences', perm: 'licenses.read' },
  ] },
  { id: 'people', label: 'People', items: [
    { id: 'users', label: 'Users', icon: 'user', href: '#/users', perm: 'directory.read' },
    { id: 'orgs', label: 'Organisations', short: 'Orgs', icon: 'building', href: '#/orgs', perm: 'directory.read' },
    { id: 'groups', label: 'Groups', icon: 'layers', href: '#/groups', perm: 'directory.read' },
  ] },
  { id: 'protection', label: 'Protection', items: [
    { id: 'guardrails', label: 'Guardrails', icon: 'shield', href: '#/guardrails', perm: 'guardrails.read' },
    { id: 'notices', label: 'Notices', icon: 'megaphone', href: '#/notices', perm: 'licenses.read' },
  ] },
  { id: 'soc', label: 'Security operations', items: [
    { id: 'events', label: 'Security events', short: 'Events', icon: 'pulse', href: '#/security/events', perm: 'soc.read' },
    { id: 'rules', label: 'Detection rules', short: 'Rules', icon: 'sliders', href: '#/security/rules', perm: 'soc.read' },
    { id: 'connectors', label: 'SIEM connectors', short: 'SIEM', icon: 'plug', href: '#/security/connectors', perm: 'soc.manage' },
  ] },
  { id: 'service', label: 'Service', items: [
    { id: 'catalog', label: 'Models and updates', short: 'Updates', icon: 'box', href: '#/catalog', perm: 'licenses.read' },
    { id: 'reports', label: 'Device reports', short: 'Reports', icon: 'chart', href: '#/reports', perm: 'reports.read' },
    { id: 'website', label: 'Website', short: 'Website', icon: 'globe', href: '#/website', perm: 'settings.manage' },
  ] },
  { id: 'admin', label: 'Administration', items: [
    { id: 'audit', label: 'Audit log', short: 'Audit', icon: 'history', href: '#/audit', perm: 'audit.read' },
    { id: 'admins', label: 'Administrators', short: 'Admins', icon: 'admin', href: '#/admins', perm: 'admins.manage' },
    { id: 'roles', label: 'Roles', icon: 'lock', href: '#/roles' },
    { id: 'settings', label: 'Settings', icon: 'settings', href: '#/settings', perm: 'settings.manage' },
    { id: 'personalise', label: 'Personalise', short: 'Look', icon: 'palette', href: '#/personalise' },
  ] },
];

export const ALL = GROUPS.flatMap((g) => g.items.map((item) => ({ ...item, group: g.id })));
const BAR_DEFAULT = ['home', 'security', 'licenses', 'devices'];

export function allowed(item) {
  return !item.perm || can(item.perm);
}

function byOrder(list, order, key) {
  const at = new Map(order.map((id, i) => [id, i]));
  return list.map((x, i) => [x, at.has(key(x)) ? at.get(key(x)) : 1000 + i]).sort((a, b) => a[1] - b[1]).map((pair) => pair[0]);
}

// Every group with every item this administrator may open, in their order. Each item says
// whether they have hidden it.
export function arranged() {
  const p = prefs().nav;
  const hidden = new Set(p.hidden);
  const groups = byOrder(GROUPS, p.order, (g) => 'g.' + g.id);
  return groups.map((g) => ({
    id: g.id, label: g.label,
    items: byOrder(g.items.filter(allowed), p.order, (item) => item.id).map((item) => ({ ...item, group: g.id, hidden: hidden.has(item.id) })),
  })).filter((g) => g.items.length);
}

// What the menu shows.
export function visible() {
  return arranged().map((g) => ({ ...g, items: g.items.filter((item) => !item.hidden) })).filter((g) => g.items.length);
}

// The four of the phone's tab bar: the administrator's own choice, else the first ones they can open.
export function bar() {
  const mine = prefs().nav.bar.map((id) => ALL.find((item) => item.id === id)).filter((item) => item && allowed(item));
  if (mine.length) return mine.slice(0, 4);
  const first = BAR_DEFAULT.map((id) => ALL.find((item) => item.id === id)).filter(allowed);
  for (const g of visible()) for (const item of g.items) if (first.length < 4 && !first.some((x) => x.id === item.id)) first.push(item);
  return first.slice(0, 4);
}

// The order as it is saved: group markers and item ids in one list.
export function orderOf(groups) {
  const out = [];
  for (const g of groups) { out.push('g.' + g.id); for (const item of g.items) out.push(item.id); }
  return out;
}
