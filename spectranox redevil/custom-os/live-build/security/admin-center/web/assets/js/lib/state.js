// What every page needs to know about the person signed in, and how to move between pages.

export const state = { session: null, notice: '' };

export function can(permission) {
  return !!(state.session && state.session.permissions && state.session.permissions.includes(permission));
}

export function go(hash) {
  if (window.location.hash === hash) window.dispatchEvent(new HashChangeEvent('hashchange'));
  else window.location.hash = hash;
}

export function service() {
  return (state.session && state.session.service) || { mode: 'readonly', signing: { available: false, reason: '' }, delivery: [] };
}

export const MODE_LABEL = { live: 'Live database', test: 'Test database', export: 'Export mode', readonly: 'Read-only' };

export const LICENSE_STATE = {
  active: ['ok', 'Active'], suspended: ['pause', 'Suspended'], revoked: ['bad', 'Revoked'], expired: ['bad', 'Expired'],
  cancelled: ['warn', 'Cancelled'], unpublished: ['off', 'Not published'],
};

export const CHECKIN = {
  recent: ['ok', 'Checked in today'], quiet: ['warn', 'Quiet for days'], silent: ['bad', 'Silent for over a week'], never: ['off', 'No check-in yet'],
};
