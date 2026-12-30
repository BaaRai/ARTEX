// Talking to the server. One function; it carries the session's CSRF token, turns a refusal
// into an ApiError with the server's own sentence, and asks for the password again when the
// server says a sensitive action needs a fresh confirmation.

export class ApiError extends Error {
  constructor(status, code, message, extra) {
    super(message);
    this.status = status;
    this.code = code;
    this.extra = extra || {};
  }
}

const hooks = { csrf: '', elevate: null, signedOut: null, duty: null };

export function configure(values) {
  Object.assign(hooks, values);
}

async function once(method, path, body) {
  const headers = { Accept: 'application/json' };
  const init = { method, headers, credentials: 'same-origin', cache: 'no-store' };
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }
  if (method !== 'GET' && hooks.csrf) headers['X-CSRF-Token'] = hooks.csrf;
  let response;
  try {
    response = await fetch(path, init);
  } catch (err) {
    throw new ApiError(0, 'network', 'The server could not be reached. Check the connection and try again.');
  }
  let data = null;
  const type = response.headers.get('Content-Type') || '';
  if (type.includes('application/json')) {
    try { data = await response.json(); } catch (err) { data = null; }
  }
  if (response.ok) return data;
  const error = (data && data.error) || {};
  throw new ApiError(response.status, error.code || String(response.status),
    error.message || 'The request failed (' + response.status + ').', error);
}

export async function api(method, path, body) {
  try {
    return await once(method, path, body);
  } catch (err) {
    if (!(err instanceof ApiError)) throw err;
    if (err.code === 'elevation_required' && hooks.elevate) {
      const confirmed = await hooks.elevate();
      if (!confirmed) throw new ApiError(403, 'cancelled', 'Cancelled.');
      return once(method, path, body);
    }
    if (err.status === 401 && (err.code === 'signed_out' || err.code === 'mfa_required') && hooks.signedOut) {
      hooks.signedOut(err);
    }
    if (err.status === 403 && (err.code === 'password_change_required' || err.code === 'mfa_setup_required') && hooks.duty) {
      hooks.duty(err);
    }
    throw err;
  }
}

export const get = (path) => api('GET', path);
export const post = (path, body) => api('POST', path, body === undefined ? {} : body);
export const put = (path, body) => api('PUT', path, body);
export const patch = (path, body) => api('PATCH', path, body);
export const del = (path) => api('DELETE', path);

// The same call without the automatic password prompt (used by the prompt itself and by sign-in).
export const raw = once;

export function query(params) {
  const parts = [];
  for (const [key, value] of Object.entries(params || {})) {
    if (value === '' || value === null || value === undefined || value === false) continue;
    parts.push(encodeURIComponent(key) + '=' + encodeURIComponent(value));
  }
  return parts.length ? '?' + parts.join('&') : '';
}
