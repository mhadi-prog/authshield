// Thin fetch wrapper. It only moves data: every security decision is made by the server.

export class ApiError extends Error {
  constructor(status, code, message, requestId) {
    super(message);
    this.status = status;
    this.code = code;
    this.requestId = requestId;
  }
}

// The CSRF token is kept in sessionStorage (this tab only) because the server stores just a hash.
const KEY = 'authshield.csrf';
let csrf = null;
try { csrf = sessionStorage.getItem(KEY); } catch (_) { /* storage can be blocked: keep it in memory */ }

export function setCsrf(token) {
  csrf = token;
  try { sessionStorage.setItem(KEY, token); } catch (_) { /* ignore */ }
}
export function clearCsrf() {
  csrf = null;
  try { sessionStorage.removeItem(KEY); } catch (_) { /* ignore */ }
}
export const hasCsrf = () => !!csrf;

export async function refreshCsrf() {
  const data = await request('GET', '/auth/csrf', undefined, { noRetry: true });
  setCsrf(data.csrf_token);
}

async function request(method, path, body, { noRetry = false } = {}) {
  const headers = {};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (method !== 'GET' && csrf) headers['X-CSRF-Token'] = csrf;

  let res;
  try {
    res = await fetch(`/api${path}`, {
      method, headers, credentials: 'same-origin',
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch (_) {
    throw new ApiError(0, 'NETWORK', 'Cannot reach the server. Check that it is running.');
  }

  let data = null;
  try { data = await res.json(); } catch (_) { /* empty body */ }

  if (res.ok) return data;

  const e = (data && data.error) || {};
  // Another tab may have replaced our CSRF token: fetch a fresh one and retry once.
  if (e.code === 'CSRF_INVALID' && !noRetry && method !== 'GET') {
    await refreshCsrf();
    return request(method, path, body, { noRetry: true });
  }
  // A dead session anywhere except the sign-in calls sends the user back to sign in.
  if (res.status === 401 && e.code === 'AUTH_REQUIRED') {
    window.dispatchEvent(new CustomEvent('auth:expired'));
  }
  throw new ApiError(res.status, e.code || 'ERROR', e.message || 'Request failed', e.request_id);
}

// Fetches a file (a report) and hands it to the browser as a download. Returns the SHA-256 digest
// the server sent, so the page can show it and a reviewer can match it to the audit log.
async function download(path, filename) {
  let res;
  try { res = await fetch(`/api${path}`, { credentials: 'same-origin' }); } catch (_) {
    throw new ApiError(0, 'NETWORK', 'Cannot reach the server. Check that it is running.');
  }
  if (!res.ok) {
    let e = {};
    try { e = (await res.json()).error || {}; } catch (_) { /* not JSON */ }
    if (res.status === 401 && e.code === 'AUTH_REQUIRED') window.dispatchEvent(new CustomEvent('auth:expired'));
    throw new ApiError(res.status, e.code || 'ERROR', e.message || 'Request failed', e.request_id);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  return res.headers.get('X-Report-SHA256');
}

export const api = {
  download,
  get: (p) => request('GET', p),
  post: (p, b = {}) => request('POST', p, b),
  put: (p, b) => request('PUT', p, b),
  del: (p) => request('DELETE', p),
};
