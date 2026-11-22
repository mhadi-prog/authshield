// Small DOM helpers. Text is always added as text nodes (never as HTML), so data from the
// server can never be interpreted as markup.

export function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'style' && typeof v === 'object') Object.assign(el.style, v); // CSSOM, allowed by the CSP
    else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
    else if (v === true) el.setAttribute(k, '');
    else el.setAttribute(k, v);
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid);
  }
  return el;
}

// ---- Vocabulary ---------------------------------------------------------------

export const DEFAULT_THRESHOLDS = { medium: 30, high: 60, critical: 85 };

export const RULE_LABELS = {
  R1_NEW_DEVICE: 'New device',
  R2_NEW_IP_RANGE: 'New network',
  R3_RECENT_FAILURES: 'Recent failed attempts',
  R4_UNUSUAL_HOUR: 'Unusual hour',
  R5_RAPID_RETRY: 'Rapid retries',
  R6_RECOVERY_CODE_USED: 'Recovery code used',
  R7_SENSITIVE_ACTION: 'Sensitive action',
  R8_TRUSTED_DEVICE: 'Trusted device',
};

export const RULE_HELP = {
  R1_NEW_DEVICE: 'This browser has not signed in to the account before.',
  R2_NEW_IP_RANGE: 'The network (first three parts of the IP address) was not seen in the last 30 days.',
  R3_RECENT_FAILURES: 'Three or more failed attempts on the account in 15 minutes.',
  R4_UNUSUAL_HOUR: 'Activity outside 06:00 to 23:00, server time.',
  R5_RAPID_RETRY: 'More than 5 attempts from one network in a minute.',
  R6_RECOVERY_CODE_USED: 'Sign-in completed with a recovery code.',
  R7_SENSITIVE_ACTION: 'The request changes security settings.',
  R8_TRUSTED_DEVICE: 'The browser was verified with an authenticator code before. Lowers the score.',
};

export const ACTION_LABELS = {
  allow: 'Allowed',
  require_totp: 'Code required',
  step_up: 'Step-up required',
  deny: 'Blocked',
};

export const CONTEXT_LABELS = { login: 'Sign-in', sensitive_action: 'Sensitive action' };

// ---- Formatting ---------------------------------------------------------------

const dateFmt = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });
export const fmtDate = (iso) => (iso ? dateFmt.format(new Date(iso)) : '-');

export function ago(iso) {
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 45) return 'just now';
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  const d = Math.round(s / 86400);
  return d === 1 ? 'yesterday' : `${d} days ago`;
}

export const shortId = (id) => (id ? String(id).slice(0, 8) : '-');
export const signed = (n) => (n < 0 ? `−${Math.abs(n)}` : `+${n}`);
export const groupKey = (s) => String(s).replace(/(.{4})/g, '$1 ').trim();

// ---- Errors -------------------------------------------------------------------

export function friendly(err) {
  switch (err.code) {
    case 'ACCOUNT_LOCKED': return 'This account is locked for a few minutes after too many attempts. Try again shortly.';
    case 'RATE_LIMITED': return 'Too many attempts. Wait a minute, then try again.';
    case 'RECOVERY_CODE_USED': return 'That recovery code was already used. Try a different one.';
    case 'NETWORK': return err.message;
    case 'STEPUP_REQUIRED': return 'Confirm it is you with a current authenticator code.';
    default: return err.message || 'Something went wrong.';
  }
}

export function errorBox() {
  const el = h('p', { class: 'form-error', role: 'alert', hidden: true });
  el.show = (msg) => { el.textContent = msg; el.hidden = false; };
  el.clear = () => { el.textContent = ''; el.hidden = true; };
  return el;
}

export async function withBusy(button, fn) {
  button.disabled = true;
  button.setAttribute('aria-busy', 'true');
  try { return await fn(); } finally { button.disabled = false; button.removeAttribute('aria-busy'); }
}

// ---- Components ---------------------------------------------------------------

export function toast(message, kind = 'info') {
  const host = document.getElementById('toasts');
  const el = h('div', { class: `toast toast--${kind}` }, message);
  host.append(el);
  setTimeout(() => el.remove(), kind === 'error' ? 8000 : 5000);
}

export function badge(text, kind) {
  return h('span', { class: `badge badge--${kind}` }, h('span', { class: 'badge__dot' }), text);
}
export const levelBadge = (level) => badge(level, level);

export function field({ label, name, type = 'text', value = '', hint, autocomplete, required = true, inputmode, pattern, minlength, maxlength, min, max, className }) {
  const id = `f-${name}-${Math.random().toString(36).slice(2, 7)}`;
  const input = h('input', {
    id, name, type, value, autocomplete, required, inputmode, pattern, minlength, maxlength, min, max,
    class: className, spellcheck: 'false', autocapitalize: 'off',
  });
  if (hint) input.setAttribute('aria-describedby', `${id}-hint`);
  const el = h('div', { class: 'field' }, h('label', { for: id }, label), input, hint && h('p', { class: 'field__hint', id: `${id}-hint` }, hint));
  return { el, input };
}

export function pageHead(title, sub) {
  return h('header', { class: 'page__head' }, h('h1', { tabindex: '-1' }, title), sub && h('p', {}, sub));
}

export function section(title, intro, ...kids) {
  return h('section', { class: 'section' },
    (title || intro) && h('div', { class: 'section__head' }, title && h('h2', {}, title), intro && h('p', {}, intro)),
    ...kids);
}

export function skeleton() {
  return h('div', { class: 'page', 'aria-busy': 'true' },
    h('div', { class: 'skeleton', style: { width: '30%', height: '30px' } }),
    h('div', { class: 'skeleton skeleton--tall' }), h('div', { class: 'skeleton' }), h('div', { class: 'skeleton' }));
}

export function modal({ title, body, onClose, locked = false }) {
  const dlg = h('dialog', { class: 'modal', 'aria-labelledby': 'modal-title' },
    h('div', { class: 'modal__head' },
      h('h2', { id: 'modal-title' }, title),
      h('button', { class: 'icon-btn', type: 'button', 'aria-label': 'Close', onclick: () => { if (!dlg.locked) dlg.close(); } }, '×')),
    h('div', { class: 'modal__body' }, body));
  dlg.locked = locked;
  dlg.addEventListener('cancel', (e) => { if (dlg.locked) e.preventDefault(); });
  dlg.addEventListener('click', (e) => { if (!dlg.locked && e.target === dlg) dlg.close(); });
  dlg.addEventListener('close', () => { dlg.remove(); if (onClose) onClose(); });
  document.body.append(dlg);
  dlg.showModal();
  return dlg;
}

export function confirmDialog({ title, message, confirmLabel = 'Confirm', danger = false }) {
  return new Promise((resolve) => {
    let done = false;
    const finish = (v) => { if (done) return; done = true; resolve(v); dlg.close(); };
    const ok = h('button', { class: `btn ${danger ? 'btn--danger-solid' : 'btn--primary'}`, type: 'button', onclick: () => finish(true) }, confirmLabel);
    const cancel = h('button', { class: 'btn', type: 'button', onclick: () => finish(false) }, 'Cancel');
    const dlg = modal({
      title,
      body: h('div', { class: 'stack' }, h('p', { class: 'modal__text' }, message), h('div', { class: 'modal__actions' }, cancel, ok)),
      onClose: () => finish(false),
    });
    cancel.focus();
  });
}

// The risk ruler. Segment widths follow the real thresholds; the marker shows the score.
// el.update({ score, thresholds }) moves the marker (it glides unless reduced motion is on).
export function ruler({ score = 0, thresholds = DEFAULT_THRESHOLDS, animate = false } = {}) {
  const levels = ['low', 'medium', 'high', 'critical'];
  const segs = levels.map((lv) => h('span', { class: `ruler__seg ruler__seg--${lv}` }));
  const ticks = h('div', { class: 'ruler__ticks', 'aria-hidden': 'true' });
  const bubble = h('span', { class: 'ruler__bubble' });
  const marker = h('div', { class: 'ruler__marker' }, bubble);
  const root = h('div', { class: 'ruler', role: 'img' },
    h('div', { class: 'ruler__scale' }, h('div', { class: 'ruler__track' }, segs), marker), ticks);
  let current = thresholds;

  const levelOf = (s, t) => (s >= t.critical ? 'critical' : s >= t.high ? 'high' : s >= t.medium ? 'medium' : 'low');

  function update({ score: s, thresholds: t }) {
    if (t) current = t;
    const lvl = levelOf(s, current);
    const bounds = [[0, current.medium], [current.medium, current.high], [current.high, current.critical], [current.critical, 100]];
    bounds.forEach(([a, b], i) => {
      segs[i].style.flexGrow = String(Math.max(b - a, 0.001));
      segs[i].classList.toggle('is-active', levels[i] === lvl);
    });
    ticks.replaceChildren(...[0, current.medium, current.high, current.critical, 100].map((v) => {
      const span = h('span', {}, String(v));
      span.style.left = `${v}%`;
      return span;
    }));
    bubble.textContent = String(s);
    marker.style.left = `${Math.min(Math.max(s, 0), 100)}%`;
    root.setAttribute('aria-label', `Risk score ${s} out of 100, ${lvl}`);
  }

  if (animate) {
    update({ score: 0 });
    requestAnimationFrame(() => requestAnimationFrame(() => update({ score })));
  } else {
    update({ score });
  }
  root.update = update;
  return root;
}

// Rules that fired for a decision: weight, name, and the evidence recorded at the time.
export function ruleList(rules) {
  if (!rules || !rules.length) return h('p', { class: 'empty' }, 'No risk signals fired.');
  return h('ul', { class: 'rules' }, rules.map((r) =>
    h('li', {},
      h('span', { class: `weight${r.weight < 0 ? ' weight--down' : ''}` }, signed(r.weight)),
      h('span', {}, h('span', { class: 'rules__name' }, RULE_LABELS[r.rule] || r.rule), r.evidence && h('span', { class: 'rules__why' }, ` – ${r.evidence}`)))));
}

export async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch (_) {
    const ta = h('textarea', { 'aria-hidden': 'true', readonly: true });
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.append(ta);
    ta.select();
    let ok = false;
    try { ok = document.execCommand('copy'); } catch (_) { /* ignore */ }
    ta.remove();
    return ok;
  }
}

export function downloadText(filename, text) {
  const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
  const a = h('a', { href: url, download: filename });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
