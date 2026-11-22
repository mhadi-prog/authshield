import { api } from '../api.js';
import {
  h, pageHead, field, withBusy, friendly, toast, badge, levelBadge, ruler, ruleList, confirmDialog,
  RULE_LABELS, RULE_HELP, ACTION_LABELS, ago, fmtDate, shortId,
} from '../ui.js';

const SETTINGS = [
  { key: 'risk.threshold.medium', label: 'Medium starts at', hint: 'From this score an authenticator code is required.', min: 1, max: 100 },
  { key: 'risk.threshold.high', label: 'High starts at', hint: 'From this score a fresh step-up is also required.', min: 1, max: 100 },
  { key: 'risk.threshold.critical', label: 'Critical starts at', hint: 'From this score sign-in is blocked and the account is locked.', min: 1, max: 100 },
  { key: 'auth.max_failed_attempts', label: 'Failed attempts before lockout', hint: 'Counts passwords, authenticator codes and recovery codes.', min: 1, max: 20 },
  { key: 'auth.lockout_minutes', label: 'Lockout length, in minutes', min: 1, max: 1440 },
  { key: 'session.idle_minutes', label: 'Idle timeout, in minutes', hint: 'A session with no activity for this long ends.', min: 1, max: 1440 },
  { key: 'session.absolute_hours', label: 'Session lifetime, in hours', hint: 'A session ends after this long, however active it is.', min: 1, max: 168 },
  { key: 'stepup.fresh_minutes', label: 'Step-up stays fresh for, in minutes', min: 1, max: 60 },
  { key: 'ratelimit.login_per_ip_per_min', label: 'Sign-in requests per minute, per network', hint: 'Takes effect after the server restarts.', min: 1, max: 1000 },
];

const AUDIT_ACTIONS = [
  'auth.register', 'auth.login', 'auth.logout', 'auth.login_throttled', 'auth.account_locked', 'auth.session_revoked',
  'totp.enroll', 'totp.verify', 'totp.disable', 'recovery.generate', 'recovery.use', 'recovery.reuse_blocked',
  'risk.decision', 'stepup.challenge', 'stepup.success', 'config.update', 'user.role_change', 'user.unlock', 'report.export',
  'access.denied', 'input.rejected', 'system.start',
];

function select(label, name, options, onchange, value = '') {
  const id = `f-${name}-${Math.random().toString(36).slice(2, 7)}`;
  const el = h('select', { id, name }, options.map(([v, t]) => h('option', { value: v, selected: v === value }, t)));
  el.addEventListener('change', () => onchange(el.value));
  return h('div', { class: 'field' }, h('label', { for: id }, label), el);
}

// ---- Risk rules ----------------------------------------------------------------

async function rulesTab() {
  const { config, config_version: version } = await api.get('/admin/config');
  const byKey = Object.fromEntries(config.map((c) => [c.key, c.value]));
  const versionLine = h('p', { class: 'status-line', role: 'status' });
  const showVersion = (v) => { versionLine.textContent = `Configuration version ${v}. Every change adds one and is recorded in the audit log.`; };
  showVersion(version);

  // Scoring weights: one table, one save.
  let saved = { ...byKey['risk.weights'] };
  const inputs = {};
  const saveWeights = h('button', { class: 'btn btn--primary', type: 'button', disabled: true }, 'Save weights');
  const changed = () => Object.keys(saved).some((id) => Number(inputs[id].value) !== saved[id]);
  const rows = Object.keys(saved).map((id) => {
    const input = h('input', { type: 'number', min: '-100', max: '100', step: '1', value: String(saved[id]), 'aria-label': `${RULE_LABELS[id]} weight` });
    input.addEventListener('input', () => { saveWeights.disabled = !changed(); });
    inputs[id] = input;
    return h('tr', {},
      h('td', {}, h('strong', {}, RULE_LABELS[id]), h('div', { class: 'muted small' }, RULE_HELP[id])),
      h('td', { class: 'mono muted small' }, id.split('_')[0]),
      h('td', {}, input));
  });
  saveWeights.addEventListener('click', () => withBusy(saveWeights, async () => {
    const next = {};
    for (const id of Object.keys(saved)) {
      const n = Number(inputs[id].value);
      if (!Number.isInteger(n) || n < -100 || n > 100) return toast(`${RULE_LABELS[id]} must be a whole number from -100 to 100.`, 'error');
      next[id] = n;
    }
    try {
      const ok = await confirmDialog({
        title: 'Change the scoring weights?',
        message: 'New sign-ins are scored with these weights straight away. The change is recorded in the audit log with the old and new values.',
        confirmLabel: 'Save weights',
      });
      if (!ok) return;
      const r = await api.put('/admin/config/risk.weights', { value: next, confirm: true });
      saved = next;
      saveWeights.disabled = true;
      showVersion(r.config_version);
      toast(`Weights saved. Configuration version is now ${r.config_version}.`);
    } catch (e) { toast(friendly(e), 'error'); }
  }));

  const settingRows = SETTINGS.map((s) => {
    let current = byKey[s.key];
    const input = h('input', { type: 'number', min: String(s.min), max: String(s.max), step: '1', value: String(current), 'aria-label': s.label });
    const save = h('button', { class: 'btn btn--small', type: 'button', disabled: true }, 'Save');
    input.addEventListener('input', () => { save.disabled = input.value === '' || Number(input.value) === current; });
    save.addEventListener('click', () => withBusy(save, async () => {
      const n = Number(input.value);
      if (!Number.isInteger(n) || n < s.min || n > s.max) return toast(`${s.label}: enter a whole number from ${s.min} to ${s.max}.`, 'error');
      try {
        const ok = await confirmDialog({
          title: `Change "${s.label}"?`,
          message: `From ${current} to ${n}. This applies straight away and is recorded in the audit log.`,
          confirmLabel: 'Save change',
        });
        if (!ok) return;
        const r = await api.put(`/admin/config/${s.key}`, { value: n, confirm: true });
        current = n;
        save.disabled = true;
        showVersion(r.config_version);
        toast(`Saved. Configuration version is now ${r.config_version}.`);
      } catch (e) {
        toast(e.code === 'VALIDATION_FAILED' && s.key.startsWith('risk.threshold')
          ? 'Thresholds must stay in order: medium below high, and high below critical.' : friendly(e), 'error');
      }
    }));
    return h('div', { class: 'row' },
      h('div', {}, h('div', { class: 'row__title' }, s.label), s.hint && h('p', { class: 'row__text' }, s.hint)),
      h('div', { class: 'toolbar' }, h('div', { style: { width: '110px' } }, input), save));
  });

  return h('div', { class: 'stack' },
    versionLine,
    h('div', { class: 'section__head' }, h('h2', {}, 'Scoring weights'),
      h('p', {}, 'Points added when a signal is present. A negative weight lowers the score. Set a weight to 0 to switch a rule off.')),
    h('div', { class: 'table-wrap' }, h('table', { class: 'table weights' },
      h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Signal'), h('th', { scope: 'col' }, 'Rule'), h('th', { scope: 'col' }, 'Weight'))),
      h('tbody', {}, rows))),
    h('div', {}, saveWeights),
    h('div', { class: 'section__head', style: { marginTop: '20px' } }, h('h2', {}, 'Thresholds and limits')),
    h('div', {}, settingRows));
}

// ---- Simulator ---------------------------------------------------------------------

function simulatorTab() {
  const input = { context: 'login', newDevice: false, newIpRange: false, recentFailures: 0, attemptsLastMinute: 0, hour: 14, usedRecoveryCode: false, trustedDevice: false };
  const result = h('div', { class: 'stack', 'aria-live': 'polite' });
  let meter = null;
  let timer = null;

  function draw(d) {
    if (!meter) meter = ruler({ score: d.score, thresholds: d.thresholds });
    else meter.update({ score: d.score, thresholds: d.thresholds });
    result.replaceChildren(
      meter,
      h('div', { class: 'verdict__line' }, levelBadge(d.level), h('span', { class: 'muted' }, ACTION_LABELS[d.action])),
      h('p', { class: 'verdict__reason' }, d.reason),
      ruleList(d.rules_fired),
      h('p', { class: 'meta' }, h('span', {}, `Configuration version ${d.config_version}`), h('span', {}, 'Nothing here is stored.')));
  }
  async function run() {
    try { draw((await api.post('/admin/risk/simulate', input)).decision); } catch (e) {
      result.replaceChildren(h('p', { class: 'form-error', role: 'alert' }, friendly(e)));
    }
  }
  const schedule = () => { clearTimeout(timer); timer = setTimeout(run, 120); };

  const sw = (label, key) => {
    const id = `sw-${key}`;
    const cb = h('input', { type: 'checkbox', id });
    cb.addEventListener('change', () => { input[key] = cb.checked; schedule(); });
    return h('label', { class: 'check', for: id }, cb, label);
  };
  const num = (label, key, max) => {
    const f = field({ label, name: key, type: 'number', value: '0', min: '0', max: String(max), required: false });
    f.input.addEventListener('input', () => { input[key] = Math.min(max, Math.max(0, parseInt(f.input.value, 10) || 0)); schedule(); });
    return f.el;
  };

  const controls = h('div', { class: 'sim__controls' },
    select('Situation', 'context', [['login', 'Sign-in'], ['sensitive_action', 'Sensitive action']], (v) => { input.context = v; schedule(); }),
    h('div', { class: 'stack' }, sw('New device', 'newDevice'), sw('New network', 'newIpRange'), sw('Recovery code used', 'usedRecoveryCode'), sw('Trusted device', 'trustedDevice')),
    num('Failed attempts in the last 15 minutes', 'recentFailures', 50),
    num('Attempts from this network in the last minute', 'attemptsLastMinute', 100),
    select('Hour of day', 'hour', Array.from({ length: 24 }, (_, i) => [String(i), `${String(i).padStart(2, '0')}:00`]), (v) => { input.hour = Number(v); schedule(); }, '14'));

  run();
  return h('div', { class: 'sim' }, controls, result);
}

// ---- Audit log -----------------------------------------------------------------------

function auditItem(e) {
  return h('details', { class: 'log__item' },
    h('summary', { class: 'log__sum log__sum--audit' },
      h('span', { class: 'log__time', title: fmtDate(e.ts) }, ago(e.ts)),
      badge(e.outcome, e.outcome),
      h('span', { class: 'log__main mono' }, e.action, e.target ? ` ${e.target}` : ''),
      h('span', { class: 'muted small' }, `${e.actor_role || 'anonymous'} ${shortId(e.actor_id)}`)),
    h('div', { class: 'log__body' },
      h('pre', {}, JSON.stringify(e.details, null, 2)),
      h('p', { class: 'meta' },
        h('span', {}, `Event #${e.id}`), h('span', {}, fmtDate(e.ts)),
        h('span', {}, `Network ${e.ip_prefix || 'unknown'}`), h('span', {}, `Request ${shortId(e.request_id)}`))));
}

async function auditTab() {
  let action = '';
  let outcome = '';
  let nextBefore = null;
  const list = h('div', { class: 'log' });
  const more = h('button', { class: 'btn', type: 'button', hidden: true }, 'Load older events');
  const status = h('p', { class: 'status-line', role: 'status' });

  async function load(reset) {
    if (reset) { list.replaceChildren(); nextBefore = null; }
    const qs = new URLSearchParams({ limit: '30' });
    if (action) qs.set('action', action);
    if (outcome) qs.set('outcome', outcome);
    if (!reset && nextBefore) qs.set('before_id', String(nextBefore));
    const r = await api.get(`/admin/audit?${qs}`);
    r.events.forEach((e) => list.append(auditItem(e)));
    if (reset && !r.events.length) list.append(h('p', { class: 'empty' }, 'No events match these filters.'));
    nextBefore = r.next_before_id;
    more.hidden = !nextBefore;
  }
  const reload = () => load(true).catch((e) => toast(friendly(e), 'error'));

  more.addEventListener('click', () => withBusy(more, () => load(false).catch((e) => toast(friendly(e), 'error'))));

  const verify = h('button', { class: 'btn', type: 'button' }, 'Check integrity');
  verify.addEventListener('click', () => withBusy(verify, async () => {
    try {
      const r = await api.get('/admin/audit/verify');
      status.textContent = r.ok
        ? `Intact. ${r.checked} events checked, and each one still matches the hash of the one before it.`
        : `Broken at event #${r.brokenAtId}. That event, or one before it, was changed after it was written.`;
    } catch (e) { toast(friendly(e), 'error'); }
  }));

  const exportReport = (format) => async () => {
    try {
      const q = new URLSearchParams({ format });
      if (action) q.set('action', action);
      if (outcome) q.set('outcome', outcome);
      const digest = await api.download(`/admin/reports/audit?${q}`, `authshield-audit.${format}`);
      status.textContent = `Report saved. SHA-256 ${digest}. The export is recorded in the audit log with the same digest.`;
    } catch (e) { toast(friendly(e), 'error'); }
  };
  const expJson = h('button', { class: 'btn', type: 'button', onclick: exportReport('json') }, 'Export JSON');
  const expCsv = h('button', { class: 'btn', type: 'button', onclick: exportReport('csv') }, 'Export CSV');

  await load(true);
  return h('div', { class: 'stack' },
    h('div', { class: 'toolbar' },
      select('Event', 'action', [['', 'All events'], ...AUDIT_ACTIONS.map((a) => [a, a])], (v) => { action = v; reload(); }),
      select('Result', 'outcome', [['', 'Any result'], ['success', 'Success'], ['failure', 'Failure'], ['blocked', 'Blocked'], ['denied', 'Denied']], (v) => { outcome = v; reload(); }),
      verify, expJson, expCsv),
    status, list, h('div', {}, more));
}

// ---- Users -----------------------------------------------------------------------------

const ROLE_HELP = {
  admin: 'Changes rules and reviews the audit log.',
  operator: 'Signs in and works with full evidence for their own sign-ins.',
  viewer: 'Sees a summary only, with no rule details.',
};

async function usersTab(ctx) {
  const host = h('div', { class: 'stack' });
  async function render() {
    const { users } = await api.get('/admin/users');
    const rows = users.map((u) => {
      const sel = h('select', { 'aria-label': `Role for ${u.username}`, disabled: u.you },
        ['admin', 'operator', 'viewer'].map((r) => h('option', { value: r, selected: r === u.role }, r)));
      sel.addEventListener('change', async () => {
        const next = sel.value;
        const ok = await confirmDialog({
          title: `Make ${u.username} ${/^[aeiou]/.test(next) ? 'an' : 'a'} ${next}?`,
          message: `${ROLE_HELP[next]} Their current sessions end now and they sign in again.`,
          confirmLabel: 'Change role', danger: next === 'admin',
        });
        if (!ok) { sel.value = u.role; return; }
        try {
          const r = await api.put(`/admin/users/${u.id}/role`, { role: next, confirm: true });
          toast(`${u.username} is now ${next}. ${r.sessions_ended} session${r.sessions_ended === 1 ? '' : 's'} ended.`);
          render();
        } catch (e) { sel.value = u.role; toast(friendly(e), 'error'); }
      });
      const unlock = u.locked && h('button', { class: 'btn btn--small', type: 'button',
        onclick: async () => {
          const ok = await confirmDialog({ title: `Unlock ${u.username}?`, message: 'They can sign in again straight away.', confirmLabel: 'Unlock' });
          if (!ok) return;
          try { await api.post(`/admin/users/${u.id}/unlock`, { confirm: true }); toast(`${u.username} unlocked.`); render(); } catch (e) { toast(friendly(e), 'error'); }
        } }, 'Unlock');
      return h('tr', {},
        h('td', {}, h('strong', {}, u.username), ' ', u.you && badge('You', 'neutral')),
        h('td', {}, sel),
        h('td', {}, u.totp_enabled ? badge('On', 'low') : badge('Off', 'medium')),
        h('td', {}, u.locked ? badge('Locked', 'high') : badge('Active', 'low')),
        h('td', { class: 'num-cell' }, u.last_login_at ? ago(u.last_login_at) : 'Never'),
        h('td', {}, unlock));
    });
    host.replaceChildren(
      h('p', { class: 'muted' }, 'New accounts start as operators. You cannot change your own role, so there is always an administrator.'),
      h('div', { class: 'table-wrap' }, h('table', { class: 'table' },
        h('thead', {}, h('tr', {}, ...['User', 'Role', 'Authenticator', 'Status', 'Last sign-in', ''].map((t) => h('th', { scope: 'col' }, t)))),
        h('tbody', {}, rows))));
  }
  await render();
  return host;
}

// ---- Page ----------------------------------------------------------------------------

export async function adminView(ctx) {
  if (ctx.me.user.role !== 'admin') {
    return h('div', { class: 'page' }, pageHead('Administration', 'Only administrators can open this page.'));
  }
  const TABS = [['rules', 'Risk rules', rulesTab], ['sim', 'Simulator', simulatorTab], ['users', 'Users', () => usersTab(ctx)], ['audit', 'Audit log', auditTab]];
  const panel = h('div', { role: 'tabpanel' });
  const tablist = h('div', { class: 'tabs', role: 'tablist' });
  const buttons = TABS.map(([id, label, build]) => {
    const b = h('button', { class: 'tab', type: 'button', role: 'tab', 'aria-selected': 'false' }, label);
    b.addEventListener('click', async () => {
      buttons.forEach((x) => x.setAttribute('aria-selected', String(x === b)));
      panel.replaceChildren(h('div', { class: 'skeleton skeleton--tall' }));
      try { panel.replaceChildren(await build()); } catch (e) { panel.replaceChildren(h('p', { class: 'form-error', role: 'alert' }, friendly(e))); }
    });
    return b;
  });
  tablist.append(...buttons);
  buttons[0].click();
  return h('div', { class: 'page' },
    pageHead('Administration', 'Tune how sign-ins are scored, try a scenario, and review everything the system recorded.'),
    tablist, panel);
}
