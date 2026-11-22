import { api } from '../api.js';
import {
  h, pageHead, section, levelBadge, ruler, ruleList, ago, fmtDate,
  ACTION_LABELS, CONTEXT_LABELS, DEFAULT_THRESHOLDS,
} from '../ui.js';

// What the server decided about the latest sign-in, laid out on the ruler.
function verdict(decision, loginRisk) {
  if (!decision) {
    return h('p', { class: 'empty' }, 'No sign-in has been scored yet. It will show up here after your next sign-in.');
  }
  return h('div', { class: 'verdict' },
    ruler({ score: decision.score, thresholds: decision.thresholds || DEFAULT_THRESHOLDS, animate: true }),
    h('div', { class: 'verdict__line' }, levelBadge(decision.level), h('span', { class: 'muted' }, ACTION_LABELS[decision.action])),
    h('p', { class: 'verdict__reason' }, (loginRisk && loginRisk.reason) || decision.reason),
    decision.rules_fired && decision.rules_fired.length > 0 && h('div', {}, ruleList(decision.rules_fired)));
}

function protectionRows(me, recovery, ctx) {
  const totpOn = me.user.totp_enabled;
  const rows = [
    h('div', { class: 'row' },
      h('div', {},
        h('div', { class: 'row__title' }, 'Authenticator app', h('span', { class: `badge badge--${totpOn ? 'low' : 'medium'}` }, h('span', { class: 'badge__dot' }), totpOn ? 'On' : 'Off')),
        h('p', { class: 'row__text' }, totpOn
          ? 'A code from your phone is required when a sign-in looks unusual, and every time you sign in.'
          : 'Turn this on so unusual sign-ins can be stopped even if your password leaks.')),
      h('button', { class: `btn ${totpOn ? '' : 'btn--primary'}`, type: 'button', onclick: () => ctx.navigate('/security') }, totpOn ? 'Manage' : 'Set up')),
  ];
  if (totpOn && recovery) {
    const pips = h('span', { class: 'pips', role: 'img', 'aria-label': `${recovery.remaining} of ${recovery.batch_size} recovery codes left` },
      Array.from({ length: recovery.batch_size }, (_, i) =>
        h('span', { class: `pip${i >= recovery.remaining ? ' pip--used' : ''}${recovery.remaining <= 3 && i < recovery.remaining ? ' pip--low' : ''}` })));
    rows.push(h('div', { class: 'row' },
      h('div', {},
        h('div', { class: 'row__title' }, 'Recovery codes', pips, h('span', { class: 'muted num' }, `${recovery.remaining} left`)),
        h('p', { class: 'row__text' }, recovery.remaining <= 3
          ? 'You are running low. Generate a new set before you lose access to your phone.'
          : 'One-time codes for when your phone is not with you.')),
      h('button', { class: 'btn', type: 'button', onclick: () => ctx.navigate('/security') }, 'Manage')));
  }
  return h('div', {}, rows);
}

function decisionItem(d) {
  const full = Array.isArray(d.rules_fired); // viewers only receive a summary
  const summary = h('summary', { class: 'log__sum' },
    h('span', { class: 'log__time', title: fmtDate(d.created_at) }, ago(d.created_at)),
    h('span', {}, levelBadge(d.level), ' ', h('span', { class: 'num muted' }, ` ${d.score}`)),
    h('span', { class: 'log__main' }, d.reason));
  if (!full) return h('div', { class: 'log__item' }, h('div', { class: 'log__sum' }, ...summary.childNodes));

  return h('details', { class: 'log__item' },
    summary,
    h('div', { class: 'log__body' },
      ruleList(d.rules_fired),
      h('p', { class: 'meta' },
        h('span', {}, CONTEXT_LABELS[d.context] || d.context),
        h('span', {}, ACTION_LABELS[d.action]),
        h('span', {}, `Medium from ${d.thresholds.medium}, high from ${d.thresholds.high}, critical from ${d.thresholds.critical}`),
        h('span', {}, `Config version ${d.config_version}`),
        h('span', {}, `Engine ${d.engine_version}`))));
}

export async function dashboardView(ctx) {
  const me = ctx.me;
  const [{ decisions }, recovery] = await Promise.all([
    api.get('/risk/decisions?limit=10'),
    me.user.totp_enabled ? api.get('/mfa/recovery/status') : Promise.resolve(null),
  ]);
  const latestLogin = decisions.find((d) => d.context === 'login');

  const nudge = ctx.state.enrollNudge && !me.user.totp_enabled
    && h('div', { class: 'form-note', role: 'status', style: { marginBottom: '20px' } },
      'This sign-in looked unfamiliar, and you have no authenticator app to check it with. ',
      h('button', { class: 'link-btn', type: 'button', onclick: () => ctx.navigate('/security') }, 'Set one up'),
      ' so unfamiliar sign-ins can be stopped.');

  return h('div', { class: 'page' },
    pageHead('Overview', `Signed in as ${me.user.username}.`),
    nudge,
    section('How your latest sign-in was judged', null, verdict(latestLogin, null)),
    section('Protection', null, protectionRows(me, recovery, ctx)),
    section('Recent decisions',
      me.user.role === 'viewer' ? 'A summary of how recent activity on your account was scored.' : 'Open a row to see which rules fired, and why.',
      decisions.length
        ? h('div', { class: 'log' }, decisions.map(decisionItem),
          h('p', {}, h('button', { class: 'link-btn', type: 'button', onclick: () => ctx.navigate('/history') }, 'See all history, filter and compare')))
        : h('p', { class: 'empty' }, 'Nothing yet.')));
}
