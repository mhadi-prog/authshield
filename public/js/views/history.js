import { api } from '../api.js';
import {
  h, pageHead, section, levelBadge, ruler, ruleList, withBusy, friendly, toast, ago, fmtDate,
  ACTION_LABELS, CONTEXT_LABELS, DEFAULT_THRESHOLDS,
} from '../ui.js';

const PAGE = 15;

function select(label, name, options, onchange) {
  const id = `f-${name}`;
  const el = h('select', { id, name }, options.map(([v, t]) => h('option', { value: v }, t)));
  el.addEventListener('change', () => onchange(el.value));
  return h('div', { class: 'field' }, h('label', { for: id }, label), el);
}

function dateField(label, name, onchange) {
  const id = `f-${name}`;
  const el = h('input', { id, name, type: 'date' });
  el.addEventListener('change', () => onchange(el.value));
  return h('div', { class: 'field' }, h('label', { for: id }, label), el);
}

// One decision laid out for comparison. Viewers only receive a summary, so the evidence is optional.
function decisionCard(title, d) {
  return h('div', { class: 'compare__col' },
    h('h3', {}, title),
    h('p', { class: 'muted small' }, `${fmtDate(d.created_at)}, ${CONTEXT_LABELS[d.context] || d.context}`),
    ruler({ score: d.score, thresholds: d.thresholds || DEFAULT_THRESHOLDS }),
    h('div', { class: 'verdict__line' }, levelBadge(d.level), h('span', { class: 'muted' }, ACTION_LABELS[d.action])),
    h('p', { class: 'verdict__reason' }, d.reason),
    Array.isArray(d.rules_fired) ? ruleList(d.rules_fired) : h('p', { class: 'empty' }, 'Rule details are not available for your role.'),
    d.config_version !== undefined && h('p', { class: 'meta' },
      h('span', {}, `Config version ${d.config_version}`), h('span', {}, `Engine ${d.engine_version}`)));
}

// What changed between two decisions, in words: score movement and rules that appear in only one.
function differences(a, b) {
  const out = [];
  const delta = b.score - a.score;
  out.push(delta === 0 ? `Both scored ${a.score}.` : `The score went ${delta > 0 ? 'up' : 'down'} by ${Math.abs(delta)}, from ${a.score} to ${b.score}.`);
  if (a.level !== b.level) out.push(`The level changed from ${a.level} to ${b.level}.`);
  if (a.action !== b.action) out.push(`The outcome changed from "${ACTION_LABELS[a.action]}" to "${ACTION_LABELS[b.action]}".`);
  if (Array.isArray(a.rules_fired) && Array.isArray(b.rules_fired)) {
    const names = (d) => new Set(d.rules_fired.map((r) => r.rule));
    const na = names(a); const nb = names(b);
    for (const r of nb) if (!na.has(r)) out.push(`Only in the newer result: ${r}.`);
    for (const r of na) if (!nb.has(r)) out.push(`Only in the older result: ${r}.`);
    if (a.config_version !== b.config_version) out.push(`The configuration changed between them (version ${a.config_version} to ${b.config_version}).`);
  }
  return out;
}

export async function historyView(ctx) {
  const filters = { level: '', context: '', action: '', from: '', to: '' };
  let offset = 0;
  let current = [];
  const picked = new Map(); // id -> decision, at most two

  const list = h('div', { class: 'table-wrap' });
  const pager = h('div', { class: 'toolbar' });
  const compareHost = h('div', {});
  const compareBtn = h('button', { class: 'btn btn--primary', type: 'button', disabled: true }, 'Compare selected');
  const status = h('p', { class: 'status-line', role: 'status' });

  const qs = (extra = {}) => {
    const q = new URLSearchParams();
    for (const [k, v] of Object.entries(filters)) if (v) q.set(k, v);
    for (const [k, v] of Object.entries(extra)) q.set(k, String(v));
    return q;
  };

  function updateCompare() {
    compareBtn.disabled = picked.size !== 2;
    compareBtn.textContent = picked.size === 2 ? 'Compare selected' : `Select two results (${picked.size} of 2)`;
  }

  function table(rows) {
    if (!rows.length) return h('p', { class: 'empty' }, 'No decisions match these filters.');
    return h('table', { class: 'table' },
      h('thead', {}, h('tr', {}, ...['', 'When', 'Event', 'Score', 'Result', 'Why'].map((t) => h('th', { scope: 'col', class: t === 'Why' ? 'th-left' : undefined }, t)))),
      h('tbody', {}, rows.map((d) => {
        const box = h('input', { type: 'checkbox', 'aria-label': `Select decision from ${fmtDate(d.created_at)}`, checked: picked.has(d.id) });
        box.addEventListener('change', () => {
          if (box.checked) {
            if (picked.size >= 2) { box.checked = false; return toast('Pick at most two. Clear one first.'); }
            picked.set(d.id, d);
          } else picked.delete(d.id);
          updateCompare();
        });
        return h('tr', {},
          h('td', {}, box),
          h('td', { class: 'num-cell', title: fmtDate(d.created_at) }, ago(d.created_at)),
          h('td', {}, CONTEXT_LABELS[d.context] || d.context),
          h('td', { class: 'num-cell' }, String(d.score)),
          h('td', {}, levelBadge(d.level), ' ', h('span', { class: 'muted small' }, ACTION_LABELS[d.action])),
          h('td', { class: 'cell-wrap' }, d.reason));
      })));
  }

  async function load() {
    const r = await api.get(`/risk/decisions?${qs({ limit: PAGE, offset })}`);
    current = r.decisions;
    list.replaceChildren(table(current));
    const from = r.total ? offset + 1 : 0;
    const to = Math.min(offset + PAGE, r.total);
    const prev = h('button', { class: 'btn btn--small', type: 'button', disabled: offset === 0, onclick: () => { offset = Math.max(0, offset - PAGE); reload(); } }, 'Newer');
    const next = h('button', { class: 'btn btn--small', type: 'button', disabled: offset + PAGE >= r.total, onclick: () => { offset += PAGE; reload(); } }, 'Older');
    pager.replaceChildren(h('span', { class: 'muted' }, `${from}-${to} of ${r.total}`), prev, next);
  }
  const reload = () => load().catch((e) => toast(friendly(e), 'error'));
  const refilter = (key) => (v) => { filters[key] = v; offset = 0; reload(); };

  compareBtn.addEventListener('click', () => {
    const [older, newer] = [...picked.values()].sort((a, b) => a.created_at.localeCompare(b.created_at));
    compareHost.replaceChildren(
      section('Side by side', null,
        h('ul', { class: 'diff' }, differences(older, newer).map((t) => h('li', {}, t))),
        h('div', { class: 'compare' }, decisionCard('Older', older), decisionCard('Newer', newer))));
    compareHost.scrollIntoView({ behavior: 'smooth', block: 'start' });
  });

  const exportReport = (format) => (e) => withBusy(e.currentTarget, async () => {
    try {
      const digest = await api.download(`/risk/decisions/export?${qs({ format })}`, `authshield-decisions.${format}`);
      status.textContent = `Report saved with the filters above. SHA-256 ${digest}. The export is recorded in the audit log with the same digest.`;
    } catch (ex) { toast(friendly(ex), 'error'); }
  });

  await load();
  updateCompare();

  return h('div', { class: 'page' },
    pageHead('History', 'Every sign-in and sensitive action on your account, with the reason it was allowed or challenged.'),
    section(null, null,
      h('div', { class: 'toolbar' },
        select('Result', 'level', [['', 'Any'], ['low', 'Low'], ['medium', 'Medium'], ['high', 'High'], ['critical', 'Critical']], refilter('level')),
        select('Event', 'context', [['', 'Any'], ['login', 'Sign-in'], ['sensitive_action', 'Sensitive action']], refilter('context')),
        select('Outcome', 'action', [['', 'Any'], ['allow', 'Allowed'], ['require_totp', 'Code required'], ['step_up', 'Step-up required'], ['deny', 'Blocked']], refilter('action')),
        dateField('From', 'from', refilter('from')),
        dateField('To', 'to', refilter('to'))),
      list, pager,
      h('div', { class: 'toolbar toolbar--spaced' }, compareBtn,
        h('button', { class: 'btn', type: 'button', onclick: exportReport('json') }, 'Export JSON'),
        h('button', { class: 'btn', type: 'button', onclick: exportReport('csv') }, 'Export CSV')),
      status),
    compareHost);
}
