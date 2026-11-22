const crypto = require('crypto');

// Report building for exports. Pure functions: no database, no HTTP, so they are unit-testable.
// Rows passed in must already be sanitised by the caller (no secrets, no full IPs, no emails).

const MAX_ROWS = 5000;

// A spreadsheet treats a cell that starts with one of these as a formula (CSV injection).
// A leading apostrophe makes it plain text. Numbers are never prefixed.
const FORMULA_START = /^[=+\-@\t\r]/;

function csvCell(value) {
  if (value === null || value === undefined) return '';
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  let s = typeof value === 'object' ? JSON.stringify(value) : String(value);
  if (FORMULA_START.test(s)) s = `'${s}`;
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function toCsv(columns, rows) {
  const lines = [columns.map(csvCell).join(',')];
  for (const r of rows) lines.push(columns.map((c) => csvCell(r[c])).join(','));
  return `${lines.join('\r\n')}\r\n`;
}

// Digest of the rows exactly as exported, so a report can be matched to the audit event that recorded it.
const digestRows = (rows) => crypto.createHash('sha256').update(JSON.stringify(rows)).digest('hex');

function buildReport({ type, rows, meta = {}, now = new Date() }) {
  const trimmed = rows.slice(0, MAX_ROWS);
  return {
    report: {
      type,
      generated_at: now.toISOString(),
      row_count: trimmed.length,
      truncated: rows.length > MAX_ROWS,
      ...meta,
    },
    rows: trimmed,
    integrity: { algorithm: 'sha256', digest: digestRows(trimmed) },
  };
}

const ruleSummary = (rules) =>
  (rules || []).map((r) => `${r.rule}(${r.weight > 0 ? '+' : ''}${r.weight})`).join('; ');

// A user's own decision history. Viewers get the summary fields only.
function decisionRows(dbRows, { full }) {
  return dbRows.map((r) => {
    const base = {
      id: r.id, created_at: r.created_at, context: r.context, score: r.score,
      level: r.level, action: r.action, reason: r.reason,
    };
    if (!full) return base;
    return {
      ...base,
      rules_fired: JSON.parse(r.rules_fired),
      thresholds: JSON.parse(r.thresholds),
      config_version: r.config_version,
      engine_version: r.engine_version,
    };
  });
}

const DECISION_COLUMNS_FULL = [
  'id', 'created_at', 'context', 'score', 'level', 'action', 'rules', 'reason',
  'threshold_medium', 'threshold_high', 'threshold_critical', 'config_version', 'engine_version',
];
const DECISION_COLUMNS_SUMMARY = ['id', 'created_at', 'context', 'score', 'level', 'action', 'reason'];

function decisionCsv(rows, { full }) {
  const flat = rows.map((r) => (full ? {
    ...r,
    rules: ruleSummary(r.rules_fired),
    threshold_medium: r.thresholds.medium,
    threshold_high: r.thresholds.high,
    threshold_critical: r.thresholds.critical,
  } : r));
  return toCsv(full ? DECISION_COLUMNS_FULL : DECISION_COLUMNS_SUMMARY, flat);
}

// Admin audit export. Identifiers are shortened; details were already redacted when written.
const short = (v) => (v ? String(v).slice(0, 8) : null);

function auditRows(dbRows) {
  return dbRows.map((r) => {
    let details = {};
    try { details = JSON.parse(r.details); } catch (_) { /* leave empty */ }
    return {
      id: r.id, ts: r.ts, actor_role: r.actor_role, actor: short(r.actor_id), action: r.action,
      target: r.target, outcome: r.outcome, network: r.ip_prefix, request: short(r.request_id), details,
    };
  });
}

const AUDIT_COLUMNS = ['id', 'ts', 'actor_role', 'actor', 'action', 'target', 'outcome', 'network', 'request', 'details'];
const auditCsv = (rows) => toCsv(AUDIT_COLUMNS, rows);

module.exports = {
  MAX_ROWS, csvCell, toCsv, digestRows, buildReport, decisionRows, decisionCsv, auditRows, auditCsv,
};
