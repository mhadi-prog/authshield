const express = require('express');
const { z } = require('zod');
const { DEFAULT_CONFIG } = require('../config/defaults');
const { getConfig, getConfigVersion } = require('../repo/config');
const { appendAudit, verifyChain } = require('../repo/audit');
const usersRepo = require('../repo/users');
const sessionsRepo = require('../repo/sessions');
const { buildReport, auditRows, auditCsv, MAX_ROWS } = require('../engine/report');
const { evaluate } = require('../engine/risk');
const { loadRiskConfig } = require('../engine/assess');
const { requireAuth, requireCsrf, requireRole } = require('./middleware');
const { ipPrefix, sendError } = require('./util');

const int = (min, max) => z.number().int().min(min).max(max);
const WEIGHT_IDS = Object.keys(DEFAULT_CONFIG['risk.weights']);

// One schema per key. Unknown keys are rejected, so the admin cannot invent settings.
const VALUE_SCHEMAS = {
  'risk.weights': z.object(Object.fromEntries(WEIGHT_IDS.map((id) => [id, int(-100, 100)]))).strict(),
  'risk.threshold.medium': int(1, 100),
  'risk.threshold.high': int(1, 100),
  'risk.threshold.critical': int(1, 100),
  'auth.max_failed_attempts': int(1, 20),
  'auth.lockout_minutes': int(1, 1440),
  'session.idle_minutes': int(1, 1440),
  'session.absolute_hours': int(1, 168),
  'stepup.fresh_minutes': int(1, 60),
  'ratelimit.login_per_ip_per_min': int(1, 1000), // read at server start: applies after a restart
};

const UUID = /^[0-9a-f-]{36}$/;
const ROLES = ['admin', 'operator', 'viewer'];

const THRESHOLD_KEYS = ['risk.threshold.medium', 'risk.threshold.high', 'risk.threshold.critical'];

// Admin-only. Every change bumps the global config version and is audited with old and new values,
// so any stored risk decision can be traced to the exact configuration that produced it.
function adminRouter(db) {
  const router = express.Router();
  router.use(requireAuth(db), requireCsrf(db), requireRole(db, 'admin'));

  const auditBase = (req, target) => ({
    actor_id: req.user.id, actor_role: req.user.role, target,
    request_id: req.id, ip_prefix: ipPrefix(req.ip),
  });

  // High-impact actions must say so explicitly ({ confirm: true }). The interface asks the admin
  // first, but the server enforces it, so a script or a stray request cannot change things silently.
  function confirmed(req, res, target) {
    if (req.body && req.body.confirm === true) return true;
    appendAudit(db, {
      ...auditBase(req, target), action: 'input.rejected', outcome: 'blocked',
      details: { error_code: 'CONFIRMATION_REQUIRED' },
    });
    sendError(req, res, 400, 'CONFIRMATION_REQUIRED', 'This action must be confirmed');
    return false;
  }

  router.get('/config', (req, res) => {
    const rows = db.prepare('SELECT key, value, version, updated_by, updated_at FROM config ORDER BY key').all();
    res.json({
      config_version: getConfigVersion(db),
      config: rows.map((r) => ({ ...r, value: JSON.parse(r.value) })),
    });
  });

  router.put('/config/:key', (req, res) => {
    const { key } = req.params;
    const bad = (reason) => {
      appendAudit(db, {
        actor_id: req.user.id, actor_role: req.user.role, action: 'input.rejected', target: `config:${key}`,
        outcome: 'blocked', request_id: req.id, ip_prefix: ipPrefix(req.ip),
        details: { error_code: 'VALIDATION_FAILED', reason },
      });
      return sendError(req, res, 400, 'VALIDATION_FAILED', 'Invalid configuration value');
    };

    const schema = VALUE_SCHEMAS[key];
    if (!schema) return bad('unknown_key');
    if (!confirmed(req, res, `config:${key}`)) return;
    const body = z.object({ value: z.any(), confirm: z.literal(true) }).strict().safeParse(req.body);
    if (!body.success) return bad('bad_body');
    const parsed = schema.safeParse(body.data.value);
    if (!parsed.success) return bad('bad_value');

    if (THRESHOLD_KEYS.includes(key)) {
      const t = Object.fromEntries(THRESHOLD_KEYS.map((k) => [k, getConfig(db, k)]));
      t[key] = parsed.data;
      if (!(t['risk.threshold.medium'] < t['risk.threshold.high'] && t['risk.threshold.high'] < t['risk.threshold.critical'])) {
        return bad('threshold_order');
      }
    }

    const tx = db.transaction(() => {
      const oldValue = getConfig(db, key);
      const version = getConfigVersion(db) + 1;
      db.prepare('UPDATE config SET value = ?, version = ?, updated_by = ?, updated_at = ? WHERE key = ?')
        .run(JSON.stringify(parsed.data), version, req.user.id, new Date().toISOString(), key);
      appendAudit(db, {
        actor_id: req.user.id, actor_role: req.user.role, action: 'config.update', target: `config:${key}`,
        outcome: 'success', request_id: req.id, ip_prefix: ipPrefix(req.ip),
        details: { key, old: oldValue, new: parsed.data, config_version: version },
      });
      return version;
    });
    res.json({ key, value: parsed.data, config_version: tx.immediate() });
  });

  // ---- GET /api/admin/audit: newest first, optional filters, cursor paging ----
  const OUTCOMES = new Set(['success', 'failure', 'denied', 'blocked']);
  function auditFilter(query) {
    const where = [];
    const params = [];
    if (typeof query.action === 'string' && /^[a-z_.]{1,40}$/.test(query.action)) {
      where.push('action = ?'); params.push(query.action);
    }
    if (typeof query.outcome === 'string' && OUTCOMES.has(query.outcome)) {
      where.push('outcome = ?'); params.push(query.outcome);
    }
    return { where, params };
  }

  router.get('/audit', (req, res) => {
    const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 50, 1), 200);
    const before = parseInt(req.query.before_id, 10);
    const { where, params } = auditFilter(req.query);
    if (before > 0) { where.push('id < ?'); params.push(before); }
    const rows = db.prepare(
      `SELECT id, ts, actor_id, actor_role, action, target, outcome, ip_prefix, request_id, details
         FROM audit_events ${where.length ? `WHERE ${where.join(' AND ')}` : ''} ORDER BY id DESC LIMIT ?`
    ).all(...params, limit);
    const events = rows.map((r) => {
      let details = {};
      try { details = JSON.parse(r.details); } catch (_) { /* leave empty */ }
      return { ...r, details };
    });
    res.json({ events, next_before_id: rows.length === limit ? rows[rows.length - 1].id : null });
  });

  // ---- GET /api/admin/reports/audit: sanitised export of the audit log ----------
  // Includes the result of the hash-chain check at export time and the active configuration version,
  // and the export itself is audited with the digest of what was handed over.
  router.get('/reports/audit', (req, res) => {
    const parsed = z.object({
      format: z.enum(['json', 'csv']).default('json'),
      action: z.string().optional(), outcome: z.string().optional(),
    }).strict().safeParse(req.query);
    if (!parsed.success) return sendError(req, res, 400, 'VALIDATION_FAILED', 'Invalid filter');
    const { where, params } = auditFilter(parsed.data);
    const dbRows = db.prepare(
      `SELECT id, ts, actor_id, actor_role, action, target, outcome, ip_prefix, request_id, details
         FROM audit_events ${where.length ? `WHERE ${where.join(' AND ')}` : ''} ORDER BY id DESC LIMIT ?`
    ).all(...params, MAX_ROWS);
    const chain = verifyChain(db);
    const report = buildReport({
      type: 'audit_log',
      rows: auditRows(dbRows),
      meta: {
        config_version: getConfigVersion(db),
        chain: { ok: chain.ok, checked: chain.checked },
        filters: { action: parsed.data.action || null, outcome: parsed.data.outcome || null },
        note: 'Secrets are redacted when events are written. Identifiers are shortened. No emails or full IP addresses.',
      },
    });
    appendAudit(db, {
      ...auditBase(req, 'report:audit_log'), action: 'report.export', outcome: 'success',
      details: { format: parsed.data.format, rows: report.report.row_count, digest: report.integrity.digest, chain_ok: chain.ok },
    });
    const stamp = new Date().toISOString().slice(0, 10);
    res.set('X-Report-SHA256', report.integrity.digest);
    res.set('Content-Disposition', `attachment; filename="authshield-audit-${stamp}.${parsed.data.format}"`);
    if (parsed.data.format === 'csv') return res.type('text/csv').send(auditCsv(report.rows));
    return res.json(report);
  });

  // ---- Users: list, change role, unlock ---------------------------------------------
  router.get('/users', (req, res) => {
    res.json({
      users: usersRepo.listUsers(db).map((u) => ({
        id: u.id, username: u.username, email: u.email, role: u.role, totp_enabled: !!u.totp_enabled,
        locked: !!(u.locked_until && new Date(u.locked_until) > new Date()), locked_until: u.locked_until,
        last_login_at: u.last_login_at, created_at: u.created_at, you: u.id === req.user.id,
      })),
    });
  });

  const roleSchema = z.object({ role: z.enum(ROLES), confirm: z.literal(true) }).strict();

  router.put('/users/:id/role', (req, res) => {
    const target = `user:${String(req.params.id).slice(0, 36)}`;
    if (!UUID.test(req.params.id)) return sendError(req, res, 400, 'VALIDATION_FAILED', 'Invalid user id');
    if (!confirmed(req, res, target)) return;
    const parsed = roleSchema.safeParse(req.body);
    if (!parsed.success) return sendError(req, res, 400, 'VALIDATION_FAILED', 'Invalid role');
    const user = usersRepo.findById(db, req.params.id);
    if (!user) return sendError(req, res, 404, 'NOT_FOUND', 'User not found');
    // An admin cannot change their own role, so the system can never be left without an administrator.
    if (user.id === req.user.id) {
      appendAudit(db, { ...auditBase(req, target), action: 'input.rejected', outcome: 'blocked', details: { error_code: 'CONFLICT', reason: 'self_role_change' } });
      return sendError(req, res, 409, 'CONFLICT', 'You cannot change your own role');
    }
    const tx = db.transaction(() => {
      usersRepo.setRole(db, user.id, parsed.data.role);
      // Least privilege takes effect now: the user's existing sessions end and they sign in again.
      const ended = sessionsRepo.revokeAllForUser(db, user.id).changes;
      appendAudit(db, {
        ...auditBase(req, target), action: 'user.role_change', outcome: 'success',
        details: { old: user.role, new: parsed.data.role, sessions_ended: ended },
      });
      return ended;
    });
    res.json({ id: user.id, role: parsed.data.role, sessions_ended: tx.immediate() });
  });

  router.post('/users/:id/unlock', (req, res) => {
    const target = `user:${String(req.params.id).slice(0, 36)}`;
    if (!UUID.test(req.params.id)) return sendError(req, res, 400, 'VALIDATION_FAILED', 'Invalid user id');
    if (!confirmed(req, res, target)) return;
    const user = usersRepo.findById(db, req.params.id);
    if (!user) return sendError(req, res, 404, 'NOT_FOUND', 'User not found');
    const wasLocked = !!(user.locked_until && new Date(user.locked_until) > new Date());
    usersRepo.unlockUser(db, user.id);
    appendAudit(db, { ...auditBase(req, target), action: 'user.unlock', outcome: 'success', details: { was_locked: wasLocked } });
    res.json({ id: user.id, locked: false, was_locked: wasLocked });
  });

  // ---- GET /api/admin/audit/verify: recompute the whole hash chain ----------
  router.get('/audit/verify', (req, res) => res.json(verifyChain(db)));

  // ---- POST /api/admin/risk/simulate: what would these signals score right now? ----
  // Pure what-if using the live configuration. Nothing is stored and no real user is involved.
  const simulateSchema = z.object({
    context: z.enum(['login', 'sensitive_action']).default('login'),
    newDevice: z.boolean().default(false),
    newIpRange: z.boolean().default(false),
    recentFailures: int(0, 50).default(0),
    attemptsLastMinute: int(0, 100).default(0),
    hour: int(0, 23).default(14),
    usedRecoveryCode: z.boolean().default(false),
    trustedDevice: z.boolean().default(false),
  }).strict();

  router.post('/risk/simulate', (req, res) => {
    const parsed = simulateSchema.safeParse(req.body);
    if (!parsed.success) {
      return sendError(req, res, 400, 'VALIDATION_FAILED', 'Invalid input');
    }
    const decision = evaluate({ ...parsed.data, ipPrefix: '203.0.113.0/24' }, loadRiskConfig(db));
    res.json({ decision });
  });

  return router;
}

module.exports = { adminRouter };
