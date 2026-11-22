const express = require('express');
const { z } = require('zod');
const riskRepo = require('../repo/risk');
const { appendAudit } = require('../repo/audit');
const { buildReport, decisionRows, decisionCsv, MAX_ROWS } = require('../engine/report');
const { requireAuth } = require('./middleware');
const { ipPrefix, sendError } = require('./util');

// Date filters accept YYYY-MM-DD (whole day) or a full ISO timestamp.
const isoDay = z.string().regex(/^\d{4}-\d{2}-\d{2}$/);
const isoTime = z.string().datetime();
const when = z.union([isoDay, isoTime]);

const filterSchema = z.object({
  level: z.enum(['low', 'medium', 'high', 'critical']).optional(),
  context: z.enum(['login', 'sensitive_action']).optional(),
  action: z.enum(['allow', 'require_totp', 'step_up', 'deny']).optional(),
  from: when.optional(),
  to: when.optional(),
  limit: z.coerce.number().int().min(1).max(100).default(20),
  offset: z.coerce.number().int().min(0).max(100000).default(0),
}).strict();

const exportSchema = filterSchema.omit({ limit: true, offset: true }).extend({
  format: z.enum(['json', 'csv']).default('json'),
}).strict();

const startOf = (v) => (/^\d{4}-\d{2}-\d{2}$/.test(v) ? `${v}T00:00:00.000Z` : v);
const endOf = (v) => (/^\d{4}-\d{2}-\d{2}$/.test(v) ? `${v}T23:59:59.999Z` : v);

function toRepoFilters(p) {
  return {
    level: p.level, context: p.context, action: p.action,
    from: p.from && startOf(p.from), to: p.to && endOf(p.to),
  };
}

// Role difference (spec T6): operators and admins see the full evidence for their own decisions;
// viewers get a summary only (no rules_fired or threshold snapshot). Everything is scoped to the caller.
function riskRouter(db) {
  const router = express.Router();
  router.use(requireAuth(db));

  const bad = (req, res) => sendError(req, res, 400, 'VALIDATION_FAILED', 'Invalid filter');

  // ---- GET /api/risk/decisions: history with filters and paging ----------------
  router.get('/decisions', (req, res) => {
    const parsed = filterSchema.safeParse(req.query);
    if (!parsed.success) return bad(req, res);
    const p = parsed.data;
    const { total, rows } = riskRepo.searchForUser(db, req.user.id, { ...toRepoFilters(p), limit: p.limit, offset: p.offset });
    res.json({
      decisions: decisionRows(rows, { full: req.user.role !== 'viewer' }),
      total, limit: p.limit, offset: p.offset,
    });
  });

  // ---- GET /api/risk/decisions/export: sanitised report of the caller's own history ----
  // The export is recorded in the audit log together with the digest of what was exported.
  router.get('/decisions/export', (req, res) => {
    const parsed = exportSchema.safeParse(req.query);
    if (!parsed.success) return bad(req, res);
    const p = parsed.data;
    const full = req.user.role !== 'viewer';
    const { rows } = riskRepo.searchForUser(db, req.user.id, { ...toRepoFilters(p), limit: MAX_ROWS, offset: 0 });
    const report = buildReport({
      type: 'decision_history',
      rows: decisionRows(rows, { full }),
      meta: {
        user: req.user.username,
        detail: full ? 'full' : 'summary',
        filters: toRepoFilters(p),
        note: 'No passwords, codes, secrets, email addresses or full IP addresses are included.',
      },
    });
    appendAudit(db, {
      actor_id: req.user.id, actor_role: req.user.role, action: 'report.export', target: 'report:decision_history',
      outcome: 'success', request_id: req.id, ip_prefix: ipPrefix(req.ip),
      details: { format: p.format, rows: report.report.row_count, digest: report.integrity.digest, filters: toRepoFilters(p) },
    });
    const stamp = new Date().toISOString().slice(0, 10);
    res.set('X-Report-SHA256', report.integrity.digest);
    res.set('Content-Disposition', `attachment; filename="authshield-decisions-${stamp}.${p.format}"`);
    if (p.format === 'csv') return res.type('text/csv').send(decisionCsv(report.rows, { full }));
    return res.json(report);
  });

  return router;
}

module.exports = { riskRouter };
