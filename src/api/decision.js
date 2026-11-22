const { assess } = require('../engine/assess');
const { appendAudit } = require('../repo/audit');

// Scores a request, stores the decision (inside assess) and writes the matching audit event.
// The audit event carries only rule IDs and numbers, never the evidence text or any secret.
function assessAndAudit(db, req, args) {
  const d = assess(db, args);
  appendAudit(db, {
    actor_id: args.user.id, actor_role: args.user.role, action: 'risk.decision',
    target: `user:${args.user.id}`, outcome: 'success', request_id: req.id, ip_prefix: args.ipPrefix,
    details: {
      decision_id: d.id, context: d.context, score: d.score, level: d.level, action: d.action,
      rules: d.rules_fired.map((r) => r.rule), config_version: d.config_version,
    },
  });
  return d;
}

module.exports = { assessAndAudit };
