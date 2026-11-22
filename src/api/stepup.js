const { assessAndAudit } = require('./decision');
const { findDeviceById } = require('../repo/devices');
const { appendAudit } = require('../repo/audit');
const { ipPrefix, sendError } = require('./util');

// Gate for sensitive actions. Scores the request (context 'sensitive_action') and then:
//   allow                       -> proceed (e.g. trusted device)
//   require_totp / step_up      -> proceed only if the session completed a step-up recently,
//                                  otherwise 401 STEPUP_REQUIRED (client calls POST /api/auth/step-up)
//   deny                        -> 403
// Use after requireAuth. opts.clock / opts.hour exist so tests do not depend on the wall clock.
function requireStepUp(db, opts = {}) {
  return (req, res, next) => {
    const now = opts.clock ? opts.clock() : new Date();
    const prefix = ipPrefix(req.ip);
    const decision = assessAndAudit(db, req, {
      context: 'sensitive_action',
      user: req.user,
      device: findDeviceById(db, req.session.device_id),
      ipPrefix: prefix,
      sessionIdHash: req.session.id_hash,
      now,
      hour: opts.hour ? opts.hour() : undefined,
    });
    const base = {
      actor_id: req.user.id, actor_role: req.user.role, target: `route:${req.method} ${req.baseUrl}${req.path}`,
      request_id: req.id, ip_prefix: prefix,
    };

    if (decision.action === 'deny') {
      appendAudit(db, { ...base, action: 'access.denied', outcome: 'denied', details: { error_code: 'FORBIDDEN', decision_id: decision.id } });
      return sendError(req, res, 403, 'FORBIDDEN', 'Action blocked by risk policy');
    }
    if (decision.action === 'allow') return next();

    const fresh = req.session.step_up_until && new Date(req.session.step_up_until) > now;
    if (fresh) return next();

    if (!req.user.totp_enabled) {
      appendAudit(db, { ...base, action: 'access.denied', outcome: 'denied', details: { error_code: 'FORBIDDEN', reason: 'totp_not_enrolled', decision_id: decision.id } });
      return sendError(req, res, 403, 'FORBIDDEN', 'Enable TOTP to perform this action');
    }
    appendAudit(db, { ...base, action: 'stepup.challenge', outcome: 'blocked', details: { error_code: 'STEPUP_REQUIRED', decision_id: decision.id } });
    return sendError(req, res, 401, 'STEPUP_REQUIRED', 'Step-up verification required');
  };
}

module.exports = { requireStepUp };
