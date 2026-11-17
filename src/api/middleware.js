const { resolveSession, csrfMatches } = require('../engine/session');
const { appendAudit } = require('../repo/audit');
const { ipPrefix, sendError } = require('./util');

const SESSION_COOKIE = 'as_sid';
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

// Loads the session and user from the cookie. Responds 401 if missing, expired or revoked.
function requireAuth(db) {
  return (req, res, next) => {
    const resolved = resolveSession(db, req.cookies && req.cookies[SESSION_COOKIE]);
    if (!resolved) return sendError(req, res, 401, 'AUTH_REQUIRED', 'Authentication required');
    req.session = resolved.session;
    req.user = resolved.user;
    next();
  };
}

// CSRF defence for cookie sessions: state-changing requests must carry the
// per-session token in the X-CSRF-Token header (cookies alone are not enough).
function requireCsrf(db) {
  return (req, res, next) => {
    if (SAFE_METHODS.has(req.method)) return next();
    if (!csrfMatches(req.session, req.get('x-csrf-token'))) {
      appendAudit(db, {
        actor_id: req.user.id, actor_role: req.user.role, action: 'access.denied',
        target: `route:${req.method} ${req.baseUrl}${req.path}`, outcome: 'denied',
        ip_prefix: ipPrefix(req.ip), request_id: req.id, details: { error_code: 'CSRF_INVALID' },
      });
      return sendError(req, res, 403, 'CSRF_INVALID', 'Invalid CSRF token');
    }
    next();
  };
}

// Server-side role check. Hiding buttons in the UI is never the control.
function requireRole(db, ...roles) {
  return (req, res, next) => {
    if (!roles.includes(req.user.role)) {
      appendAudit(db, {
        actor_id: req.user.id, actor_role: req.user.role, action: 'access.denied',
        target: `route:${req.method} ${req.baseUrl}${req.path}`, outcome: 'denied',
        ip_prefix: ipPrefix(req.ip), request_id: req.id,
        details: { error_code: 'FORBIDDEN', required: roles },
      });
      return sendError(req, res, 403, 'FORBIDDEN', 'Forbidden');
    }
    next();
  };
}

module.exports = { SESSION_COOKIE, requireAuth, requireCsrf, requireRole };
