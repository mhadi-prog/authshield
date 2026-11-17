const users = require('../repo/users');
const { getConfig } = require('../repo/config');
const { appendAudit } = require('../repo/audit');
const { ipPrefix } = require('./util');

// One place that counts a failed credential check (password, TOTP code or recovery code)
// toward the lockout, audits it, and audits the lock if it was triggered.
function registerFailure(db, req, user, { action = 'auth.login', details = {} } = {}) {
  const f = users.recordFailure(
    db, user.id, getConfig(db, 'auth.max_failed_attempts'), getConfig(db, 'auth.lockout_minutes')
  );
  const base = {
    actor_id: user.id, actor_role: user.role, target: `user:${user.id}`,
    request_id: req.id, ip_prefix: ipPrefix(req.ip),
  };
  appendAudit(db, { ...base, action, outcome: 'failure', details: { ...details, attempts: f.attempts } });
  if (f.locked) {
    appendAudit(db, {
      ...base, action: 'auth.account_locked', outcome: 'blocked',
      details: { attempts: f.attempts, locked_until: f.lockedUntil },
    });
  }
  return f;
}

module.exports = { registerFailure };
