const { sha256, randomToken, safeEqualHex } = require('./crypto');
const sessionsRepo = require('../repo/sessions');
const { findById } = require('../repo/users');
const { getConfig } = require('../repo/config');

// Creates a brand-new session (always a new ID, which prevents fixation).
// The raw token and CSRF token are returned once; only hashes are stored.
function createSession(db, { userId, deviceId, ipPrefix, riskLevel = 'low', stepUpUntil = null }) {
  const idleAbsHours = getConfig(db, 'session.absolute_hours');
  const token = randomToken();
  const csrfToken = randomToken();
  const now = new Date();
  const expiresAt = new Date(now.getTime() + idleAbsHours * 3600 * 1000).toISOString();
  sessionsRepo.insertSession(db, {
    id_hash: sha256(token),
    user_id: userId,
    device_id: deviceId,
    created_at: now.toISOString(),
    expires_at: expiresAt,
    last_seen_at: now.toISOString(),
    ip_prefix: ipPrefix,
    risk_level: riskLevel,
    step_up_until: stepUpUntil,
    csrf_token_hash: sha256(csrfToken),
  });
  return { token, csrfToken, expiresAt, idHash: sha256(token) };
}

// Returns { session, user } for a valid session token, otherwise null.
// Enforces: exists, not revoked, absolute expiry, idle timeout.
function resolveSession(db, token) {
  if (!token || typeof token !== 'string') return null;
  const session = sessionsRepo.findSession(db, sha256(token));
  if (!session || session.revoked_at) return null;
  const now = Date.now();
  if (new Date(session.expires_at).getTime() <= now) return null;
  const idleMs = getConfig(db, 'session.idle_minutes') * 60 * 1000;
  if (new Date(session.last_seen_at).getTime() + idleMs <= now) return null;
  const user = findById(db, session.user_id);
  if (!user) return null;
  sessionsRepo.touchSession(db, session.id_hash);
  return { session, user };
}

function csrfMatches(session, presentedToken) {
  return safeEqualHex(session.csrf_token_hash, sha256(presentedToken || ''));
}

function revokeByToken(db, token) {
  if (token) sessionsRepo.revokeSession(db, sha256(token));
}

module.exports = { createSession, resolveSession, csrfMatches, revokeByToken };
