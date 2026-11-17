const crypto = require('crypto');

// ---- risk_decisions ---------------------------------------------------------

function insertDecision(db, d) {
  const id = crypto.randomUUID();
  db.prepare(
    `INSERT INTO risk_decisions
      (id, user_id, session_id_hash, device_id, context, score, level, action, rules_fired, thresholds,
       config_version, engine_version, reason, created_at)
     VALUES
      (@id, @user_id, @session_id_hash, @device_id, @context, @score, @level, @action, @rules_fired, @thresholds,
       @config_version, @engine_version, @reason, @created_at)`
  ).run({
    id,
    user_id: d.user_id,
    session_id_hash: d.session_id_hash ?? null,
    device_id: d.device_id ?? null,
    context: d.context,
    score: d.score,
    level: d.level,
    action: d.action,
    rules_fired: JSON.stringify(d.rules_fired),
    thresholds: JSON.stringify(d.thresholds),
    config_version: d.config_version,
    engine_version: d.engine_version,
    reason: d.reason,
    created_at: new Date().toISOString(),
  });
  return id;
}

// Links a decision made before the session existed (password step) to the session it produced.
function attachSession(db, decisionId, sessionIdHash, deviceId) {
  db.prepare('UPDATE risk_decisions SET session_id_hash = ?, device_id = ? WHERE id = ?')
    .run(sessionIdHash, deviceId, decisionId);
}

function findDecision(db, id, userId) {
  if (!id) return null;
  return db.prepare('SELECT * FROM risk_decisions WHERE id = ? AND user_id = ?').get(id, userId) || null;
}

function listForUser(db, userId, limit = 20) {
  return db.prepare('SELECT * FROM risk_decisions WHERE user_id = ? ORDER BY created_at DESC, rowid DESC LIMIT ?')
    .all(userId, limit);
}

// Filtered history for one user (newest first). Filters are validated by the caller; values are bound, never concatenated.
function searchForUser(db, userId, f = {}) {
  const where = ['user_id = ?'];
  const params = [userId];
  if (f.level) { where.push('level = ?'); params.push(f.level); }
  if (f.context) { where.push('context = ?'); params.push(f.context); }
  if (f.action) { where.push('action = ?'); params.push(f.action); }
  if (f.from) { where.push('created_at >= ?'); params.push(f.from); }
  if (f.to) { where.push('created_at <= ?'); params.push(f.to); }
  const w = where.join(' AND ');
  const total = db.prepare(`SELECT COUNT(*) AS c FROM risk_decisions WHERE ${w}`).get(...params).c;
  const rows = db.prepare(`SELECT * FROM risk_decisions WHERE ${w} ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?`)
    .all(...params, f.limit ?? 20, f.offset ?? 0);
  return { total, rows };
}

// ---- signal queries -----------------------------------------------------------

// True if the user has ever had a session: before that there is no "normal" to compare against.
const hasPriorSessions = (db, userId) =>
  !!db.prepare('SELECT 1 FROM sessions WHERE user_id = ? LIMIT 1').get(userId);

const ipSeenSince = (db, userId, prefix, sinceIso) =>
  !!db.prepare('SELECT 1 FROM sessions WHERE user_id = ? AND ip_prefix = ? AND created_at >= ? LIMIT 1')
    .get(userId, prefix, sinceIso);

const FAILURE_ACTIONS = "('auth.login','totp.verify','recovery.use','recovery.reuse_blocked')";
const ATTEMPT_ACTIONS = "('auth.login','totp.verify','recovery.use')";

const countRecentFailures = (db, userId, sinceIso) =>
  db.prepare(
    `SELECT COUNT(*) AS c FROM audit_events
      WHERE actor_id = ? AND outcome = 'failure' AND action IN ${FAILURE_ACTIONS} AND ts >= ?`
  ).get(userId, sinceIso).c;

function countAttemptsFromIp(db, prefix, sinceIso) {
  if (!prefix) return 0;
  return db.prepare(
    `SELECT COUNT(*) AS c FROM audit_events WHERE ip_prefix = ? AND action IN ${ATTEMPT_ACTIONS} AND ts >= ?`
  ).get(prefix, sinceIso).c;
}

module.exports = {
  insertDecision, attachSession, findDecision, listForUser, searchForUser,
  hasPriorSessions, ipSeenSince, countRecentFailures, countAttemptsFromIp,
};
