function insertSession(db, s) {
  db.prepare(
    `INSERT INTO sessions
      (id_hash, user_id, device_id, created_at, expires_at, last_seen_at, ip_prefix, risk_level, step_up_until, csrf_token_hash, revoked_at)
     VALUES (@id_hash, @user_id, @device_id, @created_at, @expires_at, @last_seen_at, @ip_prefix, @risk_level, @step_up_until, @csrf_token_hash, NULL)`
  ).run(s);
}

function findSession(db, idHash) {
  return db.prepare('SELECT * FROM sessions WHERE id_hash = ?').get(idHash);
}

function touchSession(db, idHash) {
  db.prepare('UPDATE sessions SET last_seen_at = ? WHERE id_hash = ?').run(new Date().toISOString(), idHash);
}

function revokeSession(db, idHash) {
  db.prepare('UPDATE sessions SET revoked_at = ? WHERE id_hash = ? AND revoked_at IS NULL')
    .run(new Date().toISOString(), idHash);
}

const setCsrfHash = (db, idHash, csrfHash) =>
  db.prepare('UPDATE sessions SET csrf_token_hash = ? WHERE id_hash = ?').run(csrfHash, idHash);

const setStepUp = (db, idHash, untilIso) =>
  db.prepare('UPDATE sessions SET step_up_until = ? WHERE id_hash = ?').run(untilIso, idHash);

const revokeAllForUser = (db, userId) =>
  db.prepare('UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL')
    .run(new Date().toISOString(), userId);

module.exports = {
  revokeAllForUser, insertSession, findSession, touchSession, revokeSession, setStepUp, setCsrfHash };
