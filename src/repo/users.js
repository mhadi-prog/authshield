const crypto = require('crypto');

function createUser(db, { username, email, passwordHash, role = 'operator' }) {
  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO users (id, username, email, password_hash, role, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  ).run(id, username, email, passwordHash, role, now, now);
  return findById(db, id);
}

function findByUsername(db, username) {
  return db.prepare('SELECT * FROM users WHERE username = ?').get(username);
}

function findById(db, id) {
  return db.prepare('SELECT * FROM users WHERE id = ?').get(id);
}

// Clears an expired lockout so the counter starts fresh.
function clearExpiredLock(db, user) {
  if (user.locked_until && new Date(user.locked_until) <= new Date()) {
    db.prepare('UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?').run(user.id);
    return findById(db, user.id);
  }
  return user;
}

// Increments the failure counter; locks the account when the limit is reached.
function recordFailure(db, userId, maxAttempts, lockoutMinutes) {
  const now = new Date();
  const tx = db.transaction(() => {
    db.prepare('UPDATE users SET failed_attempts = failed_attempts + 1, updated_at = ? WHERE id = ?')
      .run(now.toISOString(), userId);
    const u = findById(db, userId);
    if (u.failed_attempts >= maxAttempts) {
      const until = new Date(now.getTime() + lockoutMinutes * 60000).toISOString();
      db.prepare('UPDATE users SET locked_until = ? WHERE id = ?').run(until, userId);
      return { locked: true, lockedUntil: until, attempts: u.failed_attempts };
    }
    return { locked: false, lockedUntil: null, attempts: u.failed_attempts };
  });
  return tx();
}

function recordSuccess(db, userId) {
  const now = new Date().toISOString();
  db.prepare(
    'UPDATE users SET failed_attempts = 0, locked_until = NULL, last_login_at = ?, updated_at = ? WHERE id = ?'
  ).run(now, now, userId);
}

const lockUntil = (db, userId, untilIso) =>
  db.prepare('UPDATE users SET locked_until = ?, updated_at = ? WHERE id = ?')
    .run(untilIso, new Date().toISOString(), userId);

const setTotpSecret = (db, userId, enc) =>
  db.prepare('UPDATE users SET totp_secret_enc = ?, totp_enabled = 0, totp_last_step = NULL, updated_at = ? WHERE id = ?')
    .run(enc, new Date().toISOString(), userId);

const enableTotp = (db, userId) =>
  db.prepare('UPDATE users SET totp_enabled = 1, updated_at = ? WHERE id = ?').run(new Date().toISOString(), userId);

const disableTotp = (db, userId) =>
  db.prepare('UPDATE users SET totp_enabled = 0, totp_secret_enc = NULL, totp_last_step = NULL, updated_at = ? WHERE id = ?')
    .run(new Date().toISOString(), userId);

// Replay protection: succeeds only if `step` is newer than every step accepted before.
function advanceTotpStep(db, userId, step) {
  const r = db.prepare(
    'UPDATE users SET totp_last_step = ? WHERE id = ? AND (totp_last_step IS NULL OR totp_last_step < ?)'
  ).run(step, userId, step);
  return r.changes === 1;
}

const listUsers = (db) => db.prepare(
  `SELECT id, username, email, role, totp_enabled, failed_attempts, locked_until, last_login_at, created_at
     FROM users ORDER BY created_at ASC, rowid ASC`).all();

const countAdmins = (db) => db.prepare("SELECT COUNT(*) AS c FROM users WHERE role = 'admin'").get().c;

const setRole = (db, userId, role) =>
  db.prepare('UPDATE users SET role = ?, updated_at = ? WHERE id = ?').run(role, new Date().toISOString(), userId);

const unlockUser = (db, userId) =>
  db.prepare('UPDATE users SET failed_attempts = 0, locked_until = NULL, updated_at = ? WHERE id = ?')
    .run(new Date().toISOString(), userId);

module.exports = {
  listUsers, countAdmins, setRole, unlockUser,
  createUser, findByUsername, findById, clearExpiredLock, recordFailure, recordSuccess,
  setTotpSecret, enableTotp, disableTotp, advanceTotpStep, lockUntil,
};
