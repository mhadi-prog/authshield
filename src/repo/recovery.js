const crypto = require('crypto');

// Deletes the user's previous codes and inserts the new batch in one transaction.
function replaceBatch(db, userId, batchId, hashes) {
  const now = new Date().toISOString();
  const tx = db.transaction(() => {
    db.prepare('DELETE FROM recovery_codes WHERE user_id = ?').run(userId);
    const ins = db.prepare(
      'INSERT INTO recovery_codes (id, user_id, batch_id, code_hash, used_at, created_at) VALUES (?, ?, ?, ?, NULL, ?)'
    );
    for (const h of hashes) ins.run(crypto.randomUUID(), userId, batchId, h, now);
  });
  tx();
}

const listForUser = (db, userId) =>
  db.prepare('SELECT * FROM recovery_codes WHERE user_id = ?').all(userId);

// True only if this call is the one that consumed the code.
function markUsed(db, id) {
  const r = db.prepare('UPDATE recovery_codes SET used_at = ? WHERE id = ? AND used_at IS NULL')
    .run(new Date().toISOString(), id);
  return r.changes === 1;
}

function counts(db, userId) {
  return db.prepare(
    'SELECT COUNT(*) AS total, COALESCE(SUM(used_at IS NULL), 0) AS remaining FROM recovery_codes WHERE user_id = ?'
  ).get(userId);
}

const deleteAll = (db, userId) => db.prepare('DELETE FROM recovery_codes WHERE user_id = ?').run(userId);

module.exports = { replaceBatch, listForUser, markUsed, counts, deleteAll };
