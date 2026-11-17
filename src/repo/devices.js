const crypto = require('crypto');

// Finds or creates the device row for (user, fingerprint). Returns { device, isNew }.
function upsertDevice(db, { userId, fingerprintHash, label, ipPrefix }) {
  const now = new Date().toISOString();
  const existing = db
    .prepare('SELECT * FROM devices WHERE user_id = ? AND fingerprint_hash = ?')
    .get(userId, fingerprintHash);
  if (existing) {
    db.prepare('UPDATE devices SET last_seen_at = ?, ip_prefix = ? WHERE id = ?')
      .run(now, ipPrefix, existing.id);
    return { device: { ...existing, last_seen_at: now, ip_prefix: ipPrefix }, isNew: false };
  }
  const id = crypto.randomUUID();
  db.prepare(
    `INSERT INTO devices (id, user_id, fingerprint_hash, label, ip_prefix, trusted, first_seen_at, last_seen_at)
     VALUES (?, ?, ?, ?, ?, 0, ?, ?)`
  ).run(id, userId, fingerprintHash, label, ipPrefix, now, now);
  return { device: db.prepare('SELECT * FROM devices WHERE id = ?').get(id), isNew: true };
}

// Read-only lookup: scoring must not create a device row for a login that may still be refused.
const findDevice = (db, userId, fingerprintHash) =>
  db.prepare('SELECT * FROM devices WHERE user_id = ? AND fingerprint_hash = ?').get(userId, fingerprintHash) || null;

const findDeviceById = (db, id) => db.prepare('SELECT * FROM devices WHERE id = ?').get(id) || null;

const markTrusted = (db, deviceId) => db.prepare('UPDATE devices SET trusted = 1 WHERE id = ?').run(deviceId);

module.exports = { upsertDevice, findDevice, findDeviceById, markTrusted };
