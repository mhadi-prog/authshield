const crypto = require('crypto');

const GENESIS_HASH = '0'.repeat(64);

// Keys that must never reach the audit log, at any nesting depth.
const REDACT_KEYS = new Set([
  'password', 'password_hash', 'new_password', 'old_password',
  'totp_secret', 'totp_code', 'recovery_code', 'token', 'session_token',
  'secret', 'csrf_token', 'authorization', 'cookie',
]);

function redact(value) {
  if (Array.isArray(value)) return value.map(redact);
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = REDACT_KEYS.has(k.toLowerCase()) ? '[REDACTED]' : redact(v);
    }
    return out;
  }
  return value;
}

function computeHash(prevHash, e) {
  const payload = JSON.stringify([
    prevHash, e.ts, e.actor_id, e.actor_role, e.action,
    e.target, e.outcome, e.ip_prefix, e.request_id, e.details,
  ]);
  return crypto.createHash('sha256').update(payload).digest('hex');
}

// Appends one event to the hash-chained, append-only audit log.
function appendAudit(db, evt) {
  const tx = db.transaction(() => {
    const last = db.prepare('SELECT hash FROM audit_events ORDER BY id DESC LIMIT 1').get();
    const prevHash = last ? last.hash : GENESIS_HASH;
    const row = {
      ts: new Date().toISOString(),
      actor_id: evt.actor_id ?? null,
      actor_role: evt.actor_role ?? null,
      action: evt.action,
      target: evt.target ?? null,
      outcome: evt.outcome,
      ip_prefix: evt.ip_prefix ?? null,
      request_id: evt.request_id || crypto.randomUUID(),
      details: JSON.stringify(redact(evt.details || {})),
    };
    const hash = computeHash(prevHash, row);
    db.prepare(
      `INSERT INTO audit_events
        (ts, actor_id, actor_role, action, target, outcome, ip_prefix, request_id, details, prev_hash, hash)
       VALUES (@ts, @actor_id, @actor_role, @action, @target, @outcome, @ip_prefix, @request_id, @details, @prev_hash, @hash)`
    ).run({ ...row, prev_hash: prevHash, hash });
    return { ...row, prev_hash: prevHash, hash };
  });
  return tx.immediate();
}

// Re-computes the whole chain. Returns { ok, checked, brokenAtId }.
function verifyChain(db) {
  const rows = db.prepare('SELECT * FROM audit_events ORDER BY id ASC').all();
  let prev = GENESIS_HASH;
  for (const r of rows) {
    if (r.prev_hash !== prev || computeHash(prev, r) !== r.hash) {
      return { ok: false, checked: rows.length, brokenAtId: r.id };
    }
    prev = r.hash;
  }
  return { ok: true, checked: rows.length, brokenAtId: null };
}

module.exports = { appendAudit, verifyChain, redact, GENESIS_HASH };
