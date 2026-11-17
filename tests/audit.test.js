const { openDb } = require('../src/repo/db');
const { appendAudit, verifyChain, GENESIS_HASH } = require('../src/repo/audit');

let db;
beforeEach(() => { db = openDb(':memory:'); });
afterEach(() => db.close());

describe('schema', () => {
  test('all required tables exist', () => {
    const names = db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map((r) => r.name);
    for (const t of ['users', 'devices', 'sessions', 'recovery_codes', 'risk_decisions', 'audit_events', 'config']) {
      expect(names).toContain(t);
    }
  });

  test('default config is seeded with version 1', () => {
    const row = db.prepare("SELECT value, version FROM config WHERE key = 'risk.threshold.high'").get();
    expect(JSON.parse(row.value)).toBe(60);
    expect(row.version).toBe(1);
  });

  test('invalid role is rejected by CHECK constraint', () => {
    const now = new Date().toISOString();
    expect(() =>
      db.prepare(
        `INSERT INTO users (id, username, email, password_hash, role, created_at, updated_at)
         VALUES ('u1','bob','bob@example.com','x','superuser',?,?)`
      ).run(now, now)
    ).toThrow();
  });
});

describe('audit log', () => {
  test('first event links to genesis and chain verifies', () => {
    const e = appendAudit(db, { action: 'system.start', outcome: 'success' });
    expect(e.prev_hash).toBe(GENESIS_HASH);
    appendAudit(db, { action: 'auth.login', outcome: 'failure', actor_id: 'u1' });
    appendAudit(db, { action: 'auth.login', outcome: 'success', actor_id: 'u1' });
    expect(verifyChain(db)).toEqual({ ok: true, checked: 3, brokenAtId: null });
  });

  test('UPDATE and DELETE are blocked by triggers', () => {
    appendAudit(db, { action: 'system.start', outcome: 'success' });
    expect(() => db.prepare("UPDATE audit_events SET outcome = 'failure'").run()).toThrow(/append-only/);
    expect(() => db.prepare('DELETE FROM audit_events').run()).toThrow(/append-only/);
  });

  test('tampering (with triggers removed) is detected by verifyChain', () => {
    appendAudit(db, { action: 'a', outcome: 'success' });
    appendAudit(db, { action: 'b', outcome: 'success' });
    appendAudit(db, { action: 'c', outcome: 'success' });
    db.exec('DROP TRIGGER audit_no_update');
    db.prepare("UPDATE audit_events SET outcome = 'failure' WHERE id = 2").run();
    const result = verifyChain(db);
    expect(result.ok).toBe(false);
    expect(result.brokenAtId).toBe(2);
  });

  test('secrets are redacted from details, including nested', () => {
    appendAudit(db, {
      action: 'auth.login', outcome: 'failure',
      details: { password: 'hunter2hunter2', nested: { totp_code: '123456' }, error_code: 'AUTH_INVALID' },
    });
    const row = db.prepare('SELECT details FROM audit_events').get();
    const d = JSON.parse(row.details);
    expect(d.password).toBe('[REDACTED]');
    expect(d.nested.totp_code).toBe('[REDACTED]');
    expect(d.error_code).toBe('AUTH_INVALID');
    expect(row.details).not.toContain('hunter2');
  });
});
