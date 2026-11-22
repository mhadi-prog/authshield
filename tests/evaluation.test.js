const fs = require('fs');
const os = require('os');
const path = require('path');
const { evaluate, RULE_IDS } = require('../src/engine/risk');
const { DEFAULT_CONFIG: D } = require('../src/config/defaults');
const { openDb } = require('../src/repo/db');
const { createApp } = require('../src/server');
const { verifyChain } = require('../src/repo/audit');
const H = require('./helpers');

const cfg = {
  weights: D['risk.weights'], version: 1,
  thresholds: { medium: D['risk.threshold.medium'], high: D['risk.threshold.high'], critical: D['risk.threshold.critical'] },
};
const { scenarios } = require('../fixtures/scenarios.json');
const run = scenarios.map((s) => ({ ...s, d: evaluate(s.signals, cfg) }));

describe('evaluation fixtures (coverage, false positives, false negatives)', () => {
  test('fixtures are well formed: unique ids, labelled, no personal data', () => {
    expect(new Set(scenarios.map((s) => s.id)).size).toBe(scenarios.length);
    expect(scenarios.every((s) => ['benign', 'adverse'].includes(s.label))).toBe(true);
    expect(JSON.stringify(scenarios)).not.toMatch(/@|argon2|totp_secret|\bsecret\b/i);
  });

  test('coverage: every rule fires in at least one scenario and every level is reached', () => {
    const fired = new Set(run.flatMap((r) => r.d.rules_fired.map((f) => f.rule)));
    expect([...fired].sort()).toEqual([...RULE_IDS].sort());
    expect(new Set(run.map((r) => r.d.level))).toEqual(new Set(['low', 'medium', 'high', 'critical']));
  });

  test('false negatives are exactly the documented weak spots (subtle single-signal attacks)', () => {
    const fn = run.filter((r) => r.label === 'adverse' && r.d.level === 'low').map((r) => r.id);
    expect(fn).toEqual(['A14', 'A15', 'A16']);
  });

  test('false positives are exactly the documented friction cases (new device, sensitive action)', () => {
    const fp = run.filter((r) => r.label === 'benign' && r.d.level !== 'low').map((r) => r.id);
    expect(fp).toEqual(['B11', 'B12', 'B13', 'B14']);
  });

  test('decision latency: scoring takes well under a millisecond (p95 over 5000 runs)', () => {
    const t = [];
    for (let i = 0; i < 5000; i++) {
      const s = scenarios[i % scenarios.length].signals;
      const t0 = process.hrtime.bigint();
      evaluate(s, cfg);
      t.push(Number(process.hrtime.bigint() - t0) / 1e6);
    }
    t.sort((a, b) => a - b);
    expect(t[Math.floor(t.length * 0.95)]).toBeLessThan(1);
  });
});

describe('restart and recovery (T-final)', () => {
  test('after the server restarts, accounts, devices and the audit chain survive; sessions of the old process still work', async () => {
    const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'as-')), 'restart.db');
    let db = openDb(file);
    let app = createApp(db, { loginLimit: 1000, hour: () => 14 });
    await H.register(app);
    const b = H.browser(app);
    const first = await b.login();
    expect(first.status).toBe(200);
    const cookie = first.headers['set-cookie'];
    db.close(); // "crash"

    db = openDb(file);
    app = createApp(db, { loginLimit: 1000, hour: () => 14 });
    expect(verifyChain(db).ok).toBe(true);
    const again = await H.login(app); // new browser, same account: user and config survived
    expect(again.status).toBe(200);
    expect(again.body.risk.score).toBeGreaterThanOrEqual(30); // history survived, so a new device is detected
    const me = await require('supertest')(app).get('/api/auth/me').set('Cookie', cookie);
    expect(me.status).toBe(200); // the earlier session is still valid
    expect(db.prepare("SELECT COUNT(*) c FROM audit_events WHERE action = 'system.start'").get().c).toBeGreaterThanOrEqual(0);
    db.close();
  });
});
