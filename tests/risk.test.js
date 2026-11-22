const request = require('supertest');
const { openDb } = require('../src/repo/db');
const { createApp } = require('../src/server');
const { evaluate, ENGINE_VERSION } = require('../src/engine/risk');
const { assess } = require('../src/engine/assess');
const { hashPassword } = require('../src/engine/password');
const users = require('../src/repo/users');
const { verifyChain } = require('../src/repo/audit');
const { DEFAULT_CONFIG } = require('../src/config/defaults');
const H = require('./helpers');

let db, app;
beforeEach(() => { db = openDb(':memory:'); app = createApp(db, { loginLimit: 1000, hour: () => 14 }); });
afterEach(() => db.close());

const W = DEFAULT_CONFIG['risk.weights'];
const cfg = (weights = W) => ({ weights, thresholds: { medium: 30, high: 60, critical: 85 }, version: 1 });
const sig = (o = {}) => ({
  context: 'login', ipPrefix: '203.0.113.0/24', newDevice: false, newIpRange: false, recentFailures: 0,
  attemptsLastMinute: 0, hour: 14, usedRecoveryCode: false, trustedDevice: false, ...o,
});
const setWeights = (patch) =>
  db.prepare("UPDATE config SET value = ? WHERE key = 'risk.weights'").run(JSON.stringify({ ...W, ...patch }));
const lastDecision = (context = 'login') => {
  const r = db.prepare('SELECT * FROM risk_decisions WHERE context = ? ORDER BY rowid DESC LIMIT 1').get(context);
  return { ...r, rules_fired: JSON.parse(r.rules_fired), thresholds: JSON.parse(r.thresholds) };
};
const ruleIds = (d) => d.rules_fired.map((r) => r.rule);
const latestSession = () => db.prepare('SELECT * FROM sessions ORDER BY rowid DESC LIMIT 1').get();

// ---------------------------------------------------------------------------
describe('evaluate (pure scoring)', () => {
  test('the worked example from docs/schemas.md: new device + new IP + 02:00 = 55, medium, TOTP', () => {
    const d = evaluate(sig({ newDevice: true, newIpRange: true, hour: 2 }), cfg());
    expect(d.score).toBe(55);
    expect(d.level).toBe('medium');
    expect(d.action).toBe('require_totp');
    expect(d.rules_fired.map((r) => [r.rule, r.weight])).toEqual([
      ['R1_NEW_DEVICE', 30], ['R2_NEW_IP_RANGE', 15], ['R4_UNUSUAL_HOUR', 10],
    ]);
    expect(d.reason).toBe('Score 55 (medium): new device, new IP range and unusual hour. TOTP required.');
    expect(d.engine_version).toBe(ENGINE_VERSION);
  });

  test('adding 3 recent failures to that example gives 80, high, step-up', () => {
    const d = evaluate(sig({ newDevice: true, newIpRange: true, hour: 2, recentFailures: 3 }), cfg());
    expect(d.score).toBe(80);
    expect(d.action).toBe('step_up');
  });

  test('every rule fires on its own with the documented weight and carries evidence', () => {
    const cases = [
      ['R1_NEW_DEVICE', { newDevice: true }, 30],
      ['R2_NEW_IP_RANGE', { newIpRange: true }, 15],
      ['R3_RECENT_FAILURES', { recentFailures: 3 }, 25],
      ['R4_UNUSUAL_HOUR', { hour: 3 }, 10],
      ['R5_RAPID_RETRY', { attemptsLastMinute: 6 }, 20],
      ['R6_RECOVERY_CODE_USED', { usedRecoveryCode: true }, 20],
      ['R7_SENSITIVE_ACTION', { context: 'sensitive_action' }, 30],
    ];
    for (const [id, patch, weight] of cases) {
      const d = evaluate(sig(patch), cfg());
      expect(d.rules_fired).toHaveLength(1);
      expect(d.rules_fired[0]).toMatchObject({ rule: id, weight });
      expect(d.rules_fired[0].evidence.length).toBeGreaterThan(5);
      expect(d.score).toBe(weight);
    }
  });

  test('rule boundaries: 2 failures and 5 attempts do not fire; 06:00 and 22:59 are usual hours', () => {
    expect(evaluate(sig({ recentFailures: 2 }), cfg()).rules_fired).toHaveLength(0);
    expect(evaluate(sig({ attemptsLastMinute: 5 }), cfg()).rules_fired).toHaveLength(0);
    expect(evaluate(sig({ hour: 6 }), cfg()).rules_fired).toHaveLength(0);
    expect(evaluate(sig({ hour: 22 }), cfg()).rules_fired).toHaveLength(0);
    expect(evaluate(sig({ hour: 23 }), cfg()).rules_fired).toHaveLength(1);
    expect(evaluate(sig({ hour: 5 }), cfg()).rules_fired).toHaveLength(1);
  });

  test('trusted device lowers the score and the reason says so', () => {
    const d = evaluate(sig({ context: 'sensitive_action', trustedDevice: true }), cfg());
    expect(d.score).toBe(10);
    expect(d.action).toBe('allow');
    expect(d.reason).toBe('Score 10 (low): sensitive action; trusted device lowered the score. Password is enough.');
  });

  test('score is clamped to 0-100', () => {
    expect(evaluate(sig({ trustedDevice: true }), cfg()).score).toBe(0);
    expect(evaluate(sig({ newDevice: true }), cfg({ ...W, R1_NEW_DEVICE: 500 })).score).toBe(100);
  });

  test.each([
    [29, 'low', 'allow'], [30, 'medium', 'require_totp'], [59, 'medium', 'require_totp'],
    [60, 'high', 'step_up'], [84, 'high', 'step_up'], [85, 'critical', 'deny'],
  ])('threshold boundary: score %i is %s / %s', (w, level, action) => {
    const d = evaluate(sig({ newDevice: true }), cfg({ ...W, R1_NEW_DEVICE: w }));
    expect(d.score).toBe(w);
    expect(d.level).toBe(level);
    expect(d.action).toBe(action);
  });

  test('weight 0 switches a rule off; the decision snapshots thresholds and config version', () => {
    const d = evaluate(sig({ newDevice: true }), { ...cfg({ ...W, R1_NEW_DEVICE: 0 }), version: 7 });
    expect(d.rules_fired).toHaveLength(0);
    expect(d.reason).toBe('Score 0 (low): no risk signals. Password is enough.');
    expect(d.thresholds).toEqual({ medium: 30, high: 60, critical: 85 });
    expect(d.config_version).toBe(7);
  });
});

// ---------------------------------------------------------------------------
describe('assess (signals from the database)', () => {
  async function aliceWithHistory() {
    await H.register(app);
    await H.login(app); // first login creates a session from 127.0.0.0/24
    return db.prepare('SELECT * FROM users').get();
  }
  const base = (user, over = {}) => ({ context: 'login', user, device: null, ipPrefix: '127.0.0.0/24', hour: 14, ...over });

  test('a brand-new user has no baseline, so a first login is not "new device" or "new IP"', async () => {
    await H.register(app);
    const user = db.prepare('SELECT * FROM users').get();
    const d = assess(db, base(user, { ipPrefix: '198.51.100.0/24' }));
    expect(d.rules_fired).toEqual([]);
    expect(d.score).toBe(0);
  });

  test('R1 and R2: an unseen device on an unseen network adds 30 + 15', async () => {
    const user = await aliceWithHistory();
    const d = assess(db, base(user, { ipPrefix: '198.51.100.0/24' }));
    expect(d.rules_fired.map((r) => r.rule)).toEqual(['R1_NEW_DEVICE', 'R2_NEW_IP_RANGE']);
    expect(d.score).toBe(45);
    expect(d.action).toBe('require_totp');
    expect(d.rules_fired[1].evidence).toContain('198.51.100.0/24');
  });

  test('R2 does not fire for a network the user has logged in from within 30 days', async () => {
    const user = await aliceWithHistory();
    expect(assess(db, base(user)).rules_fired.map((r) => r.rule)).toEqual(['R1_NEW_DEVICE']);
  });

  test('R2 forgets networks last seen more than 30 days ago', async () => {
    const user = await aliceWithHistory();
    db.prepare('UPDATE sessions SET created_at = ?').run(new Date(Date.now() - 31 * 86400000).toISOString());
    expect(assess(db, base(user)).rules_fired.map((r) => r.rule)).toContain('R2_NEW_IP_RANGE');
  });

  test('a known device row removes R1', async () => {
    const user = await aliceWithHistory();
    const device = db.prepare('SELECT * FROM devices').get();
    expect(assess(db, base(user, { device })).rules_fired).toEqual([]);
  });

  test('every decision is stored with rules, thresholds, versions and a readable reason', async () => {
    const user = await aliceWithHistory();
    const d = assess(db, base(user));
    const row = db.prepare('SELECT * FROM risk_decisions WHERE id = ?').get(d.id);
    expect(JSON.parse(row.rules_fired)[0].rule).toBe('R1_NEW_DEVICE');
    expect(JSON.parse(row.thresholds)).toEqual({ medium: 30, high: 60, critical: 85 });
    expect(row.config_version).toBe(1);
    expect(row.engine_version).toBe(ENGINE_VERSION);
    expect(row.reason).toMatch(/^Score 30 \(medium\): new device\./);
  });
});

// ---------------------------------------------------------------------------
describe('risk decisions at login', () => {
  test('first login: score 0, low, nothing fired; response explains it', async () => {
    await H.register(app);
    const res = await H.login(app);
    expect(res.status).toBe(200);
    expect(res.body.risk).toMatchObject({ score: 0, level: 'low', action: 'allow' });
    expect(lastDecision().rules_fired).toEqual([]);
    expect(res.body.enroll_totp_recommended).toBeUndefined();
  });

  test('second login from a new browser: R1 fires, medium; no TOTP yet so a session is issued with a nudge', async () => {
    await H.register(app);
    await H.login(app);
    const res = await H.login(app); // no cookies: looks like a new browser
    expect(res.status).toBe(200);
    expect(res.body.risk).toMatchObject({ score: 30, level: 'medium', action: 'require_totp' });
    expect(res.body.enroll_totp_recommended).toBe(true);
    const d = lastDecision();
    expect(ruleIds(d)).toEqual(['R1_NEW_DEVICE']);
    expect(d.session_id_hash).toBe(latestSession().id_hash); // decision is linked to the session it produced
    expect(d.device_id).toBe(latestSession().device_id);
    expect(latestSession().risk_level).toBe('medium');
  });

  test('the same browser is recognised: no R1 on the second login', async () => {
    await H.register(app);
    const b = H.browser(app);
    await b.login();
    const res = await b.login();
    expect(res.body.risk.level).toBe('low');
    expect(ruleIds(lastDecision())).toEqual([]);
  });

  test('R3: three failed attempts raise the next decision by 25', async () => {
    await H.register(app);
    const b = H.browser(app);
    await b.login();
    for (let i = 0; i < 3; i++) await b.login({ password: `wrong-password-${i}` });
    await b.login();
    const d = lastDecision();
    expect(ruleIds(d)).toEqual(['R3_RECENT_FAILURES']);
    expect(d.score).toBe(25);
    expect(d.rules_fired[0].evidence).toContain('3 failed attempts');
  });

  test('R4: login at 02:00 adds 10', async () => {
    const night = createApp(db, { loginLimit: 1000, hour: () => 2 });
    await H.register(night);
    const res = await H.login(night);
    expect(ruleIds(lastDecision())).toEqual(['R4_UNUSUAL_HOUR']);
    expect(res.body.risk.score).toBe(10);
  });

  test('R5: more than 5 attempts a minute from one network adds 20', async () => {
    await H.register(app);
    for (let i = 0; i < 6; i++) await H.login(app, { username: `ghost${i}` });
    await H.login(app);
    expect(ruleIds(lastDecision())).toEqual(['R5_RAPID_RETRY']);
  });

  test('R6: logging in with a recovery code is scored as its own decision', async () => {
    const { codes } = await H.setupMfa(app);
    const l = await H.login(app);
    const res = await H.verify(app, l.body.challenge, { recovery_code: codes[0] });
    expect(res.status).toBe(200);
    const d = lastDecision();
    expect(ruleIds(d)).toContain('R6_RECOVERY_CODE_USED');
    expect(res.body.risk.reason).toContain('recovery code used');
    expect(d.session_id_hash).toBe(latestSession().id_hash);
  });

  test('R8: after passing TOTP on a browser it becomes trusted and later logins score lower', async () => {
    await H.register(app);
    const b = H.browser(app);
    const first = await b.login();
    const csrf = first.body.csrf_token;
    const { body: { secret } } = await b.post('/api/mfa/totp/enroll', csrf);
    await b.post('/api/mfa/totp/confirm', csrf, { code: H.codeAt(secret, -1) });

    const l2 = await b.login();
    expect(l2.body.mfa_required).toBe(true);
    expect((await b.verify(l2.body.challenge, { totp_code: H.codeAt(secret, 0) })).status).toBe(200);
    expect(db.prepare('SELECT trusted FROM devices').get().trusted).toBe(1);

    await b.login();
    const d = lastDecision();
    expect(d.rules_fired).toEqual([expect.objectContaining({ rule: 'R8_TRUSTED_DEVICE', weight: -20 })]);
    expect(d.score).toBe(0); // clamped
  });

  test('nothing about the score is revealed before the second factor is passed', async () => {
    await H.setupMfa(app);
    const l = await H.login(app);
    expect(l.body.risk).toBeUndefined();
    expect(Object.keys(l.body).sort()).toEqual(['challenge', 'methods', 'mfa_required']);
  });

  test('audit gets a risk.decision event with rule IDs only, and the chain stays valid', async () => {
    await H.register(app);
    await H.login(app);
    await H.login(app);
    const ev = db.prepare("SELECT details FROM audit_events WHERE action = 'risk.decision' ORDER BY id DESC").get();
    const details = JSON.parse(ev.details);
    expect(details).toMatchObject({ level: 'medium', action: 'require_totp', rules: ['R1_NEW_DEVICE'], config_version: 1 });
    expect(ev.details).not.toContain('fingerprint');
    expect(verifyChain(db).ok).toBe(true);
  });
});

// ---------------------------------------------------------------------------
describe('what a decision means for the user (policy)', () => {
  test('high risk and no TOTP: login is blocked, no session, account not locked', async () => {
    await H.register(app);
    await H.login(app);
    setWeights({ R1_NEW_DEVICE: 65 });
    const res = await H.login(app);
    expect(res.status).toBe(403);
    expect(res.body.error.code).toBe('FORBIDDEN');
    expect(db.prepare('SELECT COUNT(*) c FROM sessions').get().c).toBe(1);
    expect(db.prepare('SELECT locked_until FROM users').get().locked_until).toBeNull();
    const ev = db.prepare("SELECT details FROM audit_events WHERE action = 'auth.login' AND outcome = 'blocked'").get();
    expect(JSON.parse(ev.details)).toMatchObject({ reason: 'risk_policy', level: 'high' });
  });

  test('critical risk: blocked, account locked, audited; even the right password is then refused', async () => {
    await H.register(app);
    await H.login(app);
    setWeights({ R1_NEW_DEVICE: 90 });
    const res = await H.login(app);
    expect(res.status).toBe(423);
    expect(res.body.error.code).toBe('ACCOUNT_LOCKED');
    expect(db.prepare('SELECT locked_until FROM users').get().locked_until).not.toBeNull();
    const ev = db.prepare("SELECT details FROM audit_events WHERE action = 'auth.account_locked'").get();
    expect(JSON.parse(ev.details).reason).toBe('critical_risk');
    expect((await H.login(app)).status).toBe(423);
    expect(db.prepare('SELECT COUNT(*) c FROM sessions').get().c).toBe(1);
  });

  test('high risk with TOTP: second factor required, and the session starts with a fresh step-up', async () => {
    const { secret } = await H.setupMfa(app);
    setWeights({ R1_NEW_DEVICE: 65 });
    const l = await H.login(app);
    expect(l.body.mfa_required).toBe(true);
    const res = await H.verify(app, l.body.challenge, { totp_code: H.codeAt(secret, 0) });
    expect(res.status).toBe(200);
    expect(res.body.risk).toMatchObject({ level: 'high', action: 'step_up' });
    const s = latestSession();
    expect(s.risk_level).toBe('high');
    expect(new Date(s.step_up_until).getTime()).toBeGreaterThan(Date.now());
  });

  test('critical risk is also enforced at the recovery-code step', async () => {
    const { codes } = await H.setupMfa(app);
    setWeights({ R6_RECOVERY_CODE_USED: 90 });
    const l = await H.login(app);
    const res = await H.verify(app, l.body.challenge, { recovery_code: codes[0] });
    expect(res.status).toBe(423);
    expect(db.prepare('SELECT COUNT(*) c FROM sessions').get().c).toBe(1);
  });

  test('decisions are linked to the TOTP session they produced', async () => {
    const { secret } = await H.setupMfa(app);
    const l = await H.login(app);
    await H.verify(app, l.body.challenge, { totp_code: H.codeAt(secret, 0) });
    expect(lastDecision().session_id_hash).toBe(latestSession().id_hash);
  });
});

// ---------------------------------------------------------------------------
describe('sensitive actions and step-up', () => {
  test('regenerating recovery codes needs a step-up; the denial is audited and a decision is stored', async () => {
    const { post } = await H.setupMfa(app);
    const res = await post('/api/mfa/recovery/regenerate', { password: H.PW });
    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe('STEPUP_REQUIRED');
    const d = lastDecision('sensitive_action');
    expect(ruleIds(d)).toContain('R7_SENSITIVE_ACTION');
    expect(d.action).toBe('require_totp');
    expect(db.prepare("SELECT outcome FROM audit_events WHERE action = 'stepup.challenge'").get().outcome).toBe('blocked');
  });

  test('step-up rejects a wrong password and a wrong code; the right pair unlocks the action', async () => {
    const { post, secret } = await H.setupMfa(app);
    expect((await post('/api/auth/step-up', { password: 'wrong-password-123', totp_code: H.codeAt(secret, 0) })).status).toBe(401);
    expect((await post('/api/auth/step-up', { password: H.PW, totp_code: '000000' })).status).toBe(401);
    const ok = await post('/api/auth/step-up', { password: H.PW, totp_code: H.codeAt(secret, 0) });
    expect(ok.status).toBe(200);
    expect(new Date(ok.body.step_up_until).getTime()).toBeGreaterThan(Date.now());
    expect((await post('/api/mfa/recovery/regenerate', { password: H.PW })).status).toBe(200);
    expect(db.prepare("SELECT COUNT(*) c FROM audit_events WHERE action = 'stepup.success'").get().c).toBe(1);
  });

  test('a step-up expires', async () => {
    const { post, secret } = await H.setupMfa(app);
    await post('/api/auth/step-up', { password: H.PW, totp_code: H.codeAt(secret, 0) });
    db.prepare('UPDATE sessions SET step_up_until = ?').run(new Date(Date.now() - 1000).toISOString());
    expect((await post('/api/mfa/recovery/regenerate', { password: H.PW })).status).toBe(401);
  });

  test('a TOTP code cannot be reused for step-up (replay protection)', async () => {
    const { post, secret } = await H.setupMfa(app);
    const code = H.codeAt(secret, 0);
    expect((await post('/api/auth/step-up', { password: H.PW, totp_code: code })).status).toBe(200);
    expect((await post('/api/auth/step-up', { password: H.PW, totp_code: code })).status).toBe(401);
  });

  test('step-up requires CSRF and an enrolled TOTP', async () => {
    const { cookie, secret } = await H.setupMfa(app);
    const noCsrf = await request(app).post('/api/auth/step-up').set('Cookie', cookie)
      .send({ password: H.PW, totp_code: H.codeAt(secret, 0) });
    expect(noCsrf.status).toBe(403);

    // a second user without TOTP
    const b = H.browser(app);
    await H.register(app, { username: 'bob', email: 'bob@example.com' });
    const l = await b.login({ username: 'bob' });
    const res = await b.post('/api/auth/step-up', l.body.csrf_token, { password: H.PW, totp_code: '123456' });
    expect(res.status).toBe(400);
  });

  test('a trusted device scores low on a sensitive action and needs no step-up', async () => {
    const { post } = await H.setupMfa(app);
    db.prepare('UPDATE devices SET trusted = 1').run();
    const res = await post('/api/mfa/recovery/regenerate', { password: H.PW });
    expect(res.status).toBe(200);
    const d = lastDecision('sensitive_action');
    expect(d.score).toBe(10);
    expect(d.action).toBe('allow');
  });

  test('a sensitive action by a user without TOTP is refused', async () => {
    await H.register(app);
    const l = await H.login(app);
    const res = await request(app).post('/api/mfa/recovery/regenerate')
      .set('Cookie', `as_sid=${H.cookieValue(l, 'as_sid')}`).set('X-CSRF-Token', l.body.csrf_token).send({ password: H.PW });
    expect(res.status).toBe(403);
    expect(res.body.error.code).toBe('FORBIDDEN');
  });

  test('critical risk on a sensitive action is denied', async () => {
    const { post } = await H.setupMfa(app);
    setWeights({ R7_SENSITIVE_ACTION: 95 });
    const res = await post('/api/mfa/recovery/regenerate', { password: H.PW });
    expect(res.status).toBe(403);
    expect(db.prepare("SELECT COUNT(*) c FROM audit_events WHERE action = 'access.denied'").get().c).toBe(1);
  });
});

// ---------------------------------------------------------------------------
describe('GET /api/risk/decisions (role differences)', () => {
  async function loginAs(role, username) {
    const u = users.createUser(db, {
      username, email: `${username}@example.com`, passwordHash: await hashPassword(H.PW), role,
    });
    const res = await H.login(app, { username });
    return { user: u, cookie: `as_sid=${H.cookieValue(res, 'as_sid')}` };
  }

  test('requires a session', async () => {
    expect((await request(app).get('/api/risk/decisions')).status).toBe(401);
  });

  test('operator sees full evidence, including rules and thresholds', async () => {
    await H.register(app);
    await H.login(app);
    const l = await H.login(app);
    const res = await request(app).get('/api/risk/decisions').set('Cookie', `as_sid=${H.cookieValue(l, 'as_sid')}`);
    expect(res.status).toBe(200);
    expect(res.body.decisions).toHaveLength(2);
    expect(res.body.decisions[0].rules_fired[0].rule).toBe('R1_NEW_DEVICE');
    expect(res.body.decisions[0].thresholds).toEqual({ medium: 30, high: 60, critical: 85 });
    expect(res.body.decisions[0].config_version).toBe(1);
  });

  test('viewer sees a summary only, with no evidence JSON', async () => {
    const { cookie } = await loginAs('viewer', 'vera');
    const res = await request(app).get('/api/risk/decisions').set('Cookie', cookie);
    expect(res.status).toBe(200);
    const d = res.body.decisions[0];
    expect(Object.keys(d).sort()).toEqual(['action', 'context', 'created_at', 'id', 'level', 'reason', 'score']);
  });

  test('users only ever see their own decisions', async () => {
    await H.register(app);
    await H.login(app);
    const { cookie } = await loginAs('operator', 'oscar');
    const res = await request(app).get('/api/risk/decisions').set('Cookie', cookie);
    expect(res.body.decisions).toHaveLength(1);
    const owner = db.prepare('SELECT id FROM users WHERE username = ?').get('oscar').id;
    expect(db.prepare('SELECT user_id FROM risk_decisions WHERE id = ?').get(res.body.decisions[0].id).user_id).toBe(owner);
  });
});
