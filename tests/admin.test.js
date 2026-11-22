const request = require('supertest');
const { openDb } = require('../src/repo/db');
const { createApp } = require('../src/server');
const { hashPassword } = require('../src/engine/password');
const users = require('../src/repo/users');
const { verifyChain } = require('../src/repo/audit');
const { DEFAULT_CONFIG } = require('../src/config/defaults');
const H = require('./helpers');

let db, app;
beforeEach(() => { db = openDb(':memory:'); app = createApp(db, { loginLimit: 1000, hour: () => 14 }); });
afterEach(() => db.close());

const W = DEFAULT_CONFIG['risk.weights'];

async function loginAs(role, username) {
  users.createUser(db, {
    username, email: `${username}@example.com`, passwordHash: await hashPassword(H.PW), role,
  });
  const res = await H.login(app, { username });
  const cookie = `as_sid=${H.cookieValue(res, 'as_sid')}`;
  const csrf = res.body.csrf_token;
  return {
    get: (p) => request(app).get(p).set('Cookie', cookie),
    put: (p, body) => request(app).put(p).set('Cookie', cookie).set('X-CSRF-Token', csrf).send({ confirm: true, ...body }),
    putRaw: (p, body) => request(app).put(p).set('Cookie', cookie).set('X-CSRF-Token', csrf).send(body),
    post: (p, body = {}) => request(app).post(p).set('Cookie', cookie).set('X-CSRF-Token', csrf).send(body),
    putNoCsrf: (p, body) => request(app).put(p).set('Cookie', cookie).send(body),
  };
}

describe('role access to /api/admin (T6)', () => {
  test('anonymous: 401', async () => {
    expect((await request(app).get('/api/admin/config')).status).toBe(401);
  });

  test('operator and viewer get 403 on read and write, the config is untouched, and each denial is audited', async () => {
    const before = db.prepare('SELECT value FROM config ORDER BY key').all();
    for (const [role, name] of [['operator', 'olga'], ['viewer', 'vera']]) {
      const c = await loginAs(role, name);
      const r1 = await c.get('/api/admin/config');
      const r2 = await c.put('/api/admin/config/auth.lockout_minutes', { value: 1 });
      expect(r1.status).toBe(403);
      expect(r2.status).toBe(403);
      expect(r1.body.error.code).toBe('FORBIDDEN');
      expect(JSON.stringify(r1.body)).not.toContain('risk.weights'); // protected record is never returned
    }
    expect(db.prepare('SELECT value FROM config ORDER BY key').all()).toEqual(before);
    const denied = db.prepare("SELECT actor_role, outcome FROM audit_events WHERE action = 'access.denied'").all();
    expect(denied).toHaveLength(4);
    expect(denied.every((d) => d.outcome === 'denied')).toBe(true);
    expect(denied.map((d) => d.actor_role).sort()).toEqual(['operator', 'operator', 'viewer', 'viewer']);
  });

  test('admin can read the configuration', async () => {
    const admin = await loginAs('admin', 'ada');
    const res = await admin.get('/api/admin/config');
    expect(res.status).toBe(200);
    expect(res.body.config_version).toBe(1);
    const keys = res.body.config.map((c) => c.key);
    expect(keys).toEqual(expect.arrayContaining(['risk.weights', 'risk.threshold.high', 'auth.lockout_minutes']));
    expect(res.body.config.find((c) => c.key === 'risk.threshold.high').value).toBe(60);
  });

  test('admin writes still need the CSRF token', async () => {
    const admin = await loginAs('admin', 'ada');
    const res = await admin.putNoCsrf('/api/admin/config/auth.lockout_minutes', { value: 5 });
    expect(res.status).toBe(403);
    expect(res.body.error.code).toBe('CSRF_INVALID');
    expect(JSON.parse(db.prepare("SELECT value FROM config WHERE key = 'auth.lockout_minutes'").get().value)).toBe(15);
  });

  test('self-registration can never produce an admin', async () => {
    const res = await H.register(app, { username: 'mallory', email: 'm@example.com', role: 'admin' });
    expect(res.status).toBe(400);
    expect((await H.register(app, { username: 'mallory', email: 'm@example.com' })).body.user.role).toBe('operator');
  });
});

describe('changing a rule is traceable', () => {
  test('admin edits one weight: version bumps, the change is audited with old and new values, and the next decision uses it', async () => {
    // alice: one login so her next login counts as a new device
    await H.register(app);
    await H.login(app);
    const before = await H.login(app);
    expect(before.body.risk.score).toBe(30);

    const admin = await loginAs('admin', 'ada');
    const res = await admin.put('/api/admin/config/risk.weights', { value: { ...W, R1_NEW_DEVICE: 40 } });
    expect(res.status).toBe(200);
    expect(res.body.config_version).toBe(2);

    const ev = db.prepare("SELECT * FROM audit_events WHERE action = 'config.update'").get();
    const d = JSON.parse(ev.details);
    expect(d.old.R1_NEW_DEVICE).toBe(30);
    expect(d.new.R1_NEW_DEVICE).toBe(40);
    expect(d.config_version).toBe(2);
    expect(ev.target).toBe('config:risk.weights');
    expect(ev.actor_role).toBe('admin');

    const after = await H.login(app); // same user, same situation, new rule weight
    expect(after.body.risk.score).toBe(40);

    const rows = db.prepare(
      "SELECT config_version, score FROM risk_decisions WHERE user_id = (SELECT id FROM users WHERE username = 'alice') ORDER BY rowid"
    ).all();
    expect(rows).toEqual([
      { config_version: 1, score: 0 },
      { config_version: 1, score: 30 },
      { config_version: 2, score: 40 },
    ]);
    expect(verifyChain(db).ok).toBe(true);
  });

  test('moving a threshold changes what the same score means', async () => {
    await H.register(app);
    await H.login(app);
    const admin = await loginAs('admin', 'ada');
    expect((await admin.put('/api/admin/config/risk.threshold.medium', { value: 31 })).status).toBe(200);
    const res = await H.login(app); // R1 = 30 is now below the medium threshold
    expect(res.body.risk).toMatchObject({ score: 30, level: 'low', action: 'allow' });
    expect(JSON.parse(db.prepare('SELECT thresholds FROM risk_decisions ORDER BY rowid DESC').get().thresholds).medium).toBe(31);
  });
});

describe('config validation', () => {
  test.each([
    ['unknown key', 'made.up.key', { value: 1 }],
    ['missing value', 'auth.lockout_minutes', {}],
    ['extra field', 'auth.lockout_minutes', { value: 5, evil: true }],
    ['string instead of number', 'auth.lockout_minutes', { value: '5' }],
    ['zero lockout', 'auth.lockout_minutes', { value: 0 }],
    ['fractional', 'auth.max_failed_attempts', { value: 2.5 }],
    ['weight above 100', 'risk.weights', { value: { ...W, R1_NEW_DEVICE: 101 } }],
    ['missing rule in weights', 'risk.weights', { value: { R1_NEW_DEVICE: 30 } }],
    ['invented rule in weights', 'risk.weights', { value: { ...W, R9_MAGIC: 10 } }],
    ['medium not below high', 'risk.threshold.medium', { value: 60 }],
    ['high not above medium', 'risk.threshold.high', { value: 30 }],
    ['critical not above high', 'risk.threshold.critical', { value: 60 }],
  ])('rejects %s and changes nothing', async (_name, key, body) => {
    const admin = await loginAs('admin', 'ada');
    const before = db.prepare('SELECT key, value, version FROM config ORDER BY key').all();
    const res = await admin.put(`/api/admin/config/${key}`, body);
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('VALIDATION_FAILED');
    expect(db.prepare('SELECT key, value, version FROM config ORDER BY key').all()).toEqual(before);
    expect(db.prepare("SELECT COUNT(*) c FROM audit_events WHERE action = 'config.update'").get().c).toBe(0);
    expect(db.prepare("SELECT outcome FROM audit_events WHERE action = 'input.rejected' ORDER BY id DESC").get().outcome).toBe('blocked');
  });
});
