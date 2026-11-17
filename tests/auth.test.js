const request = require('supertest');
const { openDb } = require('../src/repo/db');
const { createApp } = require('../src/server');
const { verifyChain } = require('../src/repo/audit');
const { requireRole } = require('../src/api/middleware');
const { ipPrefix } = require('../src/api/util');

const PW = 'correct-horse-battery';
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0 Safari/537.36';

let db, app;
// hour is fixed so risk scoring (rule R4) never depends on the time of day the tests run.
beforeEach(() => { db = openDb(':memory:'); app = createApp(db, { loginLimit: 1000, hour: () => 14 }); });
afterEach(() => db.close());

const register = (a = app, body = {}) =>
  request(a).post('/api/auth/register').send({ username: 'alice', email: 'alice@example.com', password: PW, ...body });
const login = (a = app, body = {}, cookie) => {
  const r = request(a).post('/api/auth/login').set('User-Agent', UA);
  if (cookie) r.set('Cookie', cookie);
  return r.send({ username: 'alice', password: PW, ...body });
};
const cookieValue = (res, name) => {
  const c = (res.headers['set-cookie'] || []).find((x) => x.startsWith(`${name}=`));
  return c ? c.split(';')[0].split('=')[1] : null;
};

describe('register', () => {
  test('creates an operator, stores an argon2id hash, returns no secrets', async () => {
    const res = await register();
    expect(res.status).toBe(201);
    expect(res.body.user).toMatchObject({ username: 'alice', role: 'operator' });
    expect(JSON.stringify(res.body)).not.toMatch(/hash|password/i);
    const row = db.prepare('SELECT password_hash FROM users').get();
    expect(row.password_hash.startsWith('$argon2id$')).toBe(true);
  });

  test('client cannot choose a role (unknown fields rejected)', async () => {
    const res = await register(app, { role: 'admin' });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('VALIDATION_FAILED');
    expect(db.prepare('SELECT COUNT(*) c FROM users').get().c).toBe(0);
  });

  test.each([
    ['short password', { password: 'short' }],
    ['bad username', { username: 'A!' }],
    ['bad email', { email: 'nope' }],
    ['oversized password', { password: 'x'.repeat(129) }],
  ])('rejects %s and audits field names only', async (_n, bad) => {
    const res = await register(app, bad);
    expect(res.status).toBe(400);
    const ev = db.prepare("SELECT details FROM audit_events WHERE action='input.rejected'").get();
    expect(JSON.parse(ev.details).fields.length).toBeGreaterThan(0);
    expect(ev.details).not.toContain('nope');
  });

  test('duplicate username gives the same generic error', async () => {
    await register();
    const res = await register(app, { email: 'other@example.com' });
    expect(res.status).toBe(400);
    expect(res.body.error.message).toBe('Could not register with those details');
  });
});

describe('login (T1 credential attacks)', () => {
  beforeEach(async () => { await register(); });

  test('success sets hardened cookies and a CSRF token; only a hash is stored', async () => {
    const res = await login();
    expect(res.status).toBe(200);
    expect(res.body.csrf_token).toBeTruthy();
    const sid = (res.headers['set-cookie'] || []).find((c) => c.startsWith('as_sid='));
    expect(sid).toMatch(/HttpOnly/i);
    expect(sid).toMatch(/SameSite=Strict/i);
    const raw = cookieValue(res, 'as_sid');
    const stored = db.prepare('SELECT id_hash FROM sessions').get();
    expect(stored.id_hash).not.toBe(raw);
    expect(stored.id_hash).toHaveLength(64);
  });

  test('wrong password and unknown user are indistinguishable', async () => {
    const wrong = await login(app, { password: 'wrong-password-123' });
    const unknown = await login(app, { username: 'ghost' });
    expect(wrong.status).toBe(401);
    expect(unknown.status).toBe(401);
    expect(wrong.body.error.code).toBe('AUTH_INVALID');
    expect(unknown.body.error.code).toBe('AUTH_INVALID');
    expect(wrong.body.error.message).toBe(unknown.body.error.message);
  });

  test('SQL injection in username is just a failed login', async () => {
    // Queries are parameterized, so the payload is treated as a literal (non-existent) username.
    const res = await login(app, { username: "alice' OR '1'='1" });
    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe('AUTH_INVALID');
    const res2 = await login(app, { password: "' OR '1'='1" });
    expect(res2.status).toBe(401);
    expect(db.prepare('SELECT COUNT(*) c FROM sessions').get().c).toBe(0);
    expect(db.prepare('SELECT COUNT(*) c FROM users').get().c).toBe(1); // table intact
  });

  test('account locks after 5 failures, even the correct password is then refused', async () => {
    for (let i = 0; i < 5; i++) await login(app, { password: `wrong-password-${i}` });
    const res = await login();
    expect(res.status).toBe(423);
    expect(res.body.error.code).toBe('ACCOUNT_LOCKED');
    const ev = db.prepare("SELECT outcome FROM audit_events WHERE action='auth.account_locked'").get();
    expect(ev.outcome).toBe('blocked');
  });

  test('lockout expires and the counter starts fresh', async () => {
    for (let i = 0; i < 5; i++) await login(app, { password: `wrong-password-${i}` });
    db.prepare("UPDATE users SET locked_until = ?").run(new Date(Date.now() - 1000).toISOString());
    expect((await login()).status).toBe(200);
    expect(db.prepare('SELECT failed_attempts FROM users').get().failed_attempts).toBe(0);
  });

  test('audit log never contains the password and the chain stays valid', async () => {
    await login(app, { password: 'wrong-password-xyz' });
    await login();
    const dump = JSON.stringify(db.prepare('SELECT * FROM audit_events').all());
    expect(dump).not.toContain('wrong-password-xyz');
    expect(dump).not.toContain(PW);
    expect(verifyChain(db).ok).toBe(true);
  });
});

describe('sessions', () => {
  let cookie, csrf;
  beforeEach(async () => {
    await register();
    const res = await login();
    cookie = `as_sid=${cookieValue(res, 'as_sid')}`;
    csrf = res.body.csrf_token;
  });

  test('GET /me works with the cookie and fails without it', async () => {
    expect((await request(app).get('/api/auth/me').set('Cookie', cookie)).body.user.username).toBe('alice');
    const anon = await request(app).get('/api/auth/me');
    expect(anon.status).toBe(401);
    expect(anon.body.error.code).toBe('AUTH_REQUIRED');
  });

  test('T2 session fixation: attacker-planted cookie is never accepted, old session is revoked', async () => {
    // Attacker plants a known value; victim logs in while carrying it.
    const planted = 'as_sid=attacker-chosen-session-id';
    const res = await login(app, {}, planted);
    expect(res.status).toBe(200);
    expect(cookieValue(res, 'as_sid')).not.toBe('attacker-chosen-session-id');
    const withPlanted = await request(app).get('/api/auth/me').set('Cookie', planted);
    expect(withPlanted.status).toBe(401);

    // A pre-login session that is replayed at login is revoked and no longer works.
    const again = await login(app, {}, cookie);
    expect(again.status).toBe(200);
    expect((await request(app).get('/api/auth/me').set('Cookie', cookie)).status).toBe(401);
    expect(cookieValue(again, 'as_sid')).not.toBe(cookie.split('=')[1]);
  });

  test('T3 CSRF: logout without or with a wrong token is refused and audited; correct token works', async () => {
    const none = await request(app).post('/api/auth/logout').set('Cookie', cookie);
    expect(none.status).toBe(403);
    expect(none.body.error.code).toBe('CSRF_INVALID');
    const wrong = await request(app).post('/api/auth/logout').set('Cookie', cookie).set('X-CSRF-Token', 'forged');
    expect(wrong.status).toBe(403);
    expect(db.prepare("SELECT COUNT(*) c FROM audit_events WHERE action='access.denied'").get().c).toBe(2);

    const ok = await request(app).post('/api/auth/logout').set('Cookie', cookie).set('X-CSRF-Token', csrf);
    expect(ok.status).toBe(200);
    expect((await request(app).get('/api/auth/me').set('Cookie', cookie)).status).toBe(401);
  });

  test('idle timeout and absolute expiry both end the session', async () => {
    db.prepare('UPDATE sessions SET last_seen_at = ?').run(new Date(Date.now() - 16 * 60000).toISOString());
    expect((await request(app).get('/api/auth/me').set('Cookie', cookie)).status).toBe(401);

    const res = await login();
    const c2 = `as_sid=${cookieValue(res, 'as_sid')}`;
    db.prepare('UPDATE sessions SET expires_at = ? WHERE revoked_at IS NULL').run(new Date(Date.now() - 1000).toISOString());
    expect((await request(app).get('/api/auth/me').set('Cookie', c2)).status).toBe(401);
  });

  test('a new login on a new browser creates a separate device row', async () => {
    await login();
    expect(db.prepare('SELECT COUNT(*) c FROM devices').get().c).toBe(2);
  });
});

describe('T4 brute-force throttling', () => {
  test('requests beyond the per-IP limit get 429 and are audited', async () => {
    const limited = createApp(db, { loginLimit: 3 });
    const codes = [];
    for (let i = 0; i < 5; i++) codes.push((await login(limited, { password: `wrong-password-${i}` })).status);
    expect(codes.slice(0, 3)).toEqual([401, 401, 401]);
    expect(codes.slice(3)).toEqual([429, 429]);
    expect(db.prepare("SELECT COUNT(*) c FROM audit_events WHERE action='auth.login_throttled'").get().c).toBe(2);
  });
});

describe('role enforcement (used by T6 later)', () => {
  const run = (role) => {
    const calls = {};
    const req = { user: { id: 'u1', role }, method: 'GET', baseUrl: '/api', path: '/admin', id: 'r1', ip: '127.0.0.1' };
    const res = { status(s) { calls.status = s; return this; }, json(b) { calls.body = b; return this; } };
    requireRole(db, 'admin')(req, res, () => { calls.next = true; });
    return calls;
  };
  test('admin passes; operator and viewer get 403 and an audit event', () => {
    expect(run('admin').next).toBe(true);
    const denied = run('operator');
    expect(denied.status).toBe(403);
    expect(denied.body.error.code).toBe('FORBIDDEN');
    expect(run('viewer').status).toBe(403);
    expect(db.prepare("SELECT COUNT(*) c FROM audit_events WHERE action='access.denied'").get().c).toBe(2);
  });
});

describe('ipPrefix helper', () => {
  test.each([
    ['203.0.113.77', '203.0.113.0/24'],
    ['::ffff:203.0.113.77', '203.0.113.0/24'],
    ['2001:db8:abcd:12::1', '2001:db8:abcd::/48'],
    ['::1', '0:0:0::/48'],
    ['garbage', null],
  ])('%s -> %s', (ip, expected) => expect(ipPrefix(ip)).toBe(expected));
});
