const request = require('supertest');
const { openDb } = require('../src/repo/db');
const { createApp } = require('../src/server');
const { hashPassword } = require('../src/engine/password');
const users = require('../src/repo/users');
const { DEFAULT_CONFIG } = require('../src/config/defaults');
const H = require('./helpers');

let db, app;
beforeEach(() => { db = openDb(':memory:'); app = createApp(db, { loginLimit: 1000, hour: () => 14 }); });
afterEach(() => db.close());

const W = DEFAULT_CONFIG['risk.weights'];

// A browser that is signed in: keeps cookies and remembers its CSRF token.
async function signedIn(username = 'alice', password = H.PW) {
  const b = H.browser(app);
  const res = await b.login({ username, password });
  const csrf = res.body.csrf_token;
  return {
    csrf, res,
    get: (p) => b.raw.get(p),
    del: (p, token = csrf) => b.raw.delete(p).set('X-CSRF-Token', token),
    post: (p, body = {}, token = csrf) => b.raw.post(p).set('X-CSRF-Token', token).send(body),
    put: (p, body) => b.raw.put(p).set('X-CSRF-Token', csrf).send({ confirm: true, ...body }),
  };
}

async function makeUser(role, username) {
  users.createUser(db, {
    username, email: `${username}@example.com`, passwordHash: await hashPassword(H.PW), role,
  });
}

// ---------------------------------------------------------------------------
describe('account: sessions and devices (FR-5)', () => {
  test('both lists need a session', async () => {
    expect((await request(app).get('/api/account/sessions')).status).toBe(401);
    expect((await request(app).get('/api/account/devices')).status).toBe(401);
  });

  test('lists the active sessions and devices, marks the current ones, and exposes no secrets', async () => {
    await H.register(app);
    const a = await signedIn();
    const b = await signedIn(); // a second browser: a second device and session

    const s = (await a.get('/api/account/sessions')).body.sessions;
    expect(s).toHaveLength(2);
    expect(s.filter((x) => x.current)).toHaveLength(1);
    expect(s[0]).toEqual(expect.objectContaining({ device_label: 'Chrome on Windows', risk_level: expect.any(String) }));
    expect(Object.keys(s[0]).sort()).toEqual(
      ['created_at', 'current', 'device_id', 'device_label', 'expires_at', 'id', 'ip_prefix', 'last_seen_at', 'risk_level']
    );

    const d = (await b.get('/api/account/devices')).body.devices;
    expect(d).toHaveLength(2);
    expect(d.filter((x) => x.current)).toHaveLength(1);
    expect(JSON.stringify(d)).not.toContain('fingerprint');
  });

  test('revoked, expired and idle sessions are not listed', async () => {
    await H.register(app);
    const a = await signedIn();
    await signedIn();
    await signedIn();
    const rows = db.prepare('SELECT id_hash FROM sessions ORDER BY rowid').all();
    db.prepare('UPDATE sessions SET revoked_at = ? WHERE id_hash = ?').run(new Date().toISOString(), rows[1].id_hash);
    db.prepare('UPDATE sessions SET last_seen_at = ? WHERE id_hash = ?').run(new Date(Date.now() - 3600e3).toISOString(), rows[2].id_hash);
    expect((await a.get('/api/account/sessions')).body.sessions).toHaveLength(1);
  });

  test('revoking another session ends it, needs CSRF, and is audited', async () => {
    await H.register(app);
    const a = await signedIn();
    const b = await signedIn();
    const other = (await a.get('/api/account/sessions')).body.sessions.find((x) => !x.current);

    const noCsrf = await a.del(`/api/account/sessions/${other.id}`, 'forged');
    expect(noCsrf.status).toBe(403);
    expect((await b.get('/api/auth/me')).status).toBe(200);

    const ok = await a.del(`/api/account/sessions/${other.id}`);
    expect(ok.status).toBe(200);
    expect(ok.body.self).toBe(false);
    expect((await b.get('/api/auth/me')).status).toBe(401);
    expect((await a.get('/api/auth/me')).status).toBe(200);
    expect(db.prepare("SELECT COUNT(*) c FROM audit_events WHERE action = 'auth.session_revoked'").get().c).toBe(1);
  });

  test('revoking your own current session signs you out', async () => {
    await H.register(app);
    const a = await signedIn();
    const mine = (await a.get('/api/account/sessions')).body.sessions[0];
    const res = await a.del(`/api/account/sessions/${mine.id}`);
    expect(res.body.self).toBe(true);
    expect((await a.get('/api/auth/me')).status).toBe(401);
  });

  test("another user's session or device looks like it does not exist; malformed ids are rejected", async () => {
    await H.register(app);
    await H.register(app, { username: 'bob', email: 'bob@example.com' });
    const bob = await signedIn('bob');
    const alice = await signedIn();
    const bobSession = (await bob.get('/api/account/sessions')).body.sessions[0];
    const bobDevice = (await bob.get('/api/account/devices')).body.devices[0];

    expect((await alice.del(`/api/account/sessions/${bobSession.id}`)).status).toBe(404);
    expect((await alice.del(`/api/account/devices/${bobDevice.id}`)).status).toBe(404);
    expect((await alice.del('/api/account/sessions/not-a-hash')).status).toBe(400);
    expect((await alice.del('/api/account/devices/not-a-uuid')).status).toBe(400);
    expect((await bob.get('/api/auth/me')).status).toBe(200); // untouched
  });

  test('forgetting a device removes it and ends its sessions; the device in use cannot be removed', async () => {
    await H.register(app);
    const a = await signedIn();
    const b = await signedIn();
    const devices = (await a.get('/api/account/devices')).body.devices;
    const current = devices.find((d) => d.current);
    const other = devices.find((d) => !d.current);

    const refuse = await a.del(`/api/account/devices/${current.id}`);
    expect(refuse.status).toBe(400);

    const ok = await a.del(`/api/account/devices/${other.id}`);
    expect(ok.status).toBe(200);
    expect((await b.get('/api/auth/me')).status).toBe(401); // its session went with it
    expect((await a.get('/api/account/devices')).body.devices).toHaveLength(1);
    const ev = db.prepare("SELECT details FROM audit_events WHERE action = 'auth.session_revoked'").get();
    expect(JSON.parse(ev.details).reason).toBe('device_removed');
  });
});

// ---------------------------------------------------------------------------
describe('CSRF refresh and /me', () => {
  test('needs a session', async () => {
    expect((await request(app).get('/api/auth/csrf')).status).toBe(401);
  });

  test('issues a new token, which replaces the old one', async () => {
    await H.register(app);
    const a = await signedIn();
    const fresh = (await a.get('/api/auth/csrf')).body.csrf_token;
    expect(fresh).toBeTruthy();
    expect(fresh).not.toBe(a.csrf);
    expect((await a.post('/api/auth/logout', {}, a.csrf)).status).toBe(403); // old token no longer works
    expect((await a.post('/api/auth/logout', {}, fresh)).status).toBe(200);
  });

  test('/me includes session details for the dashboard', async () => {
    await H.register(app);
    const a = await signedIn();
    const me = (await a.get('/api/auth/me')).body;
    expect(me.user.username).toBe('alice');
    expect(me.session).toEqual({
      risk_level: 'low', step_up_until: null, created_at: expect.any(String), expires_at: expect.any(String),
    });
  });

  test('enrolment returns a QR code image for the authenticator app', async () => {
    await H.register(app);
    const a = await signedIn();
    const res = await a.post('/api/mfa/totp/enroll');
    expect(res.body.qr_data_url.startsWith('data:image/png;base64,')).toBe(true);
    expect(res.body.otpauth_uri).toContain(res.body.secret);
  });
});

// ---------------------------------------------------------------------------
describe('admin: audit log, chain check and simulator', () => {
  async function adminBrowser() {
    await makeUser('admin', 'ada');
    return signedIn('ada');
  }

  test('role access: anonymous 401; operator and viewer 403 on every new route', async () => {
    const routes = [['get', '/api/admin/audit'], ['get', '/api/admin/audit/verify'], ['post', '/api/admin/risk/simulate']];
    for (const [m, p] of routes) expect((await request(app)[m](p)).status).toBe(401);
    for (const [role, name] of [['operator', 'olga'], ['viewer', 'vera']]) {
      await makeUser(role, name);
      const u = await signedIn(name);
      expect((await u.get('/api/admin/audit')).status).toBe(403);
      expect((await u.get('/api/admin/audit/verify')).status).toBe(403);
      expect((await u.post('/api/admin/risk/simulate', {})).status).toBe(403);
    }
  });

  test('lists events newest first with parsed details, and pages with a cursor', async () => {
    const admin = await adminBrowser();
    for (let i = 0; i < 3; i++) await H.register(app, { username: `user${i}`, email: `u${i}@example.com` });
    const page1 = (await admin.get('/api/admin/audit?limit=3')).body;
    expect(page1.events).toHaveLength(3);
    expect(page1.events[0].id).toBeGreaterThan(page1.events[1].id);
    expect(typeof page1.events[0].details).toBe('object');
    expect(page1.next_before_id).toBe(page1.events[2].id);
    const page2 = (await admin.get(`/api/admin/audit?limit=3&before_id=${page1.next_before_id}`)).body;
    expect(page2.events[0].id).toBeLessThan(page1.events[2].id);
  });

  test('filters by action and outcome; odd filter values are ignored, not errors', async () => {
    const admin = await adminBrowser();
    await H.register(app, { username: 'carol', email: 'c@example.com' });
    await H.login(app, { username: 'carol', password: 'wrong-password-123' });
    const regs = (await admin.get('/api/admin/audit?action=auth.register')).body.events;
    expect(regs.length).toBeGreaterThan(0);
    expect(regs.every((e) => e.action === 'auth.register')).toBe(true);
    const fails = (await admin.get('/api/admin/audit?outcome=failure')).body.events;
    expect(fails.every((e) => e.outcome === 'failure')).toBe(true);
    const odd = await admin.get("/api/admin/audit?action=x'%20OR%201=1--&outcome=bogus&limit=abc&before_id=-5");
    expect(odd.status).toBe(200);
  });

  test('audit rows never contain passwords or secrets', async () => {
    const admin = await adminBrowser();
    await H.register(app);
    await H.login(app, { password: 'wrong-password-xyz' });
    const body = JSON.stringify((await admin.get('/api/admin/audit?limit=200')).body);
    expect(body).not.toContain('wrong-password-xyz');
    expect(body).not.toContain(H.PW);
  });

  test('verify reports a valid chain, and detects tampering', async () => {
    const admin = await adminBrowser();
    const ok = (await admin.get('/api/admin/audit/verify')).body;
    expect(ok.ok).toBe(true);
    expect(ok.checked).toBeGreaterThan(0);

    db.exec('DROP TRIGGER audit_no_update');
    db.prepare("UPDATE audit_events SET outcome = 'failure' WHERE id = 1").run();
    const bad = (await admin.get('/api/admin/audit/verify')).body;
    expect(bad.ok).toBe(false);
    expect(bad.brokenAtId).toBe(1);
  });

  test('simulator reproduces the worked example and stores nothing', async () => {
    const admin = await adminBrowser();
    const before = db.prepare('SELECT COUNT(*) c FROM risk_decisions').get().c;
    const res = await admin.post('/api/admin/risk/simulate', { newDevice: true, newIpRange: true, hour: 2 });
    expect(res.status).toBe(200);
    expect(res.body.decision).toMatchObject({
      score: 55, level: 'medium', action: 'require_totp',
      reason: 'Score 55 (medium): new device, new IP range and unusual hour. TOTP required.',
    });
    const none = (await admin.post('/api/admin/risk/simulate', {})).body.decision;
    expect(none.score).toBe(0);
    expect(db.prepare('SELECT COUNT(*) c FROM risk_decisions').get().c).toBe(before);
  });

  test('simulator uses the live configuration', async () => {
    const admin = await adminBrowser();
    db.prepare("UPDATE config SET value = ? WHERE key = 'risk.weights'").run(JSON.stringify({ ...W, R1_NEW_DEVICE: 40 }));
    expect((await admin.post('/api/admin/risk/simulate', { newDevice: true })).body.decision.score).toBe(40);
  });

  test.each([
    ['unknown field', { evil: true }],
    ['string instead of boolean', { newDevice: 'yes' }],
    ['hour out of range', { hour: 24 }],
    ['negative count', { recentFailures: -1 }],
    ['bad context', { context: 'admin' }],
  ])('simulator rejects %s', async (_n, body) => {
    const admin = await adminBrowser();
    const res = await admin.post('/api/admin/risk/simulate', body);
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('VALIDATION_FAILED');
  });
});

// ---------------------------------------------------------------------------
describe('serving the interface', () => {
  test('API responses are never cached', async () => {
    const res = await request(app).get('/api/auth/me');
    expect(res.headers['cache-control']).toBe('no-store');
  });

  test('content-security-policy is strict and works on http://localhost', async () => {
    const csp = (await request(app).get('/health')).headers['content-security-policy'];
    expect(csp).toContain("script-src 'self'");
    expect(csp).toContain("style-src 'self'");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("object-src 'none'");
    expect(csp).not.toContain("'unsafe-inline'");
    expect(csp).not.toContain('upgrade-insecure-requests'); // would break Safari on localhost
  });

  test('the sign-in page is served as HTML, scripts as JavaScript, and nothing outside public/', async () => {
    const page = await request(app).get('/');
    expect(page.status).toBe(200);
    expect(page.headers['content-type']).toMatch(/text\/html/);
    expect(page.text).toContain('<title>');
    expect(page.text).not.toMatch(/<script(?![^>]*\bsrc=)[^>]*>/i); // no inline scripts
    const js = await request(app).get('/js/app.js');
    expect(js.status).toBe(200);
    expect(js.headers['content-type']).toMatch(/javascript/);
    for (const p of ['/%2e%2e/package.json', '/..%2fpackage.json', '/.gitkeep', '/src/server.js', '/.env']) {
      expect([400, 403, 404]).toContain((await request(app).get(p)).status);
    }
  });
});
