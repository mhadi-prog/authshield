const request = require('supertest');
const { openDb } = require('../src/repo/db');
const { createApp } = require('../src/server');
const { hashPassword } = require('../src/engine/password');
const users = require('../src/repo/users');
const { verifyChain } = require('../src/repo/audit');
const report = require('../src/engine/report');
const H = require('./helpers');

let db, app;
beforeEach(() => { db = openDb(':memory:'); app = createApp(db, { loginLimit: 1000, hour: () => 14 }); });
afterEach(() => db.close());

async function makeUser(role, username) {
  return users.createUser(db, {
    username, email: `${username}@example.com`, passwordHash: await hashPassword(H.PW), role,
  });
}

async function signedIn(role, username) {
  await makeUser(role, username);
  const b = H.browser(app);
  const res = await b.login({ username });
  const csrf = res.body.csrf_token;
  return {
    csrf, cookie: res.headers['set-cookie'],
    get: (p) => b.raw.get(p),
    put: (p, body, token = csrf) => b.raw.put(p).set('X-CSRF-Token', token).send(body),
    post: (p, body = {}, token = csrf) => b.raw.post(p).set('X-CSRF-Token', token).send(body),
  };
}

const auditActions = (action) => db.prepare('SELECT * FROM audit_events WHERE action = ?').all(action);

// ---------------------------------------------------------------------------------------------
describe('engine/report (pure functions)', () => {
  test('CSV cells that start like a spreadsheet formula are neutralised, numbers are left alone', () => {
    expect(report.csvCell('=HYPERLINK("http://evil")')).toBe('"\'=HYPERLINK(""http://evil"")"');
    expect(report.csvCell('+1+1')).toBe("'+1+1");
    expect(report.csvCell('-2')).toBe("'-2");
    expect(report.csvCell('@SUM(A1)')).toBe("'@SUM(A1)");
    expect(report.csvCell(-20)).toBe('-20');
    expect(report.csvCell('plain')).toBe('plain');
    expect(report.csvCell('a,b')).toBe('"a,b"');
    expect(report.csvCell(null)).toBe('');
  });

  test('the digest changes when any exported row changes', () => {
    const a = report.buildReport({ type: 't', rows: [{ x: 1 }, { x: 2 }] });
    const b = report.buildReport({ type: 't', rows: [{ x: 1 }, { x: 3 }] });
    expect(a.integrity.digest).toMatch(/^[0-9a-f]{64}$/);
    expect(a.integrity.digest).not.toBe(b.integrity.digest);
    expect(a.report.row_count).toBe(2);
  });

  test('exports are capped, and the report says so', () => {
    const rows = Array.from({ length: report.MAX_ROWS + 5 }, (_, i) => ({ i }));
    const r = report.buildReport({ type: 't', rows });
    expect(r.rows).toHaveLength(report.MAX_ROWS);
    expect(r.report.truncated).toBe(true);
  });
});

// ---------------------------------------------------------------------------------------------
describe('decision history: filters and paging', () => {
  async function aliceWithHistory() {
    await H.register(app);
    await H.login(app); // first login: low
    await H.login(app); // new device: medium (30)
    const b = H.browser(app);
    const res = await b.login();
    return { b, res };
  }

  test('level filter, total count and paging', async () => {
    const { b } = await aliceWithHistory();
    const all = await b.raw.get('/api/risk/decisions');
    expect(all.status).toBe(200);
    expect(all.body.total).toBeGreaterThanOrEqual(3);
    const medium = await b.raw.get('/api/risk/decisions?level=medium');
    expect(medium.body.decisions.length).toBeGreaterThan(0);
    expect(medium.body.decisions.every((d) => d.level === 'medium')).toBe(true);
    const page = await b.raw.get('/api/risk/decisions?limit=1&offset=1');
    expect(page.body.decisions).toHaveLength(1);
    expect(page.body.total).toBe(all.body.total);
    expect(page.body.decisions[0].id).toBe(all.body.decisions[1].id);
  });

  test('a user only ever sees their own decisions', async () => {
    await aliceWithHistory();
    const bob = await signedIn('operator', 'bob');
    const res = await bob.get('/api/risk/decisions');
    expect(res.body.total).toBe(1);
    expect(JSON.stringify(res.body)).not.toContain('alice');
  });

  test.each([
    'level=severe', 'context=x', 'action=nuke', 'limit=0', 'limit=101', 'offset=-1', 'from=yesterday', "level=low' OR '1'='1",
    'unknown=1',
  ])('invalid filter %s is rejected with 400 and a stable code', async (qs) => {
    const bob = await signedIn('operator', 'bob');
    const res = await bob.get(`/api/risk/decisions?${qs}`);
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('VALIDATION_FAILED');
  });

  test('date filter: a future window returns nothing, today returns the decisions', async () => {
    const bob = await signedIn('operator', 'bob');
    const today = new Date().toISOString().slice(0, 10);
    expect((await bob.get(`/api/risk/decisions?from=${today}`)).body.total).toBe(1);
    expect((await bob.get('/api/risk/decisions?from=2999-01-01')).body.total).toBe(0);
    expect((await bob.get('/api/risk/decisions?to=2000-01-01')).body.total).toBe(0);
  });

  test('viewer gets summary fields only, operator gets the evidence (T6)', async () => {
    const vera = await signedIn('viewer', 'vera');
    const olga = await signedIn('operator', 'olga');
    const v = (await vera.get('/api/risk/decisions')).body.decisions[0];
    const o = (await olga.get('/api/risk/decisions')).body.decisions[0];
    expect(v.rules_fired).toBeUndefined();
    expect(v.thresholds).toBeUndefined();
    expect(o.rules_fired).toEqual(expect.any(Array));
    expect(o.thresholds.high).toBe(60);
  });

  test('anonymous request: 401', async () => {
    expect((await request(app).get('/api/risk/decisions')).status).toBe(401);
    expect((await request(app).get('/api/risk/decisions/export')).status).toBe(401);
  });
});

// ---------------------------------------------------------------------------------------------
describe('report export of the caller\'s own history', () => {
  test('JSON report carries the digest, matches the header, and is recorded in the audit log', async () => {
    const olga = await signedIn('operator', 'olga');
    const res = await olga.get('/api/risk/decisions/export?format=json');
    expect(res.status).toBe(200);
    expect(res.headers['content-disposition']).toMatch(/attachment; filename="authshield-decisions-\d{4}-\d{2}-\d{2}\.json"/);
    expect(res.body.report.type).toBe('decision_history');
    expect(res.body.report.row_count).toBe(1);
    expect(res.body.rows[0].rules_fired).toEqual(expect.any(Array));
    expect(res.body.integrity.digest).toBe(res.headers['x-report-sha256']);
    expect(res.body.integrity.digest).toBe(report.digestRows(res.body.rows));

    const ev = auditActions('report.export');
    expect(ev).toHaveLength(1);
    const d = JSON.parse(ev[0].details);
    expect(d).toMatchObject({ format: 'json', rows: 1, digest: res.body.integrity.digest });
    expect(ev[0].actor_role).toBe('operator');
    expect(verifyChain(db).ok).toBe(true);
  });

  test('the report contains no email, password hash, session hash or full IP address', async () => {
    const olga = await signedIn('operator', 'olga');
    const res = await olga.get('/api/risk/decisions/export');
    const text = JSON.stringify(res.body);
    expect(text).not.toContain('olga@example.com');
    expect(text).not.toMatch(/argon2/);
    expect(text).not.toContain('session_id_hash');
    expect(text).not.toMatch(/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/);
  });

  test('CSV export has a header, one row per decision, and the right content type', async () => {
    const olga = await signedIn('operator', 'olga');
    const res = await olga.get('/api/risk/decisions/export?format=csv');
    expect(res.status).toBe(200);
    expect(res.headers['content-type']).toMatch(/text\/csv/);
    const lines = res.text.trim().split('\r\n');
    expect(lines[0]).toBe('id,created_at,context,score,level,action,rules,reason,threshold_medium,threshold_high,threshold_critical,config_version,engine_version');
    expect(lines).toHaveLength(2);
  });

  test('viewer export is summary only', async () => {
    const vera = await signedIn('viewer', 'vera');
    const res = await vera.get('/api/risk/decisions/export');
    expect(res.body.report.detail).toBe('summary');
    expect(res.body.rows[0].rules_fired).toBeUndefined();
    const csv = (await vera.get('/api/risk/decisions/export?format=csv')).text.split('\r\n')[0];
    expect(csv).toBe('id,created_at,context,score,level,action,reason');
  });

  test('export honours filters and an invalid format is rejected', async () => {
    const olga = await signedIn('operator', 'olga');
    expect((await olga.get('/api/risk/decisions/export?level=critical')).body.report.row_count).toBe(0);
    expect((await olga.get('/api/risk/decisions/export?format=xml')).status).toBe(400);
  });
});

// ---------------------------------------------------------------------------------------------
describe('admin: audit report export', () => {
  test('admin gets a sanitised report with the chain check; the export is itself audited', async () => {
    const ada = await signedIn('admin', 'ada');
    await H.register(app); // some extra events
    const res = await ada.get('/api/admin/reports/audit');
    expect(res.status).toBe(200);
    expect(res.body.report).toMatchObject({ type: 'audit_log', chain: { ok: true } });
    expect(res.body.report.config_version).toBe(1);
    expect(res.body.rows.length).toBeGreaterThan(2);
    const text = JSON.stringify(res.body);
    expect(text).not.toContain('alice@example.com');
    // only coarse /24 networks (a.b.c.0/24) may appear, never a full address
    expect(text).not.toMatch(/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b(?!\/24)/);
    expect(res.body.rows.every((r) => r.network === null || /^\d+\.\d+\.\d+\.0\/24$/.test(r.network))).toBe(true);
    expect(res.body.rows[0].actor === null || res.body.rows[0].actor.length === 8).toBe(true);
    const ev = auditActions('report.export');
    expect(JSON.parse(ev[0].details).digest).toBe(res.body.integrity.digest);
  });

  test('CSV audit export works and filters apply', async () => {
    const ada = await signedIn('admin', 'ada');
    const res = await ada.get('/api/admin/reports/audit?format=csv&action=auth.login');
    expect(res.headers['content-type']).toMatch(/text\/csv/);
    const rows = res.text.trim().split('\r\n').slice(1);
    expect(rows.length).toBeGreaterThan(0);
    expect(rows.every((r) => r.includes('auth.login'))).toBe(true);
  });

  test('operator, viewer and anonymous cannot export the audit log (T6); denials are logged', async () => {
    const olga = await signedIn('operator', 'olga');
    const vera = await signedIn('viewer', 'vera');
    for (const c of [olga, vera]) {
      const r = await c.get('/api/admin/reports/audit');
      expect(r.status).toBe(403);
      expect(r.body.error.code).toBe('FORBIDDEN');
      expect(r.body.rows).toBeUndefined();
    }
    expect((await request(app).get('/api/admin/reports/audit')).status).toBe(401);
    expect(auditActions('report.export')).toHaveLength(0);
    expect(auditActions('access.denied').length).toBe(2);
  });
});

// ---------------------------------------------------------------------------------------------
describe('admin: user management', () => {
  test('list shows users and flags the caller, with no secrets', async () => {
    const ada = await signedIn('admin', 'ada');
    await makeUser('viewer', 'vera');
    const res = await ada.get('/api/admin/users');
    expect(res.status).toBe(200);
    expect(res.body.users.map((u) => u.username)).toEqual(['ada', 'vera']);
    expect(res.body.users.find((u) => u.username === 'ada').you).toBe(true);
    const text = JSON.stringify(res.body);
    expect(text).not.toMatch(/argon2|password_hash|totp_secret/);
  });

  test('operator and viewer cannot list users or change roles; nothing changes (T6)', async () => {
    const victim = await makeUser('operator', 'victim');
    for (const [role, name] of [['operator', 'olga'], ['viewer', 'vera']]) {
      const c = await signedIn(role, name);
      expect((await c.get('/api/admin/users')).status).toBe(403);
      const r = await c.put(`/api/admin/users/${victim.id}/role`, { role: 'admin', confirm: true });
      expect(r.status).toBe(403);
      expect((await c.post(`/api/admin/users/${victim.id}/unlock`, { confirm: true })).status).toBe(403);
    }
    expect(users.findById(db, victim.id).role).toBe('operator');
  });

  test('changing a role requires explicit confirmation', async () => {
    const ada = await signedIn('admin', 'ada');
    const target = await makeUser('operator', 'tom');
    const r = await ada.put(`/api/admin/users/${target.id}/role`, { role: 'viewer' });
    expect(r.status).toBe(400);
    expect(r.body.error.code).toBe('CONFIRMATION_REQUIRED');
    expect(users.findById(db, target.id).role).toBe('operator');
    const blocked = auditActions('input.rejected').filter((e) => JSON.parse(e.details).error_code === 'CONFIRMATION_REQUIRED');
    expect(blocked).toHaveLength(1);
  });

  test('config changes require explicit confirmation too', async () => {
    const ada = await signedIn('admin', 'ada');
    const r = await ada.put('/api/admin/config/auth.lockout_minutes', { value: 5 });
    expect(r.status).toBe(400);
    expect(r.body.error.code).toBe('CONFIRMATION_REQUIRED');
    expect(JSON.parse(db.prepare("SELECT value FROM config WHERE key = 'auth.lockout_minutes'").get().value)).toBe(15);
  });

  test('role change is audited with old and new role, and ends the user\'s sessions', async () => {
    const ada = await signedIn('admin', 'ada');
    const tom = await signedIn('operator', 'tom');
    expect((await tom.get('/api/account/sessions')).status).toBe(200);
    const target = users.findByUsername(db, 'tom');
    const r = await ada.put(`/api/admin/users/${target.id}/role`, { role: 'viewer', confirm: true });
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({ role: 'viewer', sessions_ended: 1 });
    const ev = auditActions('user.role_change');
    expect(ev).toHaveLength(1);
    expect(JSON.parse(ev[0].details)).toMatchObject({ old: 'operator', new: 'viewer', sessions_ended: 1 });
    expect(ev[0].actor_role).toBe('admin');
    expect((await tom.get('/api/account/sessions')).status).toBe(401); // old session is gone
    expect(verifyChain(db).ok).toBe(true);
  });

  test('an admin cannot change their own role, so there is always an administrator', async () => {
    const ada = await signedIn('admin', 'ada');
    const me = users.findByUsername(db, 'ada');
    const r = await ada.put(`/api/admin/users/${me.id}/role`, { role: 'viewer', confirm: true });
    expect(r.status).toBe(409);
    expect(r.body.error.code).toBe('CONFLICT');
    expect(users.findByUsername(db, 'ada').role).toBe('admin');
  });

  test.each([
    ['bad role', { role: 'root', confirm: true }],
    ['extra field', { role: 'viewer', confirm: true, is_admin: true }],
    ['confirm not literally true', { role: 'viewer', confirm: 'yes' }],
  ])('invalid role request (%s) is rejected and nothing changes', async (_n, body) => {
    const ada = await signedIn('admin', 'ada');
    const target = await makeUser('operator', 'tom');
    const r = await ada.put(`/api/admin/users/${target.id}/role`, body);
    expect([400]).toContain(r.status);
    expect(users.findById(db, target.id).role).toBe('operator');
  });

  test('bad or unknown user ids give 400 / 404, never a stack trace', async () => {
    const ada = await signedIn('admin', 'ada');
    expect((await ada.put('/api/admin/users/not-an-id/role', { role: 'viewer', confirm: true })).status).toBe(400);
    expect((await ada.put("/api/admin/users/1' OR '1'='1/role", { role: 'viewer', confirm: true })).status).toBe(400);
    const ghost = '00000000-0000-4000-8000-000000000000';
    const r = await ada.put(`/api/admin/users/${ghost}/role`, { role: 'viewer', confirm: true });
    expect(r.status).toBe(404);
    expect(JSON.stringify(r.body)).not.toMatch(/at .*\.js|SqliteError/);
  });

  test('role changes need the CSRF token', async () => {
    const ada = await signedIn('admin', 'ada');
    const target = await makeUser('operator', 'tom');
    const r = await ada.put(`/api/admin/users/${target.id}/role`, { role: 'viewer', confirm: true }, 'wrong-token');
    expect(r.status).toBe(403);
    expect(r.body.error.code).toBe('CSRF_INVALID');
    expect(users.findById(db, target.id).role).toBe('operator');
  });

  test('unlock clears a lockout, needs confirmation, and is audited', async () => {
    const ada = await signedIn('admin', 'ada');
    const target = await makeUser('operator', 'tom');
    users.lockUntil(db, target.id, new Date(Date.now() + 3600e3).toISOString());
    expect((await H.login(app, { username: 'tom' })).status).toBe(423);

    expect((await ada.post(`/api/admin/users/${target.id}/unlock`, {})).body.error.code).toBe('CONFIRMATION_REQUIRED');
    const r = await ada.post(`/api/admin/users/${target.id}/unlock`, { confirm: true });
    expect(r.body).toMatchObject({ locked: false, was_locked: true });
    expect(JSON.parse(auditActions('user.unlock')[0].details).was_locked).toBe(true);
    expect((await H.login(app, { username: 'tom' })).status).toBe(200);
  });
});
