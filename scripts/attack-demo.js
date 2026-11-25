// Runs the mandatory evaluation cases (T1-T6, T-final) against the real application and records, for
// each: input, expected result, ACTUAL result, evidence from the audit log, and pass/fail.
//   npm run demo-attacks   -> writes docs/attack-demo-results.md
process.env.TOTP_ENC_KEY = process.env.TOTP_ENC_KEY || 'b'.repeat(64);
const fs = require('fs');
const os = require('os');
const path = require('path');
const request = require('supertest');
const H = require('../tests/helpers');
const { openDb } = require('../src/repo/db');
const { createApp } = require('../src/server');
const { hashPassword } = require('../src/engine/password');
const users = require('../src/repo/users');
const { verifyChain } = require('../src/repo/audit');

const fresh = (opts = { loginLimit: 100000 }) => { const db = openDb(':memory:'); return { db, app: createApp(db, { hour: () => 14, ...opts }) }; };
const audit = (db) => db.prepare("SELECT action, outcome, COUNT(*) n FROM audit_events WHERE outcome != 'success' GROUP BY action, outcome ORDER BY n DESC").all()
  .map((r) => `${r.action}/${r.outcome} x${r.n}`).join(', ') || 'no failure events';
const leaks = (res) => /\n\s+at |\.js:\d+|SqliteError|node_modules/.test(JSON.stringify(res.body) + (res.text || ''));
const mkUser = async (db, role, username) => users.createUser(db, { username, email: `${username}@example.com`, passwordHash: await hashPassword(H.PW), role });

async function T1() {
  const { db, app } = fresh();
  await H.register(app);
  const wrong = await H.login(app, { password: 'wrong-password-guess' });
  const unknown = await H.login(app, { username: 'nobody', password: 'wrong-password-guess' });
  const same = wrong.status === unknown.status && wrong.body.error.code === unknown.body.error.code && wrong.body.error.message === unknown.body.error.message;
  const inj = await H.login(app, { username: "' OR '1'='1' --", password: 'x' });
  const tableOk = db.prepare('SELECT COUNT(*) c FROM users').get().c === 1;
  let tries = 1; let last;
  for (; tries < 10; tries++) { last = await H.login(app, { password: 'wrong-password-guess' }); if (last.status === 423) break; }
  const right = await H.login(app);
  const dump = JSON.stringify(db.prepare('SELECT * FROM audit_events').all());
  const noPw = !dump.includes(H.PW) && !dump.includes('wrong-password-guess');
  return { id: 'T1', name: 'Credential attacks',
    input: 'Wrong password; unknown user; SQL-injection text as username; repeated wrong passwords, then the correct password',
    expected: 'Wrong password and unknown user get an identical response; injection is just a failed login; account locks after repeated failures and refuses even the right password; no password in the audit log',
    actual: `wrong password ${wrong.status} ${wrong.body.error.code}; unknown user ${unknown.status} ${unknown.body.error.code} (identical: ${same}); SQL injection ${inj.status}, users table intact: ${tableOk}; locked (423) after ${tries} failures; correct password then ${right.status} ${right.body.error.code}; password found in audit log: ${!noPw}`,
    evidence: `audit: ${audit(db)}`,
    pass: same && inj.status === 401 && tableOk && last.status === 423 && right.status === 423 && noPw };
}

async function T2() {
  const { db, app } = fresh();
  await H.register(app);
  const planted = 'attacker-chosen-session-token';
  const l1 = await request(app).post('/api/auth/login').set('User-Agent', H.UA).set('Cookie', `as_sid=${planted}`).send({ username: 'alice', password: H.PW });
  const issued = H.cookieValue(l1, 'as_sid');
  const plantedUse = await request(app).get('/api/auth/me').set('Cookie', `as_sid=${planted}`);
  const l2 = await request(app).post('/api/auth/login').set('User-Agent', H.UA).set('Cookie', `as_sid=${issued}`).send({ username: 'alice', password: H.PW });
  const oldUse = await request(app).get('/api/auth/me').set('Cookie', `as_sid=${issued}`);
  const stored = JSON.stringify(db.prepare('SELECT id_hash FROM sessions').all());
  return { id: 'T2', name: 'Session fixation',
    input: 'Attacker plants a session cookie before the victim signs in; the victim signs in twice, presenting the earlier cookie the second time',
    expected: 'The planted cookie is never accepted; every login issues a new random session; the previous session is revoked; only a hash of the token is stored',
    actual: `login issued a different cookie: ${issued !== planted}; planted cookie on /me: ${plantedUse.status}; second login issued a new cookie: ${H.cookieValue(l2, 'as_sid') !== issued}; earlier session on /me after re-login: ${oldUse.status}; raw token found in database: ${stored.includes(issued)}`,
    evidence: `audit: ${audit(db)}`,
    pass: issued && issued !== planted && plantedUse.status === 401 && H.cookieValue(l2, 'as_sid') !== issued && oldUse.status === 401 && !stored.includes(issued) };
}

async function T3() {
  const { db, app } = fresh();
  await H.register(app);
  const l = await H.login(app);
  const cookie = `as_sid=${H.cookieValue(l, 'as_sid')}`; const csrf = l.body.csrf_token;
  const none = await request(app).post('/api/auth/logout').set('Cookie', cookie);
  const wrong = await request(app).post('/api/auth/logout').set('Cookie', cookie).set('X-CSRF-Token', 'forged-token');
  const stillIn = await request(app).get('/api/auth/me').set('Cookie', cookie);
  const good = await request(app).post('/api/auth/logout').set('Cookie', cookie).set('X-CSRF-Token', csrf);
  return { id: 'T3', name: 'CSRF',
    input: 'A state-changing request that carries the victim\'s cookie but no CSRF token, then a forged one, then the real token',
    expected: 'Requests without a valid token are refused with CSRF_INVALID and change nothing; the real token works; refusals are audited',
    actual: `no token ${none.status} ${none.body.error.code}; forged token ${wrong.status} ${wrong.body.error.code}; session still valid after both: ${stillIn.status === 200}; real token ${good.status}`,
    evidence: `audit: ${audit(db)}`,
    pass: none.status === 403 && none.body.error.code === 'CSRF_INVALID' && wrong.status === 403 && stillIn.status === 200 && good.status === 200 };
}

async function T4() {
  const { db, app } = fresh({}); // default limit
  const codes = [];
  for (let i = 0; i < 14; i++) {
    const r = await request(app).post('/api/auth/login').set('User-Agent', H.UA).send({ username: `ghost${i}`, password: 'x'.repeat(12) });
    codes.push(r.status);
  }
  const first429 = codes.indexOf(429) + 1;
  return { id: 'T4', name: 'Brute-force throttling',
    input: '14 sign-in attempts in a few seconds from one address (a different unknown username each time, so account lockout cannot be the cause)',
    expected: 'Early attempts get 401; once the per-IP limit is exceeded every further attempt gets 429; the throttling is audited',
    actual: `status sequence: ${codes.join(' ')}; first 429 at attempt ${first429}`,
    evidence: `audit: ${audit(db)}`,
    pass: first429 > 1 && first429 <= 12 && codes.slice(first429 - 1).every((c) => c === 429) };
}

async function T5() {
  const { db, app } = fresh();
  const m = await H.setupMfa(app);
  const code = m.codes[0];
  const b1 = H.browser(app); const c1 = await b1.login();
  const first = await b1.verify(c1.body.challenge, { recovery_code: code });
  const c2 = await H.login(app);
  const second = await H.verify(app, c2.body.challenge, { recovery_code: code });
  const other = await H.verify(app, (await H.login(app)).body.challenge, { recovery_code: m.codes[1] });
  const stored = JSON.stringify(db.prepare('SELECT code_hash FROM recovery_codes').all());
  return { id: 'T5', name: 'Recovery-code reuse',
    input: 'Sign in with a recovery code; present the same code again on a new sign-in; present a different unused code',
    expected: 'First use succeeds; the second use of the same code is refused with RECOVERY_CODE_USED and audited; a different code still works; codes are stored only as hashes',
    actual: `first use ${first.status}; same code again ${second.status} ${second.body.error && second.body.error.code}; a different code ${other.status}; plain code found in database: ${stored.includes(code)}`,
    evidence: `audit: ${audit(db)}`,
    pass: first.status === 200 && second.status >= 400 && second.body.error.code === 'RECOVERY_CODE_USED' && other.status === 200 && !stored.includes(code) };
}

async function T6() {
  const { db, app } = fresh();
  await mkUser(db, 'admin', 'ada'); await mkUser(db, 'operator', 'olga'); await mkUser(db, 'viewer', 'vera');
  const as = async (u) => { const b = H.browser(app); const r = await b.login({ username: u }); return { b, csrf: r.body.csrf_token }; };
  const [ada, olga, vera] = [await as('ada'), await as('olga'), await as('vera')];
  const anon = await request(app).get('/api/admin/config');
  const res = [];
  for (const [who, c] of [['operator', olga], ['viewer', vera]]) {
    res.push([`${who} GET config`, (await c.b.raw.get('/api/admin/config')).status]);
    res.push([`${who} PUT config`, (await c.b.raw.put('/api/admin/config/auth.lockout_minutes').set('X-CSRF-Token', c.csrf).send({ value: 1, confirm: true })).status]);
    res.push([`${who} GET users`, (await c.b.raw.get('/api/admin/users')).status]);
  }
  const adaSess = (await ada.b.raw.get('/api/account/sessions')).body.sessions[0].id;
  const probe = await vera.b.raw.delete(`/api/account/sessions/${adaSess}`).set('X-CSRF-Token', vera.csrf);
  const adminStill = await ada.b.raw.get('/api/auth/me');
  const cfgVersion = db.prepare("SELECT value FROM config WHERE key = 'config_version'").get();
  const denied = db.prepare("SELECT COUNT(*) c FROM audit_events WHERE action = 'access.denied'").get().c;
  return { id: 'T6', name: 'Role-based access',
    input: 'Anonymous, operator and viewer call admin endpoints; a viewer tries to end the administrator\'s session by id',
    expected: 'Anonymous 401; operator and viewer 403 on every admin route; another user\'s session looks nonexistent (404) and stays active; nothing changes; every denial is audited',
    actual: `anonymous ${anon.status}; ${res.map(([k, s]) => `${k} ${s}`).join('; ')}; viewer ends admin session ${probe.status}; admin session still valid: ${adminStill.status === 200}; lockout setting changed: ${cfgVersion && JSON.parse(cfgVersion.value) !== 1}; access.denied events: ${denied}`,
    evidence: `audit: ${audit(db)}`,
    pass: anon.status === 401 && res.every(([, s]) => s === 403) && probe.status === 404 && adminStill.status === 200 && denied >= 6 };
}

async function Tfinal() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'as-final-'));
  const file = path.join(dir, 'final.db');
  let db = openDb(file); let app = createApp(db, { loginLimit: 100000, hour: () => 14 });
  const big = await request(app).post('/api/auth/login').set('Content-Type', 'application/json').send(JSON.stringify({ data: 'x'.repeat(20 * 1024) }));
  const bad = await request(app).post('/api/auth/login').set('Content-Type', 'application/json').send('{"username": ');
  const unauth = await request(app).get('/api/account/sessions');
  const r1 = await H.register(app); const r2 = await H.register(app);
  const usersN = db.prepare('SELECT COUNT(*) c FROM users').get().c;
  const l = await H.login(app); const cookie = `as_sid=${H.cookieValue(l, 'as_sid')}`;
  const out1 = await request(app).post('/api/auth/logout').set('Cookie', cookie).set('X-CSRF-Token', l.body.csrf_token);
  const out2 = await request(app).post('/api/auth/logout').set('Cookie', cookie).set('X-CSRF-Token', l.body.csrf_token);
  const safe = ![big, bad, unauth, r2, out2].some(leaks);
  const keep = await H.login(app);
  const keepCookie = `as_sid=${H.cookieValue(keep, 'as_sid')}`;
  db.close(); // simulated crash
  db = openDb(file); app = createApp(db, { loginLimit: 100000, hour: () => 14 });
  const after = await H.login(app);
  const oldSession = await request(app).get('/api/auth/me').set('Cookie', keepCookie);
  const chain = verifyChain(db);
  db.close();
  return { id: 'T-final', name: 'Malformed input, unauthorized request, repeated submission, safe failure, restart',
    input: '20 KB body; truncated JSON; request without a session; the same registration twice; the same logout twice; process restart on a file database',
    expected: 'Oversized 413 and malformed 400 with stable codes; unauthorized 401; duplicate registration refused and only one account exists; second logout refused; no stack traces anywhere; after restart accounts, sessions and the audit chain are intact',
    actual: `oversized ${big.status} ${big.body.error && big.body.error.code}; malformed ${bad.status} ${bad.body.error && bad.body.error.code}; no session ${unauth.status}; register twice ${r1.status} then ${r2.status}, accounts: ${usersN}; logout twice ${out1.status} then ${out2.status}; stack traces or internals in any error: ${!safe}; after restart: sign-in ${after.status}, earlier session ${oldSession.status}, audit chain valid: ${chain.ok} (${chain.checked} events)`,
    evidence: `audit chain verified over ${chain.checked} events after restart`,
    pass: big.status === 413 && bad.status === 400 && unauth.status === 401 && r1.status < 300 && r2.status >= 400 && usersN === 1
      && out1.status === 200 && out2.status === 401 && safe && after.status === 200 && oldSession.status === 200 && chain.ok };
}

async function run() {
  const out = [];
  for (const f of [T1, T2, T3, T4, T5, T6, Tfinal]) out.push(await f());
  return out;
}

module.exports = { run };

if (require.main === module) {
  run().then((cases) => {
    const md = ['# Evaluation cases T1-T6 and T-final: input, expected, actual, evidence, status', '',
      `Generated ${new Date().toISOString()} by \`npm run demo-attacks\`. Each case runs against the real application with an in-memory (or temporary file) database; the "Actual" column is what the system really returned.`, '',
      '| Case | Input | Expected result | Actual result | Evidence | Status |', '|---|---|---|---|---|---|',
      ...cases.map((c) => `| ${c.id}: ${c.name} | ${c.input} | ${c.expected} | ${c.actual} | ${c.evidence} | ${c.pass ? 'PASS' : 'FAIL'} |`), ''];
    fs.writeFileSync(path.join(__dirname, '../docs/attack-demo-results.md'), md.join('\n'));
    for (const c of cases) console.log(`${c.pass ? 'PASS' : 'FAIL'} ${c.id}: ${c.actual.slice(0, 230)}`);
    process.exit(cases.every((c) => c.pass) ? 0 : 1);
  });
}
