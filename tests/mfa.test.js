const request = require('supertest');
const { authenticator } = require('otplib');
const { openDb } = require('../src/repo/db');
const { createApp } = require('../src/server');
const { verifyChain } = require('../src/repo/audit');
const totp = require('../src/engine/totp');
const { issueChallenge, verifyChallenge } = require('../src/engine/challenge');
const { generateCode } = require('../src/engine/recovery');

const PW = 'correct-horse-battery';
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0 Safari/537.36';

let db, app;
// hour is fixed so risk scoring (rule R4) never depends on the time of day the tests run.
beforeEach(() => { db = openDb(':memory:'); app = createApp(db, { loginLimit: 1000, hour: () => 14 }); });
afterEach(() => db.close());

// A TOTP code for step (now + k*30s). Steps are absolute, so -1 < 0 < +1 are three distinct, ordered codes.
const codeAt = (secret, k) => authenticator.clone({ epoch: Date.now() + k * 30000, window: 1 }).generate(secret);
const badCode = (secret) =>
  ['000000', '111111', '222222'].find((c) => ![-1, 0, 1].some((k) => codeAt(secret, k) === c));
const resetStep = () => db.prepare('UPDATE users SET totp_last_step = NULL').run();
const cookieValue = (res, name) => {
  const c = (res.headers['set-cookie'] || []).find((x) => x.startsWith(`${name}=`));
  return c ? c.split(';')[0].split('=')[1] : null;
};

const login = (body = {}) =>
  request(app).post('/api/auth/login').set('User-Agent', UA).send({ username: 'alice', password: PW, ...body });
const verify = (challenge, body) =>
  request(app).post('/api/auth/login/verify').set('User-Agent', UA).send({ challenge, ...body });

// Registers alice, logs in (no TOTP yet), enrols and confirms TOTP. Confirmation uses the step-1 code.
async function setup() {
  await request(app).post('/api/auth/register').send({ username: 'alice', email: 'alice@example.com', password: PW });
  const l = await login();
  const cookie = `as_sid=${cookieValue(l, 'as_sid')}`;
  const csrf = l.body.csrf_token;
  const post = (path, body = {}) => request(app).post(path).set('Cookie', cookie).set('X-CSRF-Token', csrf).send(body);
  const get = (path) => request(app).get(path).set('Cookie', cookie);
  const en = await post('/api/mfa/totp/enroll');
  const secret = en.body.secret;
  const conf = await post('/api/mfa/totp/confirm', { code: codeAt(secret, -1) });
  return { cookie, csrf, post, get, en, conf, secret, codes: conf.body.recovery_codes };
}

describe('TOTP enrolment', () => {
  test('requires the CSRF header', async () => {
    await request(app).post('/api/auth/register').send({ username: 'alice', email: 'alice@example.com', password: PW });
    const l = await login();
    const res = await request(app).post('/api/mfa/totp/enroll').set('Cookie', `as_sid=${cookieValue(l, 'as_sid')}`);
    expect(res.status).toBe(403);
    expect(res.body.error.code).toBe('CSRF_INVALID');
  });

  test('requires a session', async () => {
    expect((await request(app).post('/api/mfa/totp/enroll')).status).toBe(401);
  });

  test('secret is stored encrypted and stays inactive until confirmed', async () => {
    await request(app).post('/api/auth/register').send({ username: 'alice', email: 'alice@example.com', password: PW });
    const l = await login();
    const res = await request(app).post('/api/mfa/totp/enroll')
      .set('Cookie', `as_sid=${cookieValue(l, 'as_sid')}`).set('X-CSRF-Token', l.body.csrf_token);
    expect(res.status).toBe(200);
    expect(res.body.otpauth_uri).toMatch(/^otpauth:\/\/totp\/.+secret=/);
    const row = db.prepare('SELECT totp_secret_enc, totp_enabled FROM users').get();
    expect(row.totp_secret_enc.startsWith('v1:')).toBe(true);
    expect(row.totp_secret_enc).not.toContain(res.body.secret);
    expect(row.totp_enabled).toBe(0);
  });

  test('wrong confirmation code is refused; correct one enables TOTP and returns 10 recovery codes once', async () => {
    await request(app).post('/api/auth/register').send({ username: 'alice', email: 'alice@example.com', password: PW });
    const l = await login();
    const post = (p, b) => request(app).post(p).set('Cookie', `as_sid=${cookieValue(l, 'as_sid')}`)
      .set('X-CSRF-Token', l.body.csrf_token).send(b);
    const { body: { secret } } = await post('/api/mfa/totp/enroll', {});
    const bad = await post('/api/mfa/totp/confirm', { code: badCode(secret) });
    expect(bad.status).toBe(400);
    expect(db.prepare('SELECT totp_enabled FROM users').get().totp_enabled).toBe(0);

    const ok = await post('/api/mfa/totp/confirm', { code: codeAt(secret, -1) });
    expect(ok.status).toBe(200);
    expect(ok.body.recovery_codes).toHaveLength(10);
    ok.body.recovery_codes.forEach((c) => expect(c).toMatch(/^[A-HJ-NP-Z2-9]{5}-[A-HJ-NP-Z2-9]{5}$/));
    expect(new Set(ok.body.recovery_codes).size).toBe(10);
    const stored = db.prepare('SELECT code_hash FROM recovery_codes').all();
    expect(stored).toHaveLength(10);
    stored.forEach((r) => expect(r.code_hash.startsWith('$argon2id$')).toBe(true));
    expect(JSON.stringify(stored)).not.toContain(ok.body.recovery_codes[0]);
  });

  test('confirming before enrolling is refused', async () => {
    await request(app).post('/api/auth/register').send({ username: 'alice', email: 'alice@example.com', password: PW });
    const l = await login();
    const res = await request(app).post('/api/mfa/totp/confirm')
      .set('Cookie', `as_sid=${cookieValue(l, 'as_sid')}`).set('X-CSRF-Token', l.body.csrf_token)
      .send({ code: '123456' });
    expect(res.status).toBe(400);
    expect(db.prepare('SELECT totp_enabled FROM users').get().totp_enabled).toBe(0);
  });

  test('enrolling again once TOTP is enabled is refused and does not replace the secret', async () => {
    const { post } = await setup();
    const before = db.prepare('SELECT totp_secret_enc FROM users').get().totp_secret_enc;
    const l = await login();
    expect(l.body.mfa_required).toBe(true); // confirms TOTP really is enabled
    const res = await post('/api/mfa/totp/enroll');
    expect(res.status).toBe(400);
    expect(db.prepare('SELECT totp_secret_enc FROM users').get().totp_secret_enc).toBe(before);
  });

  test('the enrolment code cannot be replayed at login', async () => {
    const { secret } = await setup();
    const l1 = await login();
    const res = await verify(l1.body.challenge, { totp_code: codeAt(secret, -1) });
    expect(res.status).toBe(401);
    const ev = db.prepare("SELECT details FROM audit_events WHERE action='totp.verify' AND outcome='failure' ORDER BY id DESC").get();
    expect(JSON.parse(ev.details).reason).toBe('replay');
  });
});

describe('two-step login', () => {
  test('password alone no longer creates a session when TOTP is on', async () => {
    await setup();
    const before = db.prepare('SELECT COUNT(*) c FROM sessions').get().c;
    const l = await login();
    expect(l.status).toBe(200);
    expect(l.body.mfa_required).toBe(true);
    expect(l.body.challenge).toBeTruthy();
    expect(cookieValue(l, 'as_sid')).toBeNull();
    expect(l.body.csrf_token).toBeUndefined();
    expect(db.prepare('SELECT COUNT(*) c FROM sessions').get().c).toBe(before);
  });

  test('challenge alone is not a session', async () => {
    await setup();
    const l = await login();
    const me = await request(app).get('/api/auth/me').set('Cookie', `as_sid=${l.body.challenge}`);
    expect(me.status).toBe(401);
  });

  test('correct code completes login with a hardened session cookie', async () => {
    const { secret } = await setup();
    const l = await login();
    const res = await verify(l.body.challenge, { totp_code: codeAt(secret, 0) });
    expect(res.status).toBe(200);
    expect(res.body.csrf_token).toBeTruthy();
    const sid = res.headers['set-cookie'].find((c) => c.startsWith('as_sid='));
    expect(sid).toMatch(/HttpOnly/i);
    expect(sid).toMatch(/SameSite=Strict/i);
    const me = await request(app).get('/api/auth/me').set('Cookie', `as_sid=${cookieValue(res, 'as_sid')}`);
    expect(me.body.user.totp_enabled).toBe(true);
  });

  test('wrong code is refused', async () => {
    const { secret } = await setup();
    const l = await login();
    const res = await verify(l.body.challenge, { totp_code: badCode(secret) });
    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe('AUTH_INVALID');
    expect(cookieValue(res, 'as_sid')).toBeNull();
  });

  test('a TOTP code cannot be used twice (replay protection)', async () => {
    const { secret } = await setup();
    const code = codeAt(secret, 0);
    const l1 = await login();
    expect((await verify(l1.body.challenge, { totp_code: code })).status).toBe(200);
    const l2 = await login();
    const replay = await verify(l2.body.challenge, { totp_code: code });
    expect(replay.status).toBe(401);
    // a genuinely newer code still works
    expect((await verify(l2.body.challenge, { totp_code: codeAt(secret, 1) })).status).toBe(200);
  });

  test('forged, tampered and expired challenges are refused', async () => {
    const { secret } = await setup();
    const uid = db.prepare('SELECT id FROM users').get().id;
    const good = (await login()).body.challenge;
    const code = codeAt(secret, 0);

    const badSig = good.slice(0, -1) + (good.endsWith('A') ? 'B' : 'A');
    expect((await verify(badSig, { totp_code: code })).status).toBe(401);

    const forgedBody = Buffer.from(JSON.stringify({ uid, dev: 'x', exp: Date.now() + 1e6 })).toString('base64url');
    expect((await verify(`${forgedBody}.${good.split('.')[1]}`, { totp_code: code })).status).toBe(401);

    expect((await verify(issueChallenge({ uid, dev: 'x' }, -1000), { totp_code: code })).status).toBe(401);
    expect((await verify('garbage', { totp_code: code })).status).toBe(401);
    expect(db.prepare('SELECT COUNT(*) c FROM sessions').get().c).toBe(1); // only the setup session
  });

  test('exactly one of totp_code or recovery_code is required', async () => {
    const { secret, codes } = await setup();
    const c = (await login()).body.challenge;
    expect((await verify(c, {})).status).toBe(400);
    expect((await verify(c, { totp_code: codeAt(secret, 0), recovery_code: codes[0] })).status).toBe(400);
    expect((await verify(c, { totp_code: '12345' })).status).toBe(400);
    expect((await verify(c, { totp_code: codeAt(secret, 0), role: 'admin' })).status).toBe(400);
  });

  test('guessing TOTP codes locks the account after 5 failures; the correct code is then refused too', async () => {
    const { secret } = await setup();
    const c = (await login()).body.challenge;
    for (let i = 0; i < 5; i++) await verify(c, { totp_code: badCode(secret) });
    const res = await verify(c, { totp_code: codeAt(secret, 0) });
    expect(res.status).toBe(423);
    expect(res.body.error.code).toBe('ACCOUNT_LOCKED');
    expect((await login()).status).toBe(423);
    expect(db.prepare("SELECT COUNT(*) c FROM audit_events WHERE action='auth.account_locked'").get().c).toBe(1);
  });

  test('the password step does not reset the failure counter (no endless guessing for someone who knows the password)', async () => {
    const { secret } = await setup();
    let c = (await login()).body.challenge;
    for (let i = 0; i < 3; i++) await verify(c, { totp_code: badCode(secret) });
    c = (await login()).body.challenge; // password is correct again
    expect(db.prepare('SELECT failed_attempts FROM users').get().failed_attempts).toBe(3);
    await verify(c, { totp_code: badCode(secret) });
    await verify(c, { totp_code: badCode(secret) });
    expect((await verify(c, { totp_code: codeAt(secret, 0) })).status).toBe(423);
  });

  test('a successful login resets the failure counter', async () => {
    const { secret } = await setup();
    const c = (await login()).body.challenge;
    await verify(c, { totp_code: badCode(secret) });
    await verify(c, { totp_code: badCode(secret) });
    expect((await verify(c, { totp_code: codeAt(secret, 0) })).status).toBe(200);
    expect(db.prepare('SELECT failed_attempts FROM users').get().failed_attempts).toBe(0);
  });
});

describe('T5 recovery codes', () => {
  test('a recovery code works once; the second use is blocked, reported and audited', async () => {
    const { codes } = await setup();
    const first = await verify((await login()).body.challenge, { recovery_code: codes[0] });
    expect(first.status).toBe(200);
    expect(cookieValue(first, 'as_sid')).toBeTruthy();

    const second = await verify((await login()).body.challenge, { recovery_code: codes[0] });
    expect(second.status).toBe(400);
    expect(second.body.error.code).toBe('RECOVERY_CODE_USED');
    expect(cookieValue(second, 'as_sid')).toBeNull();

    expect(db.prepare("SELECT COUNT(*) c FROM audit_events WHERE action='recovery.use' AND outcome='success'").get().c).toBe(1);
    expect(db.prepare("SELECT COUNT(*) c FROM audit_events WHERE action='recovery.reuse_blocked'").get().c).toBe(1);
    expect(db.prepare('SELECT COUNT(*) c FROM recovery_codes WHERE used_at IS NOT NULL').get().c).toBe(1);
  });

  test('input is normalised (lowercase accepted); another unused code still works', async () => {
    const { codes } = await setup();
    expect((await verify((await login()).body.challenge, { recovery_code: codes[1].toLowerCase() })).status).toBe(200);
    expect((await verify((await login()).body.challenge, { recovery_code: codes[2] })).status).toBe(200);
  });

  test('wrong but well-formed code gives 401; malformed gives 400', async () => {
    await setup();
    const c = (await login()).body.challenge;
    expect((await verify(c, { recovery_code: 'AAAAA-AAAAA' })).status).toBe(401);
    expect((await verify(c, { recovery_code: 'not-a-code' })).status).toBe(400);
  });

  test('recovery-code guessing counts toward lockout', async () => {
    const { codes } = await setup();
    const c = (await login()).body.challenge;
    for (let i = 0; i < 5; i++) await verify(c, { recovery_code: 'AAAAA-AAAAA' });
    expect((await verify(c, { recovery_code: codes[3] })).status).toBe(423);
  });

  test('status shows counts only, never the codes', async () => {
    const { get, codes } = await setup();
    await verify((await login()).body.challenge, { recovery_code: codes[0] });
    const res = await get('/api/mfa/recovery/status');
    expect(res.body).toEqual({ total: 10, remaining: 9, batch_size: 10 });
    expect(JSON.stringify(res.body)).not.toContain(codes[1]);
  });

  test('regenerate needs a step-up and the password, replaces the batch and kills the old codes', async () => {
    const { post, get, codes, secret } = await setup();
    // Sensitive action: the risk gate demands a step-up first.
    const gated = await post('/api/mfa/recovery/regenerate', { password: PW });
    expect(gated.status).toBe(401);
    expect(gated.body.error.code).toBe('STEPUP_REQUIRED');
    expect((await post('/api/auth/step-up', { password: PW, totp_code: codeAt(secret, 0) })).status).toBe(200);

    expect((await post('/api/mfa/recovery/regenerate', { password: 'wrong-password-123' })).status).toBe(401);

    const regen = await post('/api/mfa/recovery/regenerate', { password: PW });
    expect(regen.status).toBe(200);
    expect(regen.body.recovery_codes).toHaveLength(10);
    expect((await get('/api/mfa/recovery/status')).body).toMatchObject({ total: 10, remaining: 10 });

    expect((await verify((await login()).body.challenge, { recovery_code: codes[0] })).status).toBe(401);
    expect((await verify((await login()).body.challenge, { recovery_code: regen.body.recovery_codes[0] })).status).toBe(200);
  });
});

describe('disabling TOTP', () => {
  test('needs the password and a current code; afterwards login is password-only', async () => {
    const { post, secret } = await setup();
    expect((await post('/api/mfa/totp/disable', { password: 'wrong-password-123', code: codeAt(secret, 0) })).status).toBe(401);
    resetStep();
    expect((await post('/api/mfa/totp/disable', { password: PW, code: badCode(secret) })).status).toBe(401);

    const ok = await post('/api/mfa/totp/disable', { password: PW, code: codeAt(secret, 0) });
    expect(ok.status).toBe(200);
    const row = db.prepare('SELECT totp_enabled, totp_secret_enc FROM users').get();
    expect(row).toEqual({ totp_enabled: 0, totp_secret_enc: null });
    expect(db.prepare('SELECT COUNT(*) c FROM recovery_codes').get().c).toBe(0);

    const l = await login();
    expect(l.body.mfa_required).toBeUndefined();
    expect(cookieValue(l, 'as_sid')).toBeTruthy();
  });
});

describe('secrets never reach the audit log', () => {
  test('no TOTP secret, code, recovery code or challenge appears in any audit event; chain stays valid', async () => {
    const { secret, codes } = await setup();
    const l = await login();
    const code = codeAt(secret, 0);
    await verify(l.body.challenge, { totp_code: code });
    await verify(l.body.challenge, { totp_code: code }); // replay
    await verify((await login()).body.challenge, { recovery_code: codes[0] });
    await verify((await login()).body.challenge, { recovery_code: codes[0] }); // reuse

    const dump = JSON.stringify(db.prepare('SELECT * FROM audit_events').all());
    expect(dump).not.toContain(secret);
    expect(dump).not.toContain(l.body.challenge);
    expect(dump).not.toContain(PW);
    for (const c of codes) expect(dump).not.toContain(c);
    for (const k of [-1, 0, 1]) expect(dump).not.toContain(`"${codeAt(secret, k)}"`);
    expect(verifyChain(db).ok).toBe(true);
  });
});

describe('engine units', () => {
  test('encryption round-trips, is randomised, and detects tampering', () => {
    const a = totp.encryptSecret('JBSWY3DPEHPK3PXP');
    const b = totp.encryptSecret('JBSWY3DPEHPK3PXP');
    expect(a).not.toBe(b);
    expect(totp.decryptSecret(a)).toBe('JBSWY3DPEHPK3PXP');
    const parts = a.split(':');
    parts[3] = (parts[3][0] === 'A' ? 'B' : 'A') + parts[3].slice(1);
    expect(() => totp.decryptSecret(parts.join(':'))).toThrow();
  });

  test('decryption fails under a different key', () => {
    const enc = totp.encryptSecret('JBSWY3DPEHPK3PXP');
    const original = process.env.TOTP_ENC_KEY;
    process.env.TOTP_ENC_KEY = 'ff'.repeat(32);
    try { expect(() => totp.decryptSecret(enc)).toThrow(); } finally { process.env.TOTP_ENC_KEY = original; }
  });

  test('a missing or malformed key fails loudly', () => {
    const original = process.env.TOTP_ENC_KEY;
    process.env.TOTP_ENC_KEY = 'short';
    try { expect(() => totp.getKey()).toThrow(/64 hex/); } finally { process.env.TOTP_ENC_KEY = original; }
  });

  test('recovery codes have the right format and do not collide', () => {
    const set = new Set(Array.from({ length: 2000 }, generateCode));
    expect(set.size).toBe(2000);
    for (const c of set) expect(c).toMatch(/^[A-HJ-NP-Z2-9]{5}-[A-HJ-NP-Z2-9]{5}$/);
  });

  test('challenge round-trips and rejects other shapes', () => {
    const t = issueChallenge({ uid: 'u1', dev: 'd1' });
    expect(verifyChallenge(t)).toEqual({ uid: 'u1', dev: 'd1' });
    expect(verifyChallenge(`${t}.extra`)).toBeNull();
    expect(verifyChallenge(null)).toBeNull();
    expect(verifyChallenge('')).toBeNull();
  });
});
