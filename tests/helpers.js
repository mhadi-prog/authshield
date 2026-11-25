// Shared helpers for the risk and admin tests.
const request = require('supertest');
const { authenticator } = require('otplib');

const PW = 'correct-horse-battery';
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0 Safari/537.36';

// A TOTP code for step (now + k*30s). Steps are absolute, so -1 < 0 < +1 are three distinct, ordered codes.
const codeAt = (secret, k) => authenticator.clone({ epoch: Date.now() + k * 30000, window: 1 }).generate(secret);

const cookieValue = (res, name) => {
  const c = (res.headers['set-cookie'] || []).find((x) => x.startsWith(`${name}=`));
  return c ? c.split(';')[0].split('=')[1] : null;
};

const register = (app, body = {}) =>
  request(app).post('/api/auth/register').send({ username: 'alice', email: 'alice@example.com', password: PW, ...body });

const login = (app, body = {}) =>
  request(app).post('/api/auth/login').set('User-Agent', UA).send({ username: 'alice', password: PW, ...body });

const verify = (app, challenge, body) =>
  request(app).post('/api/auth/login/verify').set('User-Agent', UA).send({ challenge, ...body });

// Registers alice, logs in once (no TOTP yet), then enrols and confirms TOTP.
async function setupMfa(app) {
  await register(app);
  const l = await login(app);
  const cookie = `as_sid=${cookieValue(l, 'as_sid')}`;
  const csrf = l.body.csrf_token;
  const post = (path, body = {}) => request(app).post(path).set('Cookie', cookie).set('X-CSRF-Token', csrf).send(body);
  const get = (path) => request(app).get(path).set('Cookie', cookie);
  const en = await post('/api/mfa/totp/enroll');
  const secret = en.body.secret;
  const conf = await post('/api/mfa/totp/confirm', { code: codeAt(secret, -1) });
  return { cookie, csrf, post, get, secret, codes: conf.body.recovery_codes };
}

// A browser that keeps its cookies (so its device is recognised on later logins).
function browser(app) {
  const a = request.agent(app);
  return {
    raw: a,
    login: (body = {}) => a.post('/api/auth/login').set('User-Agent', UA).send({ username: 'alice', password: PW, ...body }),
    verify: (challenge, body) => a.post('/api/auth/login/verify').set('User-Agent', UA).send({ challenge, ...body }),
    post: (path, csrf, body = {}) => a.post(path).set('X-CSRF-Token', csrf).send(body),
  };
}

module.exports = { PW, UA, codeAt, cookieValue, register, login, verify, setupMfa, browser };
