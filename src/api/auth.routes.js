const express = require('express');
const crypto = require('crypto');
const rateLimit = require('express-rate-limit');
const { hashPassword, verifyPassword, dummyVerify } = require('../engine/password');
const { createSession, revokeByToken } = require('../engine/session');
const { issueChallenge, verifyChallenge } = require('../engine/challenge');
const { verifyUserTotp } = require('../engine/totp');
const { consumeRecoveryCode } = require('../engine/recovery');
const { planLogin } = require('../engine/policy');
const { sha256, randomToken } = require('../engine/crypto');
const users = require('../repo/users');
const devicesRepo = require('../repo/devices');
const sessionsRepo = require('../repo/sessions');
const riskRepo = require('../repo/risk');
const { getConfig } = require('../repo/config');
const { appendAudit } = require('../repo/audit');
const { registerSchema, loginSchema, verifySchema, stepUpSchema, validate } = require('./validation');
const { SESSION_COOKIE, requireAuth, requireCsrf } = require('./middleware');
const { registerFailure } = require('./lockout');
const { assessAndAudit } = require('./decision');
const { ipPrefix, deviceLabel, sendError } = require('./util');

const DEVICE_COOKIE = 'as_did';

function cookieOpts(maxAgeMs) {
  return {
    httpOnly: true,
    sameSite: 'strict',
    secure: process.env.NODE_ENV === 'production', // off for http://localhost development only
    path: '/',
    maxAge: maxAgeMs,
  };
}

// opts.clock / opts.hour: injected by tests so risk scoring does not depend on the wall clock.
function authRouter(db, opts = {}) {
  const router = express.Router();
  const clock = opts.clock || (() => new Date());
  const hourNow = () => (opts.hour ? opts.hour() : undefined);

  const limiter = rateLimit({
    windowMs: 60 * 1000,
    limit: opts.loginLimit ?? getConfig(db, 'ratelimit.login_per_ip_per_min'),
    standardHeaders: true,
    legacyHeaders: false,
    handler: (req, res) => {
      appendAudit(db, {
        action: 'auth.login_throttled', outcome: 'blocked', request_id: req.id,
        ip_prefix: ipPrefix(req.ip), details: { error_code: 'RATE_LIMITED', route: req.path },
      });
      sendError(req, res, 429, 'RATE_LIMITED', 'Too many requests, try again later');
    },
  });

  const fingerprint = (req, deviceCookie) => sha256(`${deviceCookie}|${req.get('user-agent') || ''}`);

  // Scores the login for this user + device. The device row may not exist yet (new device).
  const assessLogin = (req, user, deviceCookie, extra = {}) =>
    assessAndAudit(db, req, {
      context: 'login',
      user,
      device: devicesRepo.findDevice(db, user.id, fingerprint(req, deviceCookie)),
      ipPrefix: ipPrefix(req.ip),
      now: clock(),
      hour: hourNow(),
      ...extra,
    });

  // Refuses the login per risk policy. A critical score also locks the account.
  function denyLogin(req, res, user, decision, plan) {
    const base = { request_id: req.id, ip_prefix: ipPrefix(req.ip), actor_id: user.id, actor_role: user.role, target: `user:${user.id}` };
    if (plan.lock) {
      const until = new Date(Date.now() + getConfig(db, 'auth.lockout_minutes') * 60000).toISOString();
      users.lockUntil(db, user.id, until);
      appendAudit(db, {
        ...base, action: 'auth.account_locked', outcome: 'blocked',
        details: { reason: 'critical_risk', decision_id: decision.id, locked_until: until },
      });
    }
    appendAudit(db, {
      ...base, action: 'auth.login', outcome: 'blocked',
      details: { error_code: plan.code, reason: 'risk_policy', decision_id: decision.id, level: decision.level },
    });
    return sendError(req, res, plan.status, plan.code, plan.message);
  }

  // Issues the real session. Called only after every required factor has been verified.
  // Any session cookie sent with this request is revoked (session fixation defence).
  function finishLogin(req, res, user, deviceCookie, { method, decision, enrollTotpRecommended = false }) {
    const prefix = ipPrefix(req.ip);
    const ua = req.get('user-agent') || '';
    const { device } = devicesRepo.upsertDevice(db, {
      userId: user.id,
      fingerprintHash: fingerprint(req, deviceCookie),
      label: deviceLabel(ua),
      ipPrefix: prefix,
    });
    // A device becomes trusted once the user has passed TOTP on it (this lowers future scores).
    if (method === 'totp') devicesRepo.markTrusted(db, device.id);
    revokeByToken(db, req.cookies[SESSION_COOKIE]);

    // Password plus a fresh TOTP counts as a fresh step-up for the next few minutes.
    const stepUpUntil = method === 'totp'
      ? new Date(clock().getTime() + getConfig(db, 'stepup.fresh_minutes') * 60000).toISOString()
      : null;
    const s = createSession(db, {
      userId: user.id, deviceId: device.id, ipPrefix: prefix, riskLevel: decision.level, stepUpUntil,
    });
    riskRepo.attachSession(db, decision.id, s.idHash, device.id);
    users.recordSuccess(db, user.id);

    const absMs = getConfig(db, 'session.absolute_hours') * 3600 * 1000;
    res.cookie(SESSION_COOKIE, s.token, cookieOpts(absMs));
    res.cookie(DEVICE_COOKIE, deviceCookie, cookieOpts(365 * 24 * 3600 * 1000));

    appendAudit(db, {
      actor_id: user.id, actor_role: user.role, action: 'auth.login', target: `user:${user.id}`,
      outcome: 'success', request_id: req.id, ip_prefix: prefix,
      details: { device_label: device.label, method, decision_id: decision.id, level: decision.level },
    });
    const body = {
      user: { id: user.id, username: user.username, role: user.role },
      csrf_token: s.csrfToken,
      session_expires_at: s.expiresAt,
      risk: { score: decision.score, level: decision.level, action: decision.action, reason: decision.reason },
    };
    if (enrollTotpRecommended) body.enroll_totp_recommended = true;
    res.json(body);
  }

  // ---- POST /api/auth/register -------------------------------------------
  router.post('/register', limiter, validate(db, registerSchema), async (req, res, next) => {
    try {
      const { username, email, password } = req.body;
      const passwordHash = await hashPassword(password);
      let user;
      try {
        user = users.createUser(db, { username, email, passwordHash, role: 'operator' }); // role is never client-controlled
      } catch (e) {
        if (e.code === 'SQLITE_CONSTRAINT_UNIQUE') {
          appendAudit(db, {
            action: 'auth.register', outcome: 'failure', request_id: req.id, ip_prefix: ipPrefix(req.ip),
            details: { error_code: 'VALIDATION_FAILED', reason: 'duplicate' },
          });
          // Same response as any other bad input: does not confirm which field collided.
          return sendError(req, res, 400, 'VALIDATION_FAILED', 'Could not register with those details');
        }
        throw e;
      }
      appendAudit(db, {
        actor_id: user.id, actor_role: user.role, action: 'auth.register', target: `user:${user.id}`,
        outcome: 'success', request_id: req.id, ip_prefix: ipPrefix(req.ip), details: { role: user.role },
      });
      res.status(201).json({ user: { id: user.id, username: user.username, role: user.role } });
    } catch (err) { next(err); }
  });

  // ---- POST /api/auth/login (step 1: password, then risk decision) ----------
  router.post('/login', limiter, validate(db, loginSchema), async (req, res, next) => {
    try {
      const { username, password } = req.body;
      const base = { request_id: req.id, ip_prefix: ipPrefix(req.ip) };

      let user = users.findByUsername(db, username);
      if (!user) {
        await dummyVerify(password);
        appendAudit(db, { ...base, action: 'auth.login', outcome: 'failure', details: { error_code: 'AUTH_INVALID', reason: 'unknown_user' } });
        return sendError(req, res, 401, 'AUTH_INVALID', 'Invalid username or password');
      }

      user = users.clearExpiredLock(db, user);
      if (user.locked_until && new Date(user.locked_until) > new Date()) {
        appendAudit(db, {
          ...base, actor_id: user.id, actor_role: user.role, action: 'auth.login', target: `user:${user.id}`,
          outcome: 'blocked', details: { error_code: 'ACCOUNT_LOCKED' },
        });
        return sendError(req, res, 423, 'ACCOUNT_LOCKED', 'Account temporarily locked');
      }

      if (!(await verifyPassword(user.password_hash, password))) {
        registerFailure(db, req, user, { details: { error_code: 'AUTH_INVALID', reason: 'bad_password' } });
        return sendError(req, res, 401, 'AUTH_INVALID', 'Invalid username or password');
      }

      // Password is right: now decide how much more is needed.
      const deviceCookie = req.cookies[DEVICE_COOKIE] || crypto.randomBytes(16).toString('hex');
      const decision = assessLogin(req, user, deviceCookie);
      const plan = planLogin(decision, user);
      if (plan.type === 'deny') return denyLogin(req, res, user, decision, plan);

      if (plan.type === 'challenge') {
        // Deliberately NOT resetting failed_attempts here: otherwise someone who knows the
        // password could guess TOTP codes forever, resetting the counter at every password step.
        res.cookie(DEVICE_COOKIE, deviceCookie, cookieOpts(365 * 24 * 3600 * 1000));
        appendAudit(db, {
          ...base, actor_id: user.id, actor_role: user.role, action: 'auth.login', target: `user:${user.id}`,
          outcome: 'success', details: { stage: 'password', next: 'totp', decision_id: decision.id, level: decision.level },
        });
        // Nothing about the score is revealed before the second factor is passed.
        return res.json({
          mfa_required: true,
          challenge: issueChallenge({ uid: user.id, dev: deviceCookie, rid: decision.id }),
          methods: ['totp_code', 'recovery_code'],
        });
      }

      return finishLogin(req, res, user, deviceCookie, {
        method: 'password', decision, enrollTotpRecommended: !!plan.enrollTotpRecommended,
      });
    } catch (err) { next(err); }
  });

  // ---- POST /api/auth/login/verify (step 2: TOTP or recovery code) --------
  router.post('/login/verify', limiter, validate(db, verifySchema), async (req, res, next) => {
    try {
      const base = { request_id: req.id, ip_prefix: ipPrefix(req.ip) };
      const ch = verifyChallenge(req.body.challenge);
      if (!ch) {
        appendAudit(db, { ...base, action: 'totp.verify', outcome: 'failure', details: { error_code: 'AUTH_INVALID', reason: 'bad_challenge' } });
        return sendError(req, res, 401, 'AUTH_INVALID', 'Invalid or expired challenge');
      }
      let user = users.findById(db, ch.uid);
      if (!user || !user.totp_enabled) {
        return sendError(req, res, 401, 'AUTH_INVALID', 'Invalid or expired challenge');
      }
      user = users.clearExpiredLock(db, user);
      if (user.locked_until && new Date(user.locked_until) > new Date()) {
        appendAudit(db, {
          ...base, actor_id: user.id, actor_role: user.role, action: 'totp.verify', target: `user:${user.id}`,
          outcome: 'blocked', details: { error_code: 'ACCOUNT_LOCKED' },
        });
        return sendError(req, res, 423, 'ACCOUNT_LOCKED', 'Account temporarily locked');
      }

      if (req.body.totp_code !== undefined) {
        const r = verifyUserTotp(db, user, req.body.totp_code);
        if (r !== 'ok') {
          registerFailure(db, req, user, { action: 'totp.verify', details: { error_code: 'AUTH_INVALID', reason: r } });
          return sendError(req, res, 401, 'AUTH_INVALID', 'Invalid code');
        }
        appendAudit(db, { ...base, actor_id: user.id, actor_role: user.role, action: 'totp.verify', target: `user:${user.id}`, outcome: 'success', details: { stage: 'login' } });
        // Reuse the decision made at the password step; fall back to a fresh one if it is missing.
        const prior = riskRepo.findDecision(db, ch.rid, user.id);
        const decision = prior
          ? { ...prior, rules_fired: JSON.parse(prior.rules_fired) }
          : assessLogin(req, user, ch.dev);
        return finishLogin(req, res, user, ch.dev, { method: 'totp', decision });
      }

      const r = await consumeRecoveryCode(db, user.id, req.body.recovery_code);
      if (r === 'used') {
        registerFailure(db, req, user, { action: 'recovery.reuse_blocked', details: { error_code: 'RECOVERY_CODE_USED' } });
        return sendError(req, res, 400, 'RECOVERY_CODE_USED', 'This recovery code has already been used');
      }
      if (r !== 'ok') {
        registerFailure(db, req, user, { action: 'recovery.use', details: { error_code: 'AUTH_INVALID', reason: 'invalid' } });
        return sendError(req, res, 401, 'AUTH_INVALID', 'Invalid code');
      }
      appendAudit(db, { ...base, actor_id: user.id, actor_role: user.role, action: 'recovery.use', target: `user:${user.id}`, outcome: 'success', details: {} });

      // Rule R6: logging in with a recovery code is riskier, so it gets its own decision.
      const decision = assessLogin(req, user, ch.dev, { usedRecoveryCode: true });
      const plan = planLogin(decision, user);
      if (plan.type === 'deny') return denyLogin(req, res, user, decision, plan);
      return finishLogin(req, res, user, ch.dev, { method: 'recovery_code', decision });
    } catch (err) { next(err); }
  });

  // ---- POST /api/auth/step-up (fresh password + TOTP for sensitive actions) ---
  router.post('/step-up', limiter, requireAuth(db), requireCsrf(db), validate(db, stepUpSchema), async (req, res, next) => {
    try {
      let user = users.clearExpiredLock(db, users.findById(db, req.user.id));
      if (!user.totp_enabled) return sendError(req, res, 400, 'VALIDATION_FAILED', 'Enable TOTP first');
      if (user.locked_until && new Date(user.locked_until) > new Date()) {
        return sendError(req, res, 423, 'ACCOUNT_LOCKED', 'Account temporarily locked');
      }
      if (!(await verifyPassword(user.password_hash, req.body.password))) {
        registerFailure(db, req, user, { action: 'stepup.challenge', details: { error_code: 'AUTH_INVALID', reason: 'bad_password' } });
        return sendError(req, res, 401, 'AUTH_INVALID', 'Invalid credentials');
      }
      const r = verifyUserTotp(db, user, req.body.totp_code);
      if (r !== 'ok') {
        registerFailure(db, req, user, { action: 'stepup.challenge', details: { error_code: 'AUTH_INVALID', reason: r } });
        return sendError(req, res, 401, 'AUTH_INVALID', 'Invalid credentials');
      }
      const until = new Date(clock().getTime() + getConfig(db, 'stepup.fresh_minutes') * 60000).toISOString();
      sessionsRepo.setStepUp(db, req.session.id_hash, until);
      appendAudit(db, {
        actor_id: user.id, actor_role: user.role, action: 'stepup.success', target: `user:${user.id}`,
        outcome: 'success', request_id: req.id, ip_prefix: ipPrefix(req.ip), details: { step_up_until: until },
      });
      res.json({ step_up_until: until });
    } catch (err) { next(err); }
  });

  // ---- POST /api/auth/logout ---------------------------------------------
  router.post('/logout', requireAuth(db), requireCsrf(db), (req, res) => {
    revokeByToken(db, req.cookies[SESSION_COOKIE]);
    res.clearCookie(SESSION_COOKIE, { path: '/' });
    appendAudit(db, {
      actor_id: req.user.id, actor_role: req.user.role, action: 'auth.logout', target: `user:${req.user.id}`,
      outcome: 'success', request_id: req.id, ip_prefix: ipPrefix(req.ip), details: {},
    });
    res.json({ ok: true });
  });

  // ---- GET /api/auth/me ---------------------------------------------------
  router.get('/me', requireAuth(db), (req, res) => {
    const u = req.user;
    const s = req.session;
    res.json({
      user: { id: u.id, username: u.username, email: u.email, role: u.role, totp_enabled: !!u.totp_enabled },
      session: { risk_level: s.risk_level, step_up_until: s.step_up_until, created_at: s.created_at, expires_at: s.expires_at },
    });
  });

  // ---- GET /api/auth/csrf -------------------------------------------------
  // The server only stores a hash of the CSRF token, so a page that has lost it (reload, new tab)
  // asks for a new one. This replaces the previous token. The cookie is SameSite=Strict and the
  // response is not readable cross-origin, so another site cannot use this to learn the token.
  router.get('/csrf', requireAuth(db), (req, res) => {
    const token = randomToken();
    sessionsRepo.setCsrfHash(db, req.session.id_hash, sha256(token));
    res.json({ csrf_token: token });
  });

  return router;
}

module.exports = { authRouter };
