const express = require('express');
const QRCode = require('qrcode');
const users = require('../repo/users');
const recoveryRepo = require('../repo/recovery');
const { appendAudit } = require('../repo/audit');
const { verifyPassword } = require('../engine/password');
const { generateSecret, encryptSecret, otpauthUri, verifyUserTotp } = require('../engine/totp');
const { createRecoveryBatch, CODE_COUNT } = require('../engine/recovery');
const { confirmSchema, disableSchema, passwordOnlySchema, validate } = require('./validation');
const { requireAuth, requireCsrf } = require('./middleware');
const { registerFailure } = require('./lockout');
const { requireStepUp } = require('./stepup');
const { ipPrefix, sendError } = require('./util');

// Everything under /api/mfa needs a valid session AND the CSRF header.
function mfaRouter(db, opts = {}) {
  const router = express.Router();
  router.use(requireAuth(db), requireCsrf(db));

  const audit = (req, action, outcome, details = {}) =>
    appendAudit(db, {
      actor_id: req.user.id, actor_role: req.user.role, action, target: `user:${req.user.id}`,
      outcome, request_id: req.id, ip_prefix: ipPrefix(req.ip), details,
    });

  // ---- POST /api/mfa/totp/enroll: generate a secret (not active until confirmed) ----
  router.post('/totp/enroll', async (req, res, next) => {
    try {
      if (req.user.totp_enabled) return sendError(req, res, 400, 'VALIDATION_FAILED', 'TOTP is already enabled');
      const secret = generateSecret();
      users.setTotpSecret(db, req.user.id, encryptSecret(secret));
      audit(req, 'totp.enroll', 'success', { stage: 'started' });
      // The secret is shown once so it can go into an authenticator app. Only the encrypted form is stored.
      const uri = otpauthUri(req.user.username, secret);
      const qr = await QRCode.toDataURL(uri, { margin: 1, width: 240, errorCorrectionLevel: 'M' });
      res.json({ secret, otpauth_uri: uri, qr_data_url: qr });
    } catch (err) { next(err); }
  });

  // ---- POST /api/mfa/totp/confirm: prove the app works, enable TOTP, issue recovery codes ----
  router.post('/totp/confirm', validate(db, confirmSchema), async (req, res, next) => {
    try {
      const u = users.findById(db, req.user.id);
      if (u.totp_enabled || !u.totp_secret_enc) {
        return sendError(req, res, 400, 'VALIDATION_FAILED', 'Start enrollment first');
      }
      const r = verifyUserTotp(db, u, req.body.code);
      if (r !== 'ok') {
        audit(req, 'totp.verify', 'failure', { stage: 'confirm', reason: r });
        return sendError(req, res, 400, 'VALIDATION_FAILED', 'Invalid code');
      }
      users.enableTotp(db, u.id);
      const codes = await createRecoveryBatch(db, u.id);
      audit(req, 'totp.enroll', 'success', { stage: 'confirmed' });
      audit(req, 'recovery.generate', 'success', { count: codes.length });
      res.json({ enabled: true, recovery_codes: codes }); // shown once, never retrievable again
    } catch (err) { next(err); }
  });

  // ---- POST /api/mfa/totp/disable: needs password AND a current code ----
  router.post('/totp/disable', validate(db, disableSchema), async (req, res, next) => {
    try {
      const u = users.findById(db, req.user.id);
      if (!u.totp_enabled) return sendError(req, res, 400, 'VALIDATION_FAILED', 'TOTP is not enabled');
      if (!(await verifyPassword(u.password_hash, req.body.password))) {
        registerFailure(db, req, u, { action: 'totp.disable', details: { error_code: 'AUTH_INVALID', reason: 'bad_password' } });
        return sendError(req, res, 401, 'AUTH_INVALID', 'Invalid credentials');
      }
      const r = verifyUserTotp(db, u, req.body.code);
      if (r !== 'ok') {
        registerFailure(db, req, u, { action: 'totp.disable', details: { error_code: 'AUTH_INVALID', reason: r } });
        return sendError(req, res, 401, 'AUTH_INVALID', 'Invalid credentials');
      }
      users.disableTotp(db, u.id);
      recoveryRepo.deleteAll(db, u.id);
      audit(req, 'totp.disable', 'success');
      res.json({ enabled: false });
    } catch (err) { next(err); }
  });

  // ---- POST /api/mfa/recovery/regenerate: new batch, old codes stop working ----
  // Sensitive: risk-scored, and needs a recent step-up unless the risk policy says it can be skipped.
  router.post('/recovery/regenerate', requireStepUp(db, opts), validate(db, passwordOnlySchema), async (req, res, next) => {
    try {
      const u = users.findById(db, req.user.id);
      if (!u.totp_enabled) return sendError(req, res, 400, 'VALIDATION_FAILED', 'Enable TOTP first');
      if (!(await verifyPassword(u.password_hash, req.body.password))) {
        registerFailure(db, req, u, { action: 'recovery.generate', details: { error_code: 'AUTH_INVALID', reason: 'bad_password' } });
        return sendError(req, res, 401, 'AUTH_INVALID', 'Invalid credentials');
      }
      const codes = await createRecoveryBatch(db, u.id);
      audit(req, 'recovery.generate', 'success', { count: codes.length, regenerated: true });
      res.json({ recovery_codes: codes });
    } catch (err) { next(err); }
  });

  // ---- GET /api/mfa/recovery/status: counts only, never the codes ----
  router.get('/recovery/status', (req, res) => {
    const c = recoveryRepo.counts(db, req.user.id);
    res.json({ total: c.total, remaining: c.remaining, batch_size: CODE_COUNT });
  });

  return router;
}

module.exports = { mfaRouter };
