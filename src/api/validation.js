const { z } = require('zod');
const { appendAudit } = require('../repo/audit');
const { ipPrefix, sendError } = require('./util');

// .strict() rejects unknown fields, so a client cannot smuggle in { role: "admin" }.
const registerSchema = z.object({
  username: z.string().trim().toLowerCase().regex(/^[a-z0-9_.-]{3,32}$/),
  email: z.string().trim().toLowerCase().email().max(254),
  password: z.string().min(12).max(128),
}).strict();

const loginSchema = z.object({
  username: z.string().trim().toLowerCase().min(1).max(32),
  password: z.string().min(1).max(128),
}).strict();

const totpCode = z.string().trim().regex(/^\d{6}$/);
const recoveryCode = z.string().trim().toUpperCase().regex(/^[A-HJ-NP-Z2-9]{5}-[A-HJ-NP-Z2-9]{5}$/);

// Second login step: the challenge plus exactly one of a TOTP code or a recovery code.
const verifySchema = z.object({
  challenge: z.string().min(1).max(512),
  totp_code: totpCode.optional(),
  recovery_code: recoveryCode.optional(),
}).strict().refine((b) => (b.totp_code === undefined) !== (b.recovery_code === undefined));

const stepUpSchema = z.object({ password: z.string().min(1).max(128), totp_code: totpCode }).strict();
const confirmSchema = z.object({ code: totpCode }).strict();
const disableSchema = z.object({ password: z.string().min(1).max(128), code: totpCode }).strict();
const passwordOnlySchema = z.object({ password: z.string().min(1).max(128) }).strict();

// Server-side validation middleware. Logs only the names of failing fields, never values.
function validate(db, schema) {
  return (req, res, next) => {
    const result = schema.safeParse(req.body);
    if (!result.success) {
      const fields = [...new Set(result.error.issues.map((i) => i.path.join('.') || '(body)'))];
      appendAudit(db, {
        action: 'input.rejected', outcome: 'blocked', request_id: req.id,
        ip_prefix: ipPrefix(req.ip), details: { error_code: 'VALIDATION_FAILED', route: req.path, fields },
      });
      return sendError(req, res, 400, 'VALIDATION_FAILED', 'Invalid input');
    }
    req.body = result.data;
    next();
  };
}

module.exports = {
  registerSchema, loginSchema, verifySchema, stepUpSchema, confirmSchema, disableSchema, passwordOnlySchema, validate,
};
