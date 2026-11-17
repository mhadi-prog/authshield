const crypto = require('crypto');
const { authenticator } = require('otplib');
const { advanceTotpStep } = require('../repo/users');

authenticator.options = { digits: 6, step: 30, window: 1 }; // accepts the previous, current and next 30 s step

// 32-byte key from TOTP_ENC_KEY (64 hex chars). Fails loudly if missing or malformed.
function getKey() {
  const hex = process.env.TOTP_ENC_KEY || '';
  if (!/^[0-9a-fA-F]{64}$/.test(hex)) {
    throw new Error('TOTP_ENC_KEY must be 64 hex characters (see .env.example)');
  }
  return Buffer.from(hex, 'hex');
}

// AES-256-GCM. Stored as "v1:<iv>:<tag>:<ciphertext>" (base64url parts).
function encryptSecret(plain) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', getKey(), iv);
  const ct = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
  return ['v1', iv, cipher.getAuthTag(), ct]
    .map((p) => (typeof p === 'string' ? p : p.toString('base64url')))
    .join(':');
}

function decryptSecret(stored) {
  const parts = String(stored).split(':');
  if (parts.length !== 4 || parts[0] !== 'v1') throw new Error('Unsupported secret format');
  const [, iv, tag, ct] = parts.map((p, i) => (i === 0 ? p : Buffer.from(p, 'base64url')));
  const decipher = crypto.createDecipheriv('aes-256-gcm', getKey(), iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
}

const generateSecret = () => authenticator.generateSecret();
const otpauthUri = (username, secret) => authenticator.keyuri(username, 'AuthShield', secret);

// Returns the absolute 30-second step the code belongs to, or null if invalid.
function matchStep(secret, code) {
  const delta = authenticator.checkDelta(code, secret);
  if (delta === null || delta === undefined) return null;
  return Math.floor(Date.now() / 1000 / 30) + delta;
}

// Verifies a user's TOTP code with replay protection:
// a step that was already accepted (or an older one) is never accepted again.
// Returns 'ok' | 'invalid' | 'replay'.
function verifyUserTotp(db, user, code) {
  if (!user.totp_secret_enc) return 'invalid';
  let step;
  try {
    step = matchStep(decryptSecret(user.totp_secret_enc), code);
  } catch (_) {
    return 'invalid';
  }
  if (step === null) return 'invalid';
  return advanceTotpStep(db, user.id, step) ? 'ok' : 'replay';
}

module.exports = { getKey, encryptSecret, decryptSecret, generateSecret, otpauthUri, matchStep, verifyUserTotp };
