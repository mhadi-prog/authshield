const crypto = require('crypto');

const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

// 256-bit random token, URL-safe. Only its SHA-256 is ever stored.
const randomToken = () => crypto.randomBytes(32).toString('base64url');

function safeEqualHex(a, b) {
  const x = Buffer.from(a || '', 'hex');
  const y = Buffer.from(b || '', 'hex');
  return x.length === y.length && x.length > 0 && crypto.timingSafeEqual(x, y);
}

module.exports = { sha256, randomToken, safeEqualHex };
