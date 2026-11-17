const crypto = require('crypto');
const { getKey } = require('./totp');

// A signed, short-lived token that proves "password was correct, second factor pending".
// It is not a session: it grants nothing except the right to submit a code to /login/verify.
const TTL_MS = 5 * 60 * 1000;

function signingKey() {
  return crypto.createHmac('sha256', getKey()).update('authshield-challenge-v1').digest();
}

const sign = (body) => crypto.createHmac('sha256', signingKey()).update(body).digest('base64url');

// rid = id of the risk decision made at the password step, so the session can inherit it.
function issueChallenge({ uid, dev, rid }, ttlMs = TTL_MS) {
  const body = Buffer.from(JSON.stringify({ uid, dev, rid, exp: Date.now() + ttlMs })).toString('base64url');
  return `${body}.${sign(body)}`;
}

// Returns { uid, dev } for a valid, unexpired challenge, otherwise null.
function verifyChallenge(token) {
  if (typeof token !== 'string') return null;
  const [body, sig, extra] = token.split('.');
  if (!body || !sig || extra !== undefined) return null;
  const expected = Buffer.from(sign(body));
  const given = Buffer.from(sig);
  if (expected.length !== given.length || !crypto.timingSafeEqual(expected, given)) return null;
  try {
    const p = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (typeof p.uid !== 'string' || typeof p.dev !== 'string' || !(p.exp > Date.now())) return null;
    return { uid: p.uid, dev: p.dev, rid: typeof p.rid === 'string' ? p.rid : undefined };
  } catch (_) {
    return null;
  }
}

module.exports = { issueChallenge, verifyChallenge };
