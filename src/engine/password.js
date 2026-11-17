const argon2 = require('argon2');

const OPTS = { type: argon2.argon2id };

const hashPassword = (plain) => argon2.hash(plain, OPTS);

async function verifyPassword(hash, plain) {
  try {
    return await argon2.verify(hash, plain);
  } catch (_) {
    return false;
  }
}

// Verifying against a throwaway hash makes "unknown user" take as long as
// "wrong password", so response time does not reveal which usernames exist.
let dummyHashPromise;
async function dummyVerify(plain) {
  if (!dummyHashPromise) dummyHashPromise = argon2.hash('authshield-dummy-password', OPTS);
  await verifyPassword(await dummyHashPromise, plain);
}

module.exports = { hashPassword, verifyPassword, dummyVerify };
