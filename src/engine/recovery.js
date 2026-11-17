const crypto = require('crypto');
const argon2 = require('argon2');
const recoveryRepo = require('../repo/recovery');

// 32 unambiguous characters (no I, O, 0, 1): 5 bits each, so 10 characters = 50 bits of entropy.
const ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const CODE_COUNT = 10;

// Codes are high-entropy random values, so a lighter argon2id setting is safe
// and keeps checking up to 10 hashes per attempt fast.
const HASH_OPTS = { type: argon2.argon2id, memoryCost: 2 ** 14, timeCost: 2, parallelism: 1 };

function generateCode() {
  const bytes = crypto.randomBytes(10);
  const chars = Array.from(bytes, (b) => ALPHABET[b & 31]); // 256 / 32 is exact, so no modulo bias
  return `${chars.slice(0, 5).join('')}-${chars.slice(5).join('')}`;
}

// Replaces the user's whole batch. Returns the plaintext codes, which are shown once and never stored.
async function createRecoveryBatch(db, userId) {
  const codes = Array.from({ length: CODE_COUNT }, generateCode);
  const hashes = await Promise.all(codes.map((c) => argon2.hash(c, HASH_OPTS)));
  recoveryRepo.replaceBatch(db, userId, crypto.randomUUID(), hashes);
  return codes;
}

// Returns 'ok' (consumed now) | 'used' (already consumed: reuse attempt) | 'invalid'.
async function consumeRecoveryCode(db, userId, code) {
  for (const row of recoveryRepo.listForUser(db, userId)) {
    let match = false;
    try { match = await argon2.verify(row.code_hash, code); } catch (_) { /* treat as no match */ }
    if (!match) continue;
    if (row.used_at) return 'used';
    // Atomic: only one concurrent request can flip used_at from NULL.
    return recoveryRepo.markUsed(db, row.id) ? 'ok' : 'used';
  }
  return 'invalid';
}

module.exports = { createRecoveryBatch, consumeRecoveryCode, generateCode, CODE_COUNT };
