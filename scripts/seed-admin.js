// Creates the first admin account. Run once: npm run seed
// Reads ADMIN_USERNAME, ADMIN_EMAIL, ADMIN_PASSWORD from .env
require('dotenv').config();
const crypto = require('crypto');
const argon2 = require('argon2');
const { openDb } = require('../src/repo/db');
const { appendAudit } = require('../src/repo/audit');

async function main() {
  const username = (process.env.ADMIN_USERNAME || '').toLowerCase();
  const email = (process.env.ADMIN_EMAIL || '').toLowerCase();
  const password = process.env.ADMIN_PASSWORD || '';

  if (!/^[a-z0-9_.-]{3,32}$/.test(username)) throw new Error('ADMIN_USERNAME must be 3-32 chars [a-z0-9_.-]');
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) throw new Error('ADMIN_EMAIL is not a valid email');
  if (password.length < 12 || password.length > 128) throw new Error('ADMIN_PASSWORD must be 12-128 chars');

  const db = openDb();
  const existing = db.prepare("SELECT id FROM users WHERE role = 'admin' LIMIT 1").get();
  if (existing) {
    console.log('An admin already exists. Nothing to do.');
    return;
  }

  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  const password_hash = await argon2.hash(password, { type: argon2.argon2id });

  db.prepare(
    `INSERT INTO users (id, username, email, password_hash, role, created_at, updated_at)
     VALUES (?, ?, ?, ?, 'admin', ?, ?)`
  ).run(id, username, email, password_hash, now, now);

  appendAudit(db, {
    actor_id: id, actor_role: 'admin', action: 'auth.register', target: `user:${id}`,
    outcome: 'success', details: { via: 'seed-script', role: 'admin' },
  });
  console.log(`Admin "${username}" created.`);
}

main().catch((e) => { console.error(e.message); process.exit(1); });
