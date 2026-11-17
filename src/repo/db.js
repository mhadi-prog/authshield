const fs = require('fs');
const path = require('path');
const Database = require('better-sqlite3');
const { DEFAULT_CONFIG } = require('../config/defaults');

function seedConfig(db) {
  const insert = db.prepare(
    'INSERT OR IGNORE INTO config (key, value, version, updated_by, updated_at) VALUES (?, ?, 1, NULL, ?)'
  );
  const now = new Date().toISOString();
  const tx = db.transaction(() => {
    for (const [key, value] of Object.entries(DEFAULT_CONFIG)) {
      insert.run(key, JSON.stringify(value), now);
    }
  });
  tx();
}

// Opens (and initialises) the SQLite database. Pass ':memory:' in tests.
function openDb(dbPath = process.env.DB_PATH || './data/authshield.db') {
  if (dbPath !== ':memory:') {
    fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
  }
  const db = new Database(dbPath);
  db.pragma('journal_mode = WAL');
  db.pragma('foreign_keys = ON');
  db.exec(fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8'));
  seedConfig(db);
  return db;
}

module.exports = { openDb };
