// Read access to the runtime configuration stored in the `config` table.
function getConfig(db, key) {
  const row = db.prepare('SELECT value FROM config WHERE key = ?').get(key);
  if (!row) throw new Error(`Missing config key: ${key}`);
  return JSON.parse(row.value);
}

// Highest version across all config rows. Stored with each risk decision later.
function getConfigVersion(db) {
  return db.prepare('SELECT COALESCE(MAX(version), 1) AS v FROM config').get().v;
}

module.exports = { getConfig, getConfigVersion };
