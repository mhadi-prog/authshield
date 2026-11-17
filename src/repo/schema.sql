-- AuthShield schema v1.0
-- IDs are server-generated UUIDv4 (TEXT). Timestamps are ISO-8601 UTC (TEXT).

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
  id                TEXT PRIMARY KEY,
  username          TEXT NOT NULL UNIQUE,
  email             TEXT NOT NULL UNIQUE,
  password_hash     TEXT NOT NULL,
  role              TEXT NOT NULL CHECK (role IN ('admin','operator','viewer')),
  totp_secret_enc   TEXT,
  totp_enabled      INTEGER NOT NULL DEFAULT 0 CHECK (totp_enabled IN (0,1)),
  totp_last_step    INTEGER,
  failed_attempts   INTEGER NOT NULL DEFAULT 0,
  locked_until      TEXT,
  created_at        TEXT NOT NULL,
  updated_at        TEXT NOT NULL,
  last_login_at     TEXT
);

CREATE TABLE IF NOT EXISTS devices (
  id                TEXT PRIMARY KEY,
  user_id           TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  fingerprint_hash  TEXT NOT NULL,
  label             TEXT,
  ip_prefix         TEXT,
  trusted           INTEGER NOT NULL DEFAULT 0 CHECK (trusted IN (0,1)),
  first_seen_at     TEXT NOT NULL,
  last_seen_at      TEXT NOT NULL,
  UNIQUE (user_id, fingerprint_hash)
);

CREATE TABLE IF NOT EXISTS sessions (
  id_hash           TEXT PRIMARY KEY,
  user_id           TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id         TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  created_at        TEXT NOT NULL,
  expires_at        TEXT NOT NULL,
  last_seen_at      TEXT NOT NULL,
  ip_prefix         TEXT,
  risk_level        TEXT NOT NULL CHECK (risk_level IN ('low','medium','high','critical')),
  step_up_until     TEXT,
  csrf_token_hash   TEXT NOT NULL,
  revoked_at        TEXT
);

CREATE TABLE IF NOT EXISTS recovery_codes (
  id                TEXT PRIMARY KEY,
  user_id           TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  batch_id          TEXT NOT NULL,
  code_hash         TEXT NOT NULL,
  used_at           TEXT,
  created_at        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS risk_decisions (
  id                TEXT PRIMARY KEY,
  user_id           TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  session_id_hash   TEXT,
  device_id         TEXT,
  context           TEXT NOT NULL CHECK (context IN ('login','sensitive_action')),
  score             INTEGER NOT NULL CHECK (score BETWEEN 0 AND 100),
  level             TEXT NOT NULL CHECK (level IN ('low','medium','high','critical')),
  action            TEXT NOT NULL CHECK (action IN ('allow','require_totp','step_up','deny')),
  rules_fired       TEXT NOT NULL,   -- JSON array
  thresholds        TEXT NOT NULL,   -- JSON snapshot
  config_version    INTEGER NOT NULL,
  engine_version    TEXT NOT NULL,
  reason            TEXT NOT NULL,
  created_at        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  ts                TEXT NOT NULL,
  actor_id          TEXT,
  actor_role        TEXT,
  action            TEXT NOT NULL,
  target            TEXT,
  outcome           TEXT NOT NULL CHECK (outcome IN ('success','failure','denied','blocked')),
  ip_prefix         TEXT,
  request_id        TEXT NOT NULL,
  details           TEXT NOT NULL,   -- JSON, redacted
  prev_hash         TEXT NOT NULL,
  hash              TEXT NOT NULL
);

-- Append-only enforcement
CREATE TRIGGER IF NOT EXISTS audit_no_update
BEFORE UPDATE ON audit_events
BEGIN
  SELECT RAISE(ABORT, 'audit_events is append-only');
END;

CREATE TRIGGER IF NOT EXISTS audit_no_delete
BEFORE DELETE ON audit_events
BEGIN
  SELECT RAISE(ABORT, 'audit_events is append-only');
END;

CREATE TABLE IF NOT EXISTS config (
  key               TEXT PRIMARY KEY,
  value             TEXT NOT NULL,   -- JSON
  version           INTEGER NOT NULL DEFAULT 1,
  updated_by        TEXT REFERENCES users(id),
  updated_at        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_devices_user      ON devices(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_user     ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_recovery_user     ON recovery_codes(user_id, batch_id);
CREATE INDEX IF NOT EXISTS idx_risk_user_time    ON risk_decisions(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_actor_time  ON audit_events(actor_id, ts);
CREATE INDEX IF NOT EXISTS idx_audit_action      ON audit_events(action);
CREATE INDEX IF NOT EXISTS idx_audit_ip_time     ON audit_events(ip_prefix, ts);
