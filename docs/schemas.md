# AuthShield schemas and fixed values

Generated from the live database definition (`src/repo/schema.sql`) and defaults (`src/config/defaults.js`). Written to match the code exactly at the time of delivery; if the schema changes, update this file.

## Tables

### audit_events

| Column | Type | Required | Default | Key |
|---|---|---|---|---|
| id | INTEGER | yes |  | primary |
| ts | TEXT | yes |  |  |
| actor_id | TEXT | no |  |  |
| actor_role | TEXT | no |  |  |
| action | TEXT | yes |  |  |
| target | TEXT | no |  |  |
| outcome | TEXT | yes |  |  |
| ip_prefix | TEXT | no |  |  |
| request_id | TEXT | yes |  |  |
| details | TEXT | yes |  |  |
| prev_hash | TEXT | yes |  |  |
| hash | TEXT | yes |  |  |

### config

| Column | Type | Required | Default | Key |
|---|---|---|---|---|
| key | TEXT | yes |  | primary |
| value | TEXT | yes |  |  |
| version | INTEGER | yes | 1 |  |
| updated_by | TEXT | no |  |  |
| updated_at | TEXT | yes |  |  |

Foreign keys: updated_by -> users.id

### devices

| Column | Type | Required | Default | Key |
|---|---|---|---|---|
| id | TEXT | yes |  | primary |
| user_id | TEXT | yes |  |  |
| fingerprint_hash | TEXT | yes |  |  |
| label | TEXT | no |  |  |
| ip_prefix | TEXT | no |  |  |
| trusted | INTEGER | yes | 0 |  |
| first_seen_at | TEXT | yes |  |  |
| last_seen_at | TEXT | yes |  |  |

Foreign keys: user_id -> users.id

### recovery_codes

| Column | Type | Required | Default | Key |
|---|---|---|---|---|
| id | TEXT | yes |  | primary |
| user_id | TEXT | yes |  |  |
| batch_id | TEXT | yes |  |  |
| code_hash | TEXT | yes |  |  |
| used_at | TEXT | no |  |  |
| created_at | TEXT | yes |  |  |

Foreign keys: user_id -> users.id

### risk_decisions

| Column | Type | Required | Default | Key |
|---|---|---|---|---|
| id | TEXT | yes |  | primary |
| user_id | TEXT | yes |  |  |
| session_id_hash | TEXT | no |  |  |
| device_id | TEXT | no |  |  |
| context | TEXT | yes |  |  |
| score | INTEGER | yes |  |  |
| level | TEXT | yes |  |  |
| action | TEXT | yes |  |  |
| rules_fired | TEXT | yes |  |  |
| thresholds | TEXT | yes |  |  |
| config_version | INTEGER | yes |  |  |
| engine_version | TEXT | yes |  |  |
| reason | TEXT | yes |  |  |
| created_at | TEXT | yes |  |  |

Foreign keys: user_id -> users.id

### sessions

| Column | Type | Required | Default | Key |
|---|---|---|---|---|
| id_hash | TEXT | yes |  | primary |
| user_id | TEXT | yes |  |  |
| device_id | TEXT | yes |  |  |
| created_at | TEXT | yes |  |  |
| expires_at | TEXT | yes |  |  |
| last_seen_at | TEXT | yes |  |  |
| ip_prefix | TEXT | no |  |  |
| risk_level | TEXT | yes |  |  |
| step_up_until | TEXT | no |  |  |
| csrf_token_hash | TEXT | yes |  |  |
| revoked_at | TEXT | no |  |  |

Foreign keys: device_id -> devices.id, user_id -> users.id

### users

| Column | Type | Required | Default | Key |
|---|---|---|---|---|
| id | TEXT | yes |  | primary |
| username | TEXT | yes |  |  |
| email | TEXT | yes |  |  |
| password_hash | TEXT | yes |  |  |
| role | TEXT | yes |  |  |
| totp_secret_enc | TEXT | no |  |  |
| totp_enabled | INTEGER | yes | 0 |  |
| totp_last_step | INTEGER | no |  |  |
| failed_attempts | INTEGER | yes | 0 |  |
| locked_until | TEXT | no |  |  |
| created_at | TEXT | yes |  |  |
| updated_at | TEXT | yes |  |  |
| last_login_at | TEXT | no |  |  |

## Indexes

- idx_audit_action on audit_events
- idx_audit_actor_time on audit_events
- idx_audit_ip_time on audit_events
- idx_devices_user on devices
- idx_recovery_user on recovery_codes
- idx_risk_user_time on risk_decisions
- idx_sessions_user on sessions

## Triggers (audit log is append-only)

- audit_no_delete on audit_events
- audit_no_update on audit_events

## Roles

| Role | Can do |
|---|---|
| admin | everything an operator can, plus rules, simulator, users, audit log and report export |
| operator | own account, devices, sessions, full decision evidence for own sign-ins |
| viewer | own account; decision summaries only, no rule details |

New accounts are operators. A role is never accepted from the client at registration.

## Default configuration (stored in the config table, versioned)

| Key | Default |
|---|---|
| risk.weights | `{"R1_NEW_DEVICE":30,"R2_NEW_IP_RANGE":15,"R3_RECENT_FAILURES":25,"R4_UNUSUAL_HOUR":10,"R5_RAPID_RETRY":20,"R6_RECOVERY_CODE_USED":20,"R7_SENSITIVE_ACTION":30,"R8_TRUSTED_DEVICE":-20}` |
| risk.threshold.medium | `30` |
| risk.threshold.high | `60` |
| risk.threshold.critical | `85` |
| auth.max_failed_attempts | `5` |
| auth.lockout_minutes | `15` |
| session.idle_minutes | `15` |
| session.absolute_hours | `8` |
| stepup.fresh_minutes | `5` |
| ratelimit.login_per_ip_per_min | `10` |

## Risk levels

| Score | Level | Action |
|---|---|---|
| below medium threshold | low | allow |
| medium to below high | medium | require TOTP |
| high to below critical | high | step-up |
| critical and above | critical | deny |

## Audit event format

Fields: id, ts, actor_id, actor_role, action, target, outcome (success, failure, denied, blocked), ip_prefix (network prefix only), request_id, details (redacted JSON), prev_hash, hash. Each hash covers the event and the previous hash.
