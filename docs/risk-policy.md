# AuthShield: Risk Policy (engine v1.0.0)

Companion to `schemas.md`. Describes what the risk engine decides, and what each decision makes the system do.
Every statement here is backed by a test in `tests/risk.test.js`, `tests/admin.test.js` or `tests/mfa.test.js`.

## 1. Where the logic lives

| Layer | File | Job |
|---|---|---|
| Engine (pure) | `src/engine/risk.js` | signals + config in, decision out. No database, no clock. |
| Engine | `src/engine/assess.js` | collects signals from the database, calls `evaluate`, stores the decision |
| Engine | `src/engine/policy.js` | turns a decision into an action for the login flow |
| API | `src/api/auth.routes.js`, `stepup.js` | enforce the plan. They never compute a score. |

The frontend never scores or decides anything.

## 2. Signals and weights (defaults, editable by an admin)

| Rule | Fires when | Weight |
|---|---|---|
| R1_NEW_DEVICE | device fingerprint never seen for this user | +30 |
| R2_NEW_IP_RANGE | IP prefix (/24 or /48) not seen in the last 30 days | +15 |
| R3_RECENT_FAILURES | 3 or more failed attempts on this account in 15 minutes | +25 |
| R4_UNUSUAL_HOUR | outside 06:00-23:00, server local time | +10 |
| R5_RAPID_RETRY | more than 5 attempts in 1 minute from the same network | +20 |
| R6_RECOVERY_CODE_USED | login completed with a recovery code | +20 |
| R7_SENSITIVE_ACTION | a sensitive action is requested | +30 |
| R8_TRUSTED_DEVICE | device previously verified with TOTP | -20 |

Score = sum of fired weights, clamped to 0-100. A weight of 0 switches a rule off.

Design choices to be ready to defend:
- **No baseline, no anomaly.** A user's first login (no earlier session) skips R1 and R2. Without history, "new device" would punish every new account.
- **Full IPs are never stored.** Only the /24 (IPv4) or /48 (IPv6) prefix.
- **A device is trusted only after the user passes TOTP on it** (never after a recovery code).

## 3. Score to level to action

| Score | Level | Action |
|---|---|---|
| 0-29 | low | allow |
| 30-59 | medium | require_totp |
| 60-84 | high | step_up |
| 85-100 | critical | deny |

Thresholds are also admin-editable. They must stay strictly increasing (medium < high < critical).

## 4. What an action means at login

| Action | User has TOTP | User has no TOTP |
|---|---|---|
| allow | TOTP challenge (the user's own choice) | session issued |
| require_totp | TOTP challenge | session issued, response flagged `enroll_totp_recommended` |
| step_up | TOTP challenge; session starts with a fresh step-up | **blocked** (403), nothing can satisfy the step-up |
| deny | blocked, **account locked** for `auth.lockout_minutes` | same |

- The score is **not revealed** before the second factor is passed (the challenge response has no `risk` field).
- Scoring happens **after** the password is verified, so an attacker must already know the password to trigger a lock.
- A recovery-code login gets a **second decision** (adds R6), which can also deny.

## 5. Sensitive actions and step-up

`requireStepUp` scores the request with context `sensitive_action` (R7 always fires):

- `allow` (for example a trusted device: 30 - 20 = 10): proceed.
- `require_totp` / `step_up`: proceed only if the session has a fresh step-up (`stepup.fresh_minutes`, default 5), otherwise `401 STEPUP_REQUIRED`.
- `deny`: `403`.
- User without TOTP: `403`.

`POST /api/auth/step-up` takes the password plus a current TOTP code. A TOTP code can never be used twice, so the step-up needs a newer code than the one used at login.

Currently gated: `POST /api/mfa/recovery/regenerate`. `POST /api/mfa/totp/disable` already requires password + TOTP code itself.

## 6. Every decision is stored and explainable

Table `risk_decisions` stores: score, level, action, `rules_fired` (rule, weight, evidence), the `thresholds` snapshot, `config_version`, `engine_version`, and a plain-English `reason`, for example:

> Score 55 (medium): new device, new IP range and unusual hour. TOTP required.

The audit log gets a matching `risk.decision` event (rule IDs and numbers only).

## 7. Changing a rule is traceable

`PUT /api/admin/config/:key` (admin only, CSRF required) validates the value, bumps the global `config_version`, and writes a `config.update` audit event containing the **old and new** value. Each stored decision carries the `config_version` it was made under, so any decision can be traced to the exact configuration that produced it.

Demo script: log in twice from a new browser (score 30), change `R1_NEW_DEVICE` to 40 as admin, log in again (score 40, `config_version` 2), then show the `config.update` audit event.

## 8. Known limitations (state these in the report)

- Signals come only from data the server sees (device cookie + user agent, IP prefix, timing). The device fingerprint is a cookie and can be cleared or copied; it is a risk signal, not proof of identity.
- R4 uses server local time, not the user's time zone.
- `ratelimit.login_per_ip_per_min` is read at server start, so a change applies after a restart.
- A user with no TOTP is only nudged at medium risk. Adaptive security is strongest for users who have enrolled TOTP.
- Admin configuration changes are not themselves behind step-up yet.
