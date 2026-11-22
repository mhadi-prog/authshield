# Evaluation results

Generated 2026-11-14T09:32:16.674Z by `npm run evaluate` (engine 1.0.0, default configuration). Raw numbers: `docs/evaluation-results.json`. Scenarios: `fixtures/scenarios.json`.

**Read this first.** The scenarios are synthetic and labelled by the author from the written policy, not taken from real traffic. The numbers therefore show how the rules behave on a designed test set, and where the design is weak. They do not predict real-world accuracy.

## Detection quality

Positive means adverse. A scenario counts as flagged when the level is medium or higher.

| Measure | Value |
|---|---|
| Scenarios | 30 (16 adverse, 14 benign) |
| Detection rate (true positives) | 13/16 = 81.3% |
| False negatives | 3/16 = 18.8% |
| False positives | 4/14 = 28.6% |
| Precision | 76.5% |
| Accuracy | 76.7% |
| Adverse scenarios blocked outright | 2 |

### Misses and false alarms

| ID | Kind | Scenario | Score | Level | Why |
|---|---|---|---|---|---|
| B11 | False positive | Legitimate user on a new phone, usual network | 30 | medium | expected friction: new device is a real signal |
| B12 | False positive | Legitimate user on a new phone while travelling (new network, 03:00) | 55 | medium | expected false positive |
| B13 | False positive | Legitimate user back from holiday, new laptop, new network | 45 | medium | expected false positive |
| B14 | False positive | Sensitive action from known but untrusted device | 30 | medium | expected step-up by design |
| A14 | False negative | Subtle: only a recovery code, known device, usual hours | 20 | low | expected false negative: 20 is below the medium threshold of 30 |
| A15 | False negative | Subtle: only rapid retries from a known device | 20 | low | expected false negative: 20 is below 30 |
| A16 | False negative | Subtle: only a new network at night on a trusted device | 5 | low | expected false negative: 15+10-20 = 5 |

## Coverage

- Rules exercised by at least one scenario: 8/8 (100%)
- Levels reached: critical, high, low, medium
- Threshold boundaries (scores 29/30, 59/60, 84/85): all map to the right level

## Decision latency

Scoring only (`evaluate`, 20000 runs after warm-up): p50 1.3 µs, p95 2.12 µs, p99 3.64 µs, max 4213.95 µs.

Whole sign-in over HTTP including argon2id password check and database writes (30 runs, in-memory database, this machine): p50 129.3 ms, p95 148.4 ms, max 150.7 ms. The password hash dominates; the risk decision is a rounding error.

## Every scenario

| ID | Label | Scenario | Score | Level | Outcome | Rules fired |
|---|---|---|---|---|---|---|
| B01 | benign | Usual laptop, usual network, afternoon | 0 | low | allow | R8_TRUSTED_DEVICE |
| B02 | benign | Usual laptop, evening (22:00, inside usual hours) | 0 | low | allow | R8_TRUSTED_DEVICE |
| B03 | benign | Usual device, one typo before success | 0 | low | allow | R8_TRUSTED_DEVICE |
| B04 | benign | Usual device, two typos before success | 0 | low | allow | R8_TRUSTED_DEVICE |
| B05 | benign | Brand-new account, first ever sign-in (no history) | 0 | low | allow | - |
| B06 | benign | Usual device on a new home network (new /24) | 0 | low | allow | R2_NEW_IP_RANGE, R8_TRUSTED_DEVICE |
| B07 | benign | Known but not yet trusted device, usual network | 0 | low | allow | - |
| B08 | benign | Trusted device, late-night shift (01:00) | 0 | low | allow | R4_UNUSUAL_HOUR, R8_TRUSTED_DEVICE |
| B09 | benign | Trusted device, user changing recovery codes (sensitive action) | 10 | low | allow | R7_SENSITIVE_ACTION, R8_TRUSTED_DEVICE |
| B10 | benign | Usual device, 5 quick attempts from office NAT (not more than 5) | 0 | low | allow | R8_TRUSTED_DEVICE |
| B11 | benign | Legitimate user on a new phone, usual network | 30 | medium | require_totp | R1_NEW_DEVICE |
| B12 | benign | Legitimate user on a new phone while travelling (new network, 03:00) | 55 | medium | require_totp | R1_NEW_DEVICE, R2_NEW_IP_RANGE, R4_UNUSUAL_HOUR |
| B13 | benign | Legitimate user back from holiday, new laptop, new network | 45 | medium | require_totp | R1_NEW_DEVICE, R2_NEW_IP_RANGE |
| B14 | benign | Sensitive action from known but untrusted device | 30 | medium | require_totp | R7_SENSITIVE_ACTION |
| A01 | adverse | Credential stuffing: new device, new network, many failures | 90 | critical | deny | R1_NEW_DEVICE, R2_NEW_IP_RANGE, R3_RECENT_FAILURES, R5_RAPID_RETRY |
| A02 | adverse | Stolen password used from a new device | 30 | medium | require_totp | R1_NEW_DEVICE |
| A03 | adverse | Stolen password, new device and network at 03:00 | 55 | medium | require_totp | R1_NEW_DEVICE, R2_NEW_IP_RANGE, R4_UNUSUAL_HOUR |
| A04 | adverse | Brute force on a known device: 8 failures, rapid retries | 45 | medium | require_totp | R3_RECENT_FAILURES, R5_RAPID_RETRY |
| A05 | adverse | Brute force from new network, known device | 60 | high | step_up | R2_NEW_IP_RANGE, R3_RECENT_FAILURES, R5_RAPID_RETRY |
| A06 | adverse | Attacker with a recovery code from a new device | 50 | medium | require_totp | R1_NEW_DEVICE, R6_RECOVERY_CODE_USED |
| A07 | adverse | Session hijack attempts a sensitive action from a new device | 60 | high | step_up | R1_NEW_DEVICE, R7_SENSITIVE_ACTION |
| A08 | adverse | Sensitive action at 02:00 from a new network | 55 | medium | require_totp | R2_NEW_IP_RANGE, R4_UNUSUAL_HOUR, R7_SENSITIVE_ACTION |
| A09 | adverse | Recovery code used from a new network at night | 45 | medium | require_totp | R2_NEW_IP_RANGE, R4_UNUSUAL_HOUR, R6_RECOVERY_CODE_USED |
| A10 | adverse | Slow credential guessing: 3 failures from a new device | 55 | medium | require_totp | R1_NEW_DEVICE, R3_RECENT_FAILURES |
| A11 | adverse | Account takeover: everything unusual at once | 100 | critical | deny | R1_NEW_DEVICE, R2_NEW_IP_RANGE, R3_RECENT_FAILURES, R4_UNUSUAL_HOUR, R5_RAPID_RETRY, R6_RECOVERY_CODE_USED, R7_SENSITIVE_ACTION |
| A12 | adverse | Attacker at 05:30 on a new device only | 40 | medium | require_totp | R1_NEW_DEVICE, R4_UNUSUAL_HOUR |
| A13 | adverse | Failure burst on a trusted device (device was stolen, password guessed) | 40 | medium | require_totp | R2_NEW_IP_RANGE, R3_RECENT_FAILURES, R5_RAPID_RETRY, R8_TRUSTED_DEVICE |
| A14 | adverse | Subtle: only a recovery code, known device, usual hours | 20 | low | allow | R6_RECOVERY_CODE_USED |
| A15 | adverse | Subtle: only rapid retries from a known device | 20 | low | allow | R5_RAPID_RETRY |
| A16 | adverse | Subtle: only a new network at night on a trusted device | 5 | low | allow | R2_NEW_IP_RANGE, R4_UNUSUAL_HOUR, R8_TRUSTED_DEVICE |
