# AuthShield test plan

## Objectives
Show that the seven functional requirements (FR-1 to FR-7) work, that the system resists the six mandatory attack cases (T1 to T6) and the final test case (T-final), and that the risk engine's coverage, false positives, false negatives and decision latency are measured.

## Scope
In scope: registration, password hashing, TOTP, recovery codes, device and session view, risk scoring, step-up, audit log, administration, history and export.
Out of scope: production hosting, load testing beyond the rate-limit check, native clients, email delivery.

## Approach
| Level | What | Tools |
|---|---|---|
| Unit | Risk rules, thresholds, scoring, report building, password and TOTP helpers | jest |
| API integration | Every endpoint with valid, invalid, unauthenticated and wrong-role requests | jest, supertest, in-memory database |
| Security cases | T1 to T6 and T-final, run end to end with recorded input, expected and actual results | `npm run demo-attacks` |
| Evaluation | 30 labelled synthetic scenarios: coverage, false positives and negatives, latency over 20,000 runs | `npm run evaluate` |
| Interface | Scripted browser run (Chromium) of registration, sign-in, TOTP, history, admin; manual run during the demo | Playwright, manual |

## Test data
Synthetic only: `fixtures/scenarios.json`, made-up users, `example.com` emails. No real credentials or personal data.

## Environment
Node.js 22 and 24, macOS and Linux, SQLite (in-memory for tests, file for the demo). Fixed encryption key and fixed clock in tests for repeatability.

## Entry and exit criteria
Entry: the application starts and `npm install` succeeds.
Exit: at least 80% of automated tests pass (target: all), every mandatory case has a recorded result, and no unresolved critical authorization, injection, secret-exposure or file-handling defect is known.

## Traceability
`docs/test-cases.json` maps every requirement and case to its tests. `npm run evidence` runs the suite and writes `docs/TEST-RESULTS.md`, and fails if any referenced test is missing.

## Roles
A: authentication and API tests. B: risk and evaluation tests. C: interface and integration tests. D: security cases, evidence and QA.

## Results
See `docs/TEST-RESULTS.md`, `docs/attack-demo-results.md` and `docs/evaluation-results.md`.