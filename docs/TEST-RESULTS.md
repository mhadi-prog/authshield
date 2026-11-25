# Test results and evidence map

Generated 2026-11-14T11:04:01.192Z by `npm run evidence`. Every status below comes from a real run of the automated suite; nothing is typed by hand.

## Summary

- Automated tests: **207/207 passed (100.0%)** in 10 suites. Acceptance threshold: 80%.
- Cases below: 19/19 fully passing.
- Evaluation: detection 81.3%, false negatives 3, false positives 4, rule coverage 100%, scoring p95 2.12 µs (see `docs/evaluation-results.md`).
- Mandatory cases T1-T6 and T-final with the **actual result** recorded: see `docs/attack-demo-results.md` (regenerate with `npm run demo-attacks`).
- Unresolved critical defects (authorization, injection, secret exposure, unsafe file handling): none known. Case SEC-1 lists the tests that guard each class.

## Cases

| ID | Requirement | Input | Expected | Status | Evidence (test file: test name) | Screenshots |
|---|---|---|---|---|---|---|
| T1 | Spec test T1 / FR-1: Credential attacks | Wrong passwords, unknown user, SQL-injection text in the username, 5+ failures | Generic identical failure for wrong password and unknown user; injection is just a failed login; account locks after 5 failures and the right password is then refused; no password in audit log | PASS (7 tests) | auth.test.js: login (T1 credential attacks) wrong password and unknown user are indistinguishable<br>auth.test.js: login (T1 credential attacks) SQL injection in username is just a failed login<br>auth.test.js: login (T1 credential attacks) account locks after 5 failures, even the correct password is then refused<br>auth.test.js: login (T1 credential attacks) lockout expires and the counter starts fresh<br>auth.test.js: login (T1 credential attacks) audit log never contains the password and the chain stays valid<br>auth.test.js: register rejects oversized password and audits field names only<br>attack-demo.test.js: mandatory evaluation cases run end to end (scripts/attack-demo.js) T1 passes with input, expected, actual and evidence recorded | - |
| T2 | Spec test T2 / FR-3: Session fixation | Attacker plants a session cookie before the victim signs in | Planted cookie is never accepted; a new session id is issued at login; old session revoked; only a hash of the token is stored | PASS (3 tests) | auth.test.js: sessions T2 session fixation: attacker-planted cookie is never accepted, old session is revoked<br>auth.test.js: login (T1 credential attacks) success sets hardened cookies and a CSRF token; only a hash is stored<br>attack-demo.test.js: mandatory evaluation cases run end to end (scripts/attack-demo.js) T2 passes with input, expected, actual and evidence recorded | - |
| T3 | Spec test T3 / FR-3: CSRF | State-changing requests with no / wrong CSRF token | 403 CSRF_INVALID, nothing changes, event audited; correct token works | PASS (6 tests) | auth.test.js: sessions T3 CSRF: logout without or with a wrong token is refused and audited; correct token works<br>mfa.test.js: TOTP enrolment requires the CSRF header<br>reports-users.test.js: admin: user management role changes need the CSRF token<br>admin.test.js: role access to /api/admin (T6) admin writes still need the CSRF token<br>risk.test.js: sensitive actions and step-up step-up requires CSRF and an enrolled TOTP<br>attack-demo.test.js: mandatory evaluation cases run end to end (scripts/attack-demo.js) T3 passes with input, expected, actual and evidence recorded | - |
| T4 | Spec test T4 / FR-4: Brute-force throttling | More than the per-IP limit of login attempts in a minute; repeated TOTP and recovery-code guesses | 429 beyond the limit and audited; guessing TOTP or recovery codes locks the account | PASS (5 tests) | auth.test.js: T4 brute-force throttling requests beyond the per-IP limit get 429 and are audited<br>mfa.test.js: two-step login guessing TOTP codes locks the account after 5 failures; the correct code is then refused too<br>mfa.test.js: T5 recovery codes recovery-code guessing counts toward lockout<br>risk.test.js: risk decisions at login R5: more than 5 attempts a minute from one network adds 20<br>attack-demo.test.js: mandatory evaluation cases run end to end (scripts/attack-demo.js) T4 passes with input, expected, actual and evidence recorded | - |
| T5 | Spec test T5 / FR-2: Recovery-code reuse | Use the same recovery code twice; regenerate codes | Second use blocked, reported and audited; regenerate needs password + step-up and kills the old batch; codes never shown again | PASS (5 tests) | mfa.test.js: T5 recovery codes a recovery code works once; the second use is blocked, reported and audited<br>mfa.test.js: T5 recovery codes status shows counts only, never the codes<br>mfa.test.js: T5 recovery codes regenerate needs a step-up and the password, replaces the batch and kills the old codes<br>mfa.test.js: secrets never reach the audit log no TOTP secret, code, recovery code or challenge appears in any audit event; chain stays valid<br>attack-demo.test.js: mandatory evaluation cases run end to end (scripts/attack-demo.js) T5 passes with input, expected, actual and evidence recorded | - |
| T6 | Spec test T6 / FR-6: Role-based access | Anonymous, viewer and operator call admin endpoints and read other users' data | 401 for anonymous, 403 for viewer/operator on every admin route, no data changes, every denial audited; users only see their own sessions, devices and decisions | PASS (11 tests) | admin.test.js: role access to /api/admin (T6) anonymous: 401<br>admin.test.js: role access to /api/admin (T6) operator and viewer get 403 on read and write, the config is untouched, and each denial is audited<br>admin.test.js: role access to /api/admin (T6) self-registration can never produce an admin<br>auth.test.js: role enforcement (used by T6 later) admin passes; operator and viewer get 403 and an audit event<br>ui-api.test.js: admin: audit log, chain check and simulator role access: anonymous 401; operator and viewer 403 on every new route<br>reports-users.test.js: admin: audit report export operator, viewer and anonymous cannot export the audit log (T6); denials are logged<br>reports-users.test.js: admin: user management operator and viewer cannot list users or change roles; nothing changes (T6)<br>reports-users.test.js: decision history: filters and paging viewer gets summary fields only, operator gets the evidence (T6)<br>risk.test.js: GET /api/risk/decisions (role differences) users only ever see their own decisions<br>ui-api.test.js: account: sessions and devices (FR-5) another user's session or device looks like it does not exist; malformed ids are rejected<br>attack-demo.test.js: mandatory evaluation cases run end to end (scripts/attack-demo.js) T6 passes with input, expected, actual and evidence recorded | - |
| T-final | Spec final test: Restart, malformed and oversized input | Server restart on a file database; malformed JSON; oversized body; bad filters; unknown ids | Data, devices and audit chain survive a restart; bad input gets 400/413/404 with stable codes and no stack trace; secrets stay out of logs | PASS (7 tests) | evaluation.test.js: restart and recovery (T-final) after the server restarts, accounts, devices and the audit chain survive; sessions of the old process still work<br>server.test.js: oversized body is rejected, audited, and leaks no stack trace<br>server.test.js: malformed JSON is rejected with VALIDATION_FAILED<br>reports-users.test.js: decision history: filters and paging invalid filter level=severe is rejected with 400 and a stable code<br>reports-users.test.js: admin: user management bad or unknown user ids give 400 / 404, never a stack trace<br>server.test.js: unknown route returns a generic 404 with stable code<br>attack-demo.test.js: mandatory evaluation cases run end to end (scripts/attack-demo.js) T-final passes with input, expected, actual and evidence recorded | - |
| FR-1 | FR-1 Secure registration: Registration validates input and cannot create privileged accounts | Valid and invalid usernames, emails, passwords (short, oversized), duplicate username, extra fields such as role | Valid input creates an operator; invalid input is rejected with a stable code and only field names are logged; duplicates give a generic error; role cannot be chosen | PASS (8 tests) | auth.test.js: register creates an operator, stores an argon2id hash, returns no secrets<br>auth.test.js: register client cannot choose a role (unknown fields rejected)<br>auth.test.js: register rejects short password and audits field names only<br>auth.test.js: register rejects bad username and audits field names only<br>auth.test.js: register rejects bad email and audits field names only<br>auth.test.js: register rejects oversized password and audits field names only<br>auth.test.js: register duplicate username gives the same generic error<br>admin.test.js: role access to /api/admin (T6) self-registration can never produce an admin | - |
| FR-2 | FR-2 Password hashing: Passwords stored only as argon2id hashes | Register, then inspect the stored value; wrong password vs unknown user | Stored value is an argon2id hash, never the password; wrong password and unknown user look identical; passwords never reach logs | PASS (4 tests) | auth.test.js: register creates an operator, stores an argon2id hash, returns no secrets<br>auth.test.js: login (T1 credential attacks) wrong password and unknown user are indistinguishable<br>auth.test.js: login (T1 credential attacks) audit log never contains the password and the chain stays valid<br>auth.test.js: login (T1 credential attacks) success sets hardened cookies and a CSRF token; only a hash is stored | - |
| FR-3 | FR-3 TOTP: Authenticator-app enrolment and second-factor sign-in | Enrol, confirm with a code, sign in, replay a code, disable | Secret stored encrypted and inactive until confirmed; password alone gives no session; a code works once; disabling needs password and code | PASS (8 tests) | mfa.test.js: TOTP enrolment secret is stored encrypted and stays inactive until confirmed<br>mfa.test.js: TOTP enrolment wrong confirmation code is refused; correct one enables TOTP and returns 10 recovery codes once<br>mfa.test.js: two-step login password alone no longer creates a session when TOTP is on<br>mfa.test.js: two-step login a TOTP code cannot be used twice (replay protection)<br>mfa.test.js: two-step login correct code completes login with a hardened session cookie<br>mfa.test.js: two-step login forged, tampered and expired challenges are refused<br>mfa.test.js: disabling TOTP needs the password and a current code; afterwards login is password-only<br>ui-api.test.js: CSRF refresh and /me enrolment returns a QR code image for the authenticator app | [3-setup.png](evidence/3-setup.png), [6-mfa.png](evidence/6-mfa.png) |
| FR-4 | FR-4 Recovery codes: Single-use recovery codes | Use a code twice; regenerate; read the status | Second use blocked and audited; regenerate kills the old batch; status shows counts only; codes never logged | PASS (6 tests) | mfa.test.js: T5 recovery codes a recovery code works once; the second use is blocked, reported and audited<br>mfa.test.js: T5 recovery codes input is normalised (lowercase accepted); another unused code still works<br>mfa.test.js: T5 recovery codes status shows counts only, never the codes<br>mfa.test.js: T5 recovery codes regenerate needs a step-up and the password, replaces the batch and kills the old codes<br>mfa.test.js: engine units recovery codes have the right format and do not collide<br>mfa.test.js: secrets never reach the audit log no TOTP secret, code, recovery code or challenge appears in any audit event; chain stays valid | [4-codes.png](evidence/4-codes.png) |
| FR-5 | FR-5 Device and session view: See and end sessions, forget devices | List, end another session, forget a device | Lists show only own items; ending/forgetting works, needs CSRF, is audited; other users' ids look nonexistent | PASS (4 tests) | ui-api.test.js: account: sessions and devices (FR-5) lists the active sessions and devices, marks the current ones, and exposes no secrets<br>ui-api.test.js: account: sessions and devices (FR-5) revoking another session ends it, needs CSRF, and is audited<br>ui-api.test.js: account: sessions and devices (FR-5) forgetting a device removes it and ends its sessions; the device in use cannot be removed<br>ui-api.test.js: account: sessions and devices (FR-5) revoked, expired and idle sessions are not listed | [8-devices.png](evidence/8-devices.png) |
| FR-6 | FR-6 Risk scoring: Explainable rule-based risk score driving the login | Signals for a sign-in; medium, high and critical decisions | Score = sum of fired weights, clamped; each rule carries evidence; thresholds map to levels exactly; every decision stores rules, thresholds and versions; the score drives the response | PASS (13 tests) | risk.test.js: evaluate (pure scoring) the worked example from docs/schemas.md: new device + new IP + 02:00 = 55, medium, TOTP<br>risk.test.js: evaluate (pure scoring) every rule fires on its own with the documented weight and carries evidence<br>risk.test.js: evaluate (pure scoring) score is clamped to 0-100<br>risk.test.js: evaluate (pure scoring) threshold boundary: score 29 is low / allow<br>risk.test.js: evaluate (pure scoring) threshold boundary: score 30 is medium / require_totp<br>risk.test.js: evaluate (pure scoring) threshold boundary: score 59 is medium / require_totp<br>risk.test.js: evaluate (pure scoring) threshold boundary: score 60 is high / step_up<br>risk.test.js: evaluate (pure scoring) threshold boundary: score 84 is high / step_up<br>risk.test.js: evaluate (pure scoring) threshold boundary: score 85 is critical / deny<br>risk.test.js: assess (signals from the database) every decision is stored with rules, thresholds, versions and a readable reason<br>risk.test.js: what a decision means for the user (policy) high risk and no TOTP: login is blocked, no session, account not locked<br>risk.test.js: what a decision means for the user (policy) critical risk: blocked, account locked, audited; even the right password is then refused<br>risk.test.js: risk decisions at login nothing about the score is revealed before the second factor is passed | [7-overview-mfa.png](evidence/7-overview-mfa.png), [21-compare.png](evidence/21-compare.png) |
| FR-7 | FR-7 Step-up authentication: Sensitive actions need a fresh second factor | Regenerate recovery codes without and with step-up; replay; expiry | Denied without a fresh step-up (audited); wrong password or code refused; code cannot be reused; step-up expires; users without TOTP are refused | PASS (8 tests) | risk.test.js: sensitive actions and step-up regenerating recovery codes needs a step-up; the denial is audited and a decision is stored<br>risk.test.js: sensitive actions and step-up step-up rejects a wrong password and a wrong code; the right pair unlocks the action<br>risk.test.js: sensitive actions and step-up a step-up expires<br>risk.test.js: sensitive actions and step-up a TOTP code cannot be reused for step-up (replay protection)<br>risk.test.js: sensitive actions and step-up step-up requires CSRF and an enrolled TOTP<br>risk.test.js: sensitive actions and step-up a sensitive action by a user without TOTP is refused<br>risk.test.js: sensitive actions and step-up critical risk on a sensitive action is denied<br>risk.test.js: sensitive actions and step-up a trusted device scores low on a sensitive action and needs no step-up | - |
| IR-1 | Implementation: audit log: Tamper-evident audit log with export | Tamper with a row; export the log | UPDATE/DELETE blocked; tampering detected by the chain check; export is sanitised, carries a digest and is itself audited | PASS (7 tests) | audit.test.js: audit log UPDATE and DELETE are blocked by triggers<br>audit.test.js: audit log tampering (with triggers removed) is detected by verifyChain<br>ui-api.test.js: admin: audit log, chain check and simulator verify reports a valid chain, and detects tampering<br>audit.test.js: audit log secrets are redacted from details, including nested<br>reports-users.test.js: admin: audit report export admin gets a sanitised report with the chain check; the export is itself audited<br>reports-users.test.js: report export of the caller's own history JSON report carries the digest, matches the header, and is recorded in the audit log<br>reports-users.test.js: report export of the caller's own history the report contains no email, password hash, session hash or full IP address | [12-admin-Auditlog.png](evidence/12-admin-Auditlog.png), [23-audit-export.png](evidence/23-audit-export.png) |
| IR-2 | Implementation: administration: Admin tunes rules, manages roles, unlocks accounts | Change a weight / threshold / role, unlock a user, simulate a scenario | Every change needs explicit confirmation, bumps the config version and is audited with old and new values; simulator stores nothing; admin cannot demote self | PASS (9 tests) | admin.test.js: changing a rule is traceable admin edits one weight: version bumps, the change is audited with old and new values, and the next decision uses it<br>admin.test.js: changing a rule is traceable moving a threshold changes what the same score means<br>reports-users.test.js: admin: user management changing a role requires explicit confirmation<br>reports-users.test.js: admin: user management config changes require explicit confirmation too<br>reports-users.test.js: admin: user management role change is audited with old and new role, and ends the user's sessions<br>reports-users.test.js: admin: user management an admin cannot change their own role, so there is always an administrator<br>reports-users.test.js: admin: user management unlock clears a lockout, needs confirmation, and is audited<br>ui-api.test.js: admin: audit log, chain check and simulator simulator reproduces the worked example and stores nothing<br>admin.test.js: config validation rejects unknown key and changes nothing | [11-admin-rules.png](evidence/11-admin-rules.png), [22-users.png](evidence/22-users.png) |
| IR-3 | Implementation: history, comparison, report export: Filter, compare and export decision history | Filter by level/date, export JSON and CSV | Own history only, validated filters, viewers get summaries; export has a digest matching the audit event; spreadsheet formulas are neutralised | PASS (7 tests) | reports-users.test.js: decision history: filters and paging level filter, total count and paging<br>reports-users.test.js: decision history: filters and paging date filter: a future window returns nothing, today returns the decisions<br>reports-users.test.js: engine/report (pure functions) CSV cells that start like a spreadsheet formula are neutralised, numbers are left alone<br>reports-users.test.js: report export of the caller's own history CSV export has a header, one row per decision, and the right content type<br>reports-users.test.js: report export of the caller's own history viewer export is summary only<br>reports-users.test.js: report export of the caller's own history export honours filters and an invalid format is rejected<br>reports-users.test.js: engine/report (pure functions) the digest changes when any exported row changes | [20-history.png](evidence/20-history.png), [21-compare.png](evidence/21-compare.png), [24-viewer-compare.png](evidence/24-viewer-compare.png) |
| EV-1 | Evaluation (rule-based project): Coverage, false positives, false negatives, latency | 30 synthetic scenarios (16 adverse, 14 benign) and 20 000 timed runs | All 8 rules and all 4 levels covered; misses and false alarms are exactly the documented ones; scoring p95 < 1 ms | PASS (4 tests) | evaluation.test.js: evaluation fixtures (coverage, false positives, false negatives) coverage: every rule fires in at least one scenario and every level is reached<br>evaluation.test.js: evaluation fixtures (coverage, false positives, false negatives) false negatives are exactly the documented weak spots (subtle single-signal attacks)<br>evaluation.test.js: evaluation fixtures (coverage, false positives, false negatives) false positives are exactly the documented friction cases (new device, sensitive action)<br>evaluation.test.js: evaluation fixtures (coverage, false positives, false negatives) decision latency: scoring takes well under a millisecond (p95 over 5000 runs) | - |
| SEC-1 | Zero critical defects: injection, secret exposure, authorization, unsafe files: Defect classes checked | SQL injection text in login and filters; secrets in logs and exports; role bypass; CSV injection; no file upload exists | All rejected or neutralised; nothing sensitive in audit log or exports; file handling N/A (no uploads, static files served only from public/) | PASS (7 tests) | auth.test.js: login (T1 credential attacks) SQL injection in username is just a failed login<br>reports-users.test.js: decision history: filters and paging invalid filter level=low' OR '1'='1 is rejected with 400 and a stable code<br>ui-api.test.js: admin: audit log, chain check and simulator audit rows never contain passwords or secrets<br>ui-api.test.js: serving the interface the sign-in page is served as HTML, scripts as JavaScript, and nothing outside public/<br>reports-users.test.js: report export of the caller's own history the report contains no email, password hash, session hash or full IP address<br>reports-users.test.js: engine/report (pure functions) CSV cells that start like a spreadsheet formula are neutralised, numbers are left alone<br>mfa.test.js: secrets never reach the audit log no TOTP secret, code, recovery code or challenge appears in any audit event; chain stays valid | - |

## Every automated test

| Suite | Test | Result |
|---|---|---|
| mfa.test.js | TOTP enrolment requires the CSRF header | pass |
| mfa.test.js | TOTP enrolment requires a session | pass |
| mfa.test.js | TOTP enrolment secret is stored encrypted and stays inactive until confirmed | pass |
| mfa.test.js | TOTP enrolment wrong confirmation code is refused; correct one enables TOTP and returns 10 recovery codes once | pass |
| mfa.test.js | TOTP enrolment confirming before enrolling is refused | pass |
| mfa.test.js | TOTP enrolment enrolling again once TOTP is enabled is refused and does not replace the secret | pass |
| mfa.test.js | TOTP enrolment the enrolment code cannot be replayed at login | pass |
| mfa.test.js | two-step login password alone no longer creates a session when TOTP is on | pass |
| mfa.test.js | two-step login challenge alone is not a session | pass |
| mfa.test.js | two-step login correct code completes login with a hardened session cookie | pass |
| mfa.test.js | two-step login wrong code is refused | pass |
| mfa.test.js | two-step login a TOTP code cannot be used twice (replay protection) | pass |
| mfa.test.js | two-step login forged, tampered and expired challenges are refused | pass |
| mfa.test.js | two-step login exactly one of totp_code or recovery_code is required | pass |
| mfa.test.js | two-step login guessing TOTP codes locks the account after 5 failures; the correct code is then refused too | pass |
| mfa.test.js | two-step login the password step does not reset the failure counter (no endless guessing for someone who knows the password) | pass |
| mfa.test.js | two-step login a successful login resets the failure counter | pass |
| mfa.test.js | T5 recovery codes a recovery code works once; the second use is blocked, reported and audited | pass |
| mfa.test.js | T5 recovery codes input is normalised (lowercase accepted); another unused code still works | pass |
| mfa.test.js | T5 recovery codes wrong but well-formed code gives 401; malformed gives 400 | pass |
| mfa.test.js | T5 recovery codes recovery-code guessing counts toward lockout | pass |
| mfa.test.js | T5 recovery codes status shows counts only, never the codes | pass |
| mfa.test.js | T5 recovery codes regenerate needs a step-up and the password, replaces the batch and kills the old codes | pass |
| mfa.test.js | disabling TOTP needs the password and a current code; afterwards login is password-only | pass |
| mfa.test.js | secrets never reach the audit log no TOTP secret, code, recovery code or challenge appears in any audit event; chain stays valid | pass |
| mfa.test.js | engine units encryption round-trips, is randomised, and detects tampering | pass |
| mfa.test.js | engine units decryption fails under a different key | pass |
| mfa.test.js | engine units a missing or malformed key fails loudly | pass |
| mfa.test.js | engine units recovery codes have the right format and do not collide | pass |
| mfa.test.js | engine units challenge round-trips and rejects other shapes | pass |
| risk.test.js | evaluate (pure scoring) the worked example from docs/schemas.md: new device + new IP + 02:00 = 55, medium, TOTP | pass |
| risk.test.js | evaluate (pure scoring) adding 3 recent failures to that example gives 80, high, step-up | pass |
| risk.test.js | evaluate (pure scoring) every rule fires on its own with the documented weight and carries evidence | pass |
| risk.test.js | evaluate (pure scoring) rule boundaries: 2 failures and 5 attempts do not fire; 06:00 and 22:59 are usual hours | pass |
| risk.test.js | evaluate (pure scoring) trusted device lowers the score and the reason says so | pass |
| risk.test.js | evaluate (pure scoring) score is clamped to 0-100 | pass |
| risk.test.js | evaluate (pure scoring) threshold boundary: score 29 is low / allow | pass |
| risk.test.js | evaluate (pure scoring) threshold boundary: score 30 is medium / require_totp | pass |
| risk.test.js | evaluate (pure scoring) threshold boundary: score 59 is medium / require_totp | pass |
| risk.test.js | evaluate (pure scoring) threshold boundary: score 60 is high / step_up | pass |
| risk.test.js | evaluate (pure scoring) threshold boundary: score 84 is high / step_up | pass |
| risk.test.js | evaluate (pure scoring) threshold boundary: score 85 is critical / deny | pass |
| risk.test.js | evaluate (pure scoring) weight 0 switches a rule off; the decision snapshots thresholds and config version | pass |
| risk.test.js | assess (signals from the database) a brand-new user has no baseline, so a first login is not "new device" or "new IP" | pass |
| risk.test.js | assess (signals from the database) R1 and R2: an unseen device on an unseen network adds 30 + 15 | pass |
| risk.test.js | assess (signals from the database) R2 does not fire for a network the user has logged in from within 30 days | pass |
| risk.test.js | assess (signals from the database) R2 forgets networks last seen more than 30 days ago | pass |
| risk.test.js | assess (signals from the database) a known device row removes R1 | pass |
| risk.test.js | assess (signals from the database) every decision is stored with rules, thresholds, versions and a readable reason | pass |
| risk.test.js | risk decisions at login first login: score 0, low, nothing fired; response explains it | pass |
| risk.test.js | risk decisions at login second login from a new browser: R1 fires, medium; no TOTP yet so a session is issued with a nudge | pass |
| risk.test.js | risk decisions at login the same browser is recognised: no R1 on the second login | pass |
| risk.test.js | risk decisions at login R3: three failed attempts raise the next decision by 25 | pass |
| risk.test.js | risk decisions at login R4: login at 02:00 adds 10 | pass |
| risk.test.js | risk decisions at login R5: more than 5 attempts a minute from one network adds 20 | pass |
| risk.test.js | risk decisions at login R6: logging in with a recovery code is scored as its own decision | pass |
| risk.test.js | risk decisions at login R8: after passing TOTP on a browser it becomes trusted and later logins score lower | pass |
| risk.test.js | risk decisions at login nothing about the score is revealed before the second factor is passed | pass |
| risk.test.js | risk decisions at login audit gets a risk.decision event with rule IDs only, and the chain stays valid | pass |
| risk.test.js | what a decision means for the user (policy) high risk and no TOTP: login is blocked, no session, account not locked | pass |
| risk.test.js | what a decision means for the user (policy) critical risk: blocked, account locked, audited; even the right password is then refused | pass |
| risk.test.js | what a decision means for the user (policy) high risk with TOTP: second factor required, and the session starts with a fresh step-up | pass |
| risk.test.js | what a decision means for the user (policy) critical risk is also enforced at the recovery-code step | pass |
| risk.test.js | what a decision means for the user (policy) decisions are linked to the TOTP session they produced | pass |
| risk.test.js | sensitive actions and step-up regenerating recovery codes needs a step-up; the denial is audited and a decision is stored | pass |
| risk.test.js | sensitive actions and step-up step-up rejects a wrong password and a wrong code; the right pair unlocks the action | pass |
| risk.test.js | sensitive actions and step-up a step-up expires | pass |
| risk.test.js | sensitive actions and step-up a TOTP code cannot be reused for step-up (replay protection) | pass |
| risk.test.js | sensitive actions and step-up step-up requires CSRF and an enrolled TOTP | pass |
| risk.test.js | sensitive actions and step-up a trusted device scores low on a sensitive action and needs no step-up | pass |
| risk.test.js | sensitive actions and step-up a sensitive action by a user without TOTP is refused | pass |
| risk.test.js | sensitive actions and step-up critical risk on a sensitive action is denied | pass |
| risk.test.js | GET /api/risk/decisions (role differences) requires a session | pass |
| risk.test.js | GET /api/risk/decisions (role differences) operator sees full evidence, including rules and thresholds | pass |
| risk.test.js | GET /api/risk/decisions (role differences) viewer sees a summary only, with no evidence JSON | pass |
| risk.test.js | GET /api/risk/decisions (role differences) users only ever see their own decisions | pass |
| reports-users.test.js | engine/report (pure functions) CSV cells that start like a spreadsheet formula are neutralised, numbers are left alone | pass |
| reports-users.test.js | engine/report (pure functions) the digest changes when any exported row changes | pass |
| reports-users.test.js | engine/report (pure functions) exports are capped, and the report says so | pass |
| reports-users.test.js | decision history: filters and paging level filter, total count and paging | pass |
| reports-users.test.js | decision history: filters and paging a user only ever sees their own decisions | pass |
| reports-users.test.js | decision history: filters and paging invalid filter level=severe is rejected with 400 and a stable code | pass |
| reports-users.test.js | decision history: filters and paging invalid filter context=x is rejected with 400 and a stable code | pass |
| reports-users.test.js | decision history: filters and paging invalid filter action=nuke is rejected with 400 and a stable code | pass |
| reports-users.test.js | decision history: filters and paging invalid filter limit=0 is rejected with 400 and a stable code | pass |
| reports-users.test.js | decision history: filters and paging invalid filter limit=101 is rejected with 400 and a stable code | pass |
| reports-users.test.js | decision history: filters and paging invalid filter offset=-1 is rejected with 400 and a stable code | pass |
| reports-users.test.js | decision history: filters and paging invalid filter from=yesterday is rejected with 400 and a stable code | pass |
| reports-users.test.js | decision history: filters and paging invalid filter level=low' OR '1'='1 is rejected with 400 and a stable code | pass |
| reports-users.test.js | decision history: filters and paging invalid filter unknown=1 is rejected with 400 and a stable code | pass |
| reports-users.test.js | decision history: filters and paging date filter: a future window returns nothing, today returns the decisions | pass |
| reports-users.test.js | decision history: filters and paging viewer gets summary fields only, operator gets the evidence (T6) | pass |
| reports-users.test.js | decision history: filters and paging anonymous request: 401 | pass |
| reports-users.test.js | report export of the caller's own history JSON report carries the digest, matches the header, and is recorded in the audit log | pass |
| reports-users.test.js | report export of the caller's own history the report contains no email, password hash, session hash or full IP address | pass |
| reports-users.test.js | report export of the caller's own history CSV export has a header, one row per decision, and the right content type | pass |
| reports-users.test.js | report export of the caller's own history viewer export is summary only | pass |
| reports-users.test.js | report export of the caller's own history export honours filters and an invalid format is rejected | pass |
| reports-users.test.js | admin: audit report export admin gets a sanitised report with the chain check; the export is itself audited | pass |
| reports-users.test.js | admin: audit report export CSV audit export works and filters apply | pass |
| reports-users.test.js | admin: audit report export operator, viewer and anonymous cannot export the audit log (T6); denials are logged | pass |
| reports-users.test.js | admin: user management list shows users and flags the caller, with no secrets | pass |
| reports-users.test.js | admin: user management operator and viewer cannot list users or change roles; nothing changes (T6) | pass |
| reports-users.test.js | admin: user management changing a role requires explicit confirmation | pass |
| reports-users.test.js | admin: user management config changes require explicit confirmation too | pass |
| reports-users.test.js | admin: user management role change is audited with old and new role, and ends the user's sessions | pass |
| reports-users.test.js | admin: user management an admin cannot change their own role, so there is always an administrator | pass |
| reports-users.test.js | admin: user management invalid role request (bad role) is rejected and nothing changes | pass |
| reports-users.test.js | admin: user management invalid role request (extra field) is rejected and nothing changes | pass |
| reports-users.test.js | admin: user management invalid role request (confirm not literally true) is rejected and nothing changes | pass |
| reports-users.test.js | admin: user management bad or unknown user ids give 400 / 404, never a stack trace | pass |
| reports-users.test.js | admin: user management role changes need the CSRF token | pass |
| reports-users.test.js | admin: user management unlock clears a lockout, needs confirmation, and is audited | pass |
| ui-api.test.js | account: sessions and devices (FR-5) both lists need a session | pass |
| ui-api.test.js | account: sessions and devices (FR-5) lists the active sessions and devices, marks the current ones, and exposes no secrets | pass |
| ui-api.test.js | account: sessions and devices (FR-5) revoked, expired and idle sessions are not listed | pass |
| ui-api.test.js | account: sessions and devices (FR-5) revoking another session ends it, needs CSRF, and is audited | pass |
| ui-api.test.js | account: sessions and devices (FR-5) revoking your own current session signs you out | pass |
| ui-api.test.js | account: sessions and devices (FR-5) another user's session or device looks like it does not exist; malformed ids are rejected | pass |
| ui-api.test.js | account: sessions and devices (FR-5) forgetting a device removes it and ends its sessions; the device in use cannot be removed | pass |
| ui-api.test.js | CSRF refresh and /me needs a session | pass |
| ui-api.test.js | CSRF refresh and /me issues a new token, which replaces the old one | pass |
| ui-api.test.js | CSRF refresh and /me /me includes session details for the dashboard | pass |
| ui-api.test.js | CSRF refresh and /me enrolment returns a QR code image for the authenticator app | pass |
| ui-api.test.js | admin: audit log, chain check and simulator role access: anonymous 401; operator and viewer 403 on every new route | pass |
| ui-api.test.js | admin: audit log, chain check and simulator lists events newest first with parsed details, and pages with a cursor | pass |
| ui-api.test.js | admin: audit log, chain check and simulator filters by action and outcome; odd filter values are ignored, not errors | pass |
| ui-api.test.js | admin: audit log, chain check and simulator audit rows never contain passwords or secrets | pass |
| ui-api.test.js | admin: audit log, chain check and simulator verify reports a valid chain, and detects tampering | pass |
| ui-api.test.js | admin: audit log, chain check and simulator simulator reproduces the worked example and stores nothing | pass |
| ui-api.test.js | admin: audit log, chain check and simulator simulator uses the live configuration | pass |
| ui-api.test.js | admin: audit log, chain check and simulator simulator rejects unknown field | pass |
| ui-api.test.js | admin: audit log, chain check and simulator simulator rejects string instead of boolean | pass |
| ui-api.test.js | admin: audit log, chain check and simulator simulator rejects hour out of range | pass |
| ui-api.test.js | admin: audit log, chain check and simulator simulator rejects negative count | pass |
| ui-api.test.js | admin: audit log, chain check and simulator simulator rejects bad context | pass |
| ui-api.test.js | serving the interface API responses are never cached | pass |
| ui-api.test.js | serving the interface content-security-policy is strict and works on http://localhost | pass |
| ui-api.test.js | serving the interface the sign-in page is served as HTML, scripts as JavaScript, and nothing outside public/ | pass |
| attack-demo.test.js | mandatory evaluation cases run end to end (scripts/attack-demo.js) T1 passes with input, expected, actual and evidence recorded | pass |
| attack-demo.test.js | mandatory evaluation cases run end to end (scripts/attack-demo.js) T2 passes with input, expected, actual and evidence recorded | pass |
| attack-demo.test.js | mandatory evaluation cases run end to end (scripts/attack-demo.js) T3 passes with input, expected, actual and evidence recorded | pass |
| attack-demo.test.js | mandatory evaluation cases run end to end (scripts/attack-demo.js) T4 passes with input, expected, actual and evidence recorded | pass |
| attack-demo.test.js | mandatory evaluation cases run end to end (scripts/attack-demo.js) T5 passes with input, expected, actual and evidence recorded | pass |
| attack-demo.test.js | mandatory evaluation cases run end to end (scripts/attack-demo.js) T6 passes with input, expected, actual and evidence recorded | pass |
| attack-demo.test.js | mandatory evaluation cases run end to end (scripts/attack-demo.js) T-final passes with input, expected, actual and evidence recorded | pass |
| auth.test.js | register creates an operator, stores an argon2id hash, returns no secrets | pass |
| auth.test.js | register client cannot choose a role (unknown fields rejected) | pass |
| auth.test.js | register rejects short password and audits field names only | pass |
| auth.test.js | register rejects bad username and audits field names only | pass |
| auth.test.js | register rejects bad email and audits field names only | pass |
| auth.test.js | register rejects oversized password and audits field names only | pass |
| auth.test.js | register duplicate username gives the same generic error | pass |
| auth.test.js | login (T1 credential attacks) success sets hardened cookies and a CSRF token; only a hash is stored | pass |
| auth.test.js | login (T1 credential attacks) wrong password and unknown user are indistinguishable | pass |
| auth.test.js | login (T1 credential attacks) SQL injection in username is just a failed login | pass |
| auth.test.js | login (T1 credential attacks) account locks after 5 failures, even the correct password is then refused | pass |
| auth.test.js | login (T1 credential attacks) lockout expires and the counter starts fresh | pass |
| auth.test.js | login (T1 credential attacks) audit log never contains the password and the chain stays valid | pass |
| auth.test.js | sessions GET /me works with the cookie and fails without it | pass |
| auth.test.js | sessions T2 session fixation: attacker-planted cookie is never accepted, old session is revoked | pass |
| auth.test.js | sessions T3 CSRF: logout without or with a wrong token is refused and audited; correct token works | pass |
| auth.test.js | sessions idle timeout and absolute expiry both end the session | pass |
| auth.test.js | sessions a new login on a new browser creates a separate device row | pass |
| auth.test.js | T4 brute-force throttling requests beyond the per-IP limit get 429 and are audited | pass |
| auth.test.js | role enforcement (used by T6 later) admin passes; operator and viewer get 403 and an audit event | pass |
| auth.test.js | ipPrefix helper 203.0.113.77 -> 203.0.113.0/24 | pass |
| auth.test.js | ipPrefix helper ::ffff:203.0.113.77 -> 203.0.113.0/24 | pass |
| auth.test.js | ipPrefix helper 2001:db8:abcd:12::1 -> 2001:db8:abcd::/48 | pass |
| auth.test.js | ipPrefix helper ::1 -> 0:0:0::/48 | pass |
| auth.test.js | ipPrefix helper garbage -> null | pass |
| admin.test.js | role access to /api/admin (T6) anonymous: 401 | pass |
| admin.test.js | role access to /api/admin (T6) operator and viewer get 403 on read and write, the config is untouched, and each denial is audited | pass |
| admin.test.js | role access to /api/admin (T6) admin can read the configuration | pass |
| admin.test.js | role access to /api/admin (T6) admin writes still need the CSRF token | pass |
| admin.test.js | role access to /api/admin (T6) self-registration can never produce an admin | pass |
| admin.test.js | changing a rule is traceable admin edits one weight: version bumps, the change is audited with old and new values, and the next decision uses it | pass |
| admin.test.js | changing a rule is traceable moving a threshold changes what the same score means | pass |
| admin.test.js | config validation rejects unknown key and changes nothing | pass |
| admin.test.js | config validation rejects missing value and changes nothing | pass |
| admin.test.js | config validation rejects extra field and changes nothing | pass |
| admin.test.js | config validation rejects string instead of number and changes nothing | pass |
| admin.test.js | config validation rejects zero lockout and changes nothing | pass |
| admin.test.js | config validation rejects fractional and changes nothing | pass |
| admin.test.js | config validation rejects weight above 100 and changes nothing | pass |
| admin.test.js | config validation rejects missing rule in weights and changes nothing | pass |
| admin.test.js | config validation rejects invented rule in weights and changes nothing | pass |
| admin.test.js | config validation rejects medium not below high and changes nothing | pass |
| admin.test.js | config validation rejects high not above medium and changes nothing | pass |
| admin.test.js | config validation rejects critical not above high and changes nothing | pass |
| evaluation.test.js | evaluation fixtures (coverage, false positives, false negatives) fixtures are well formed: unique ids, labelled, no personal data | pass |
| evaluation.test.js | evaluation fixtures (coverage, false positives, false negatives) coverage: every rule fires in at least one scenario and every level is reached | pass |
| evaluation.test.js | evaluation fixtures (coverage, false positives, false negatives) false negatives are exactly the documented weak spots (subtle single-signal attacks) | pass |
| evaluation.test.js | evaluation fixtures (coverage, false positives, false negatives) false positives are exactly the documented friction cases (new device, sensitive action) | pass |
| evaluation.test.js | evaluation fixtures (coverage, false positives, false negatives) decision latency: scoring takes well under a millisecond (p95 over 5000 runs) | pass |
| evaluation.test.js | restart and recovery (T-final) after the server restarts, accounts, devices and the audit chain survive; sessions of the old process still work | pass |
| server.test.js | GET /health returns ok | pass |
| server.test.js | unknown route returns a generic 404 with stable code | pass |
| server.test.js | oversized body is rejected, audited, and leaks no stack trace | pass |
| server.test.js | malformed JSON is rejected with VALIDATION_FAILED | pass |
| audit.test.js | schema all required tables exist | pass |
| audit.test.js | schema default config is seeded with version 1 | pass |
| audit.test.js | schema invalid role is rejected by CHECK constraint | pass |
| audit.test.js | audit log first event links to genesis and chain verifies | pass |
| audit.test.js | audit log UPDATE and DELETE are blocked by triggers | pass |
| audit.test.js | audit log tampering (with triggers removed) is detected by verifyChain | pass |
| audit.test.js | audit log secrets are redacted from details, including nested | pass |
