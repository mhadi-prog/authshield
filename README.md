# AuthShield

Adaptive authentication platform (Class 1, Group 11). Node.js, Express, SQLite.

## Setup

```bash
npm install
cp .env.example .env
```

Edit `.env`:
- `TOTP_ENC_KEY`: generate with `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`
- `ADMIN_PASSWORD`: 12+ characters

Then:

```bash
npm run seed    # creates the first admin (one time)
npm start       # the app: http://localhost:3000/  (health: /health)
npm test        # runs all tests (157 expected)
```

After `npm run seed`, sign in at http://localhost:3000/ as the admin to see the
Administration page (risk rules, simulator, audit log with integrity check).
Other accounts are created with "Create account" on the sign-in page.

Updating from an earlier version? Run `npm install` again: the UI adds the `qrcode` package.

## Layout

| Path | Layer |
|---|---|
| `src/api/` | Routes and middleware (API/service layer) |
| `src/engine/` | Risk scoring, TOTP, policy logic (security engine) |
| `src/repo/` | SQLite schema, DB access, hash-chained audit log |
| `src/config/` | Default configuration seeded into the `config` table |
| `public/` | Browser interface |
| `fixtures/` | Safe sample inputs for tests and demo |
| `tests/` | Automated tests (T1-T6, T-final) |
| `docs/` | Schemas, threat model, diagrams |

## Rules

- Security logic lives in `src/engine`, never only in `public/`.
- All SQL is parameterized. IDs are generated server-side.
- Never log passwords, TOTP secrets or codes, recovery codes, or session tokens.
- Never commit `.env` or `data/*.db`.


## Evidence for the report

```bash
npm test            # all automated tests (200 expected)
npm run evaluate    # coverage, false positives/negatives, latency -> docs/evaluation-results.md
npm run demo-attacks # T1-T6 and T-final: input, expected, ACTUAL, evidence -> docs/attack-demo-results.md
npm run evidence    # runs every test and writes docs/TEST-RESULTS.md (case -> tests -> pass/fail)
```

Screenshots for the demo are in `docs/evidence/`. Test cases are defined in `docs/test-cases.json`.
