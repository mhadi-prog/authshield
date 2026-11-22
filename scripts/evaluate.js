// Evaluates the risk engine against fixtures/scenarios.json and prints coverage, false positives,
// false negatives and decision latency. Writes docs/evaluation-results.{json,md}.
//   npm run evaluate
const fs = require('fs');
const path = require('path');
const { performance } = require('perf_hooks');
const { evaluate, RULE_IDS } = require('../src/engine/risk');
const { DEFAULT_CONFIG } = require('../src/config/defaults');

const cfg = { weights: DEFAULT_CONFIG['risk.weights'], thresholds: { medium: DEFAULT_CONFIG['risk.threshold.medium'], high: DEFAULT_CONFIG['risk.threshold.high'], critical: DEFAULT_CONFIG['risk.threshold.critical'] }, version: 1 };
const { scenarios } = JSON.parse(fs.readFileSync(path.join(__dirname, '../fixtures/scenarios.json'), 'utf8'));

const pct = (n, d) => (d ? Math.round((1000 * n) / d) / 10 : 0);
const quantile = (arr, q) => arr[Math.min(arr.length - 1, Math.floor(q * arr.length))];

// ---- Detection quality ------------------------------------------------------------------
// Positive = adverse. The engine "flags" a scenario when the level is medium or higher.
const rows = scenarios.map((s) => {
  const d = evaluate(s.signals, cfg);
  const flagged = d.level !== 'low';
  return { id: s.id, label: s.label, desc: s.description, note: s.note || '', score: d.score, level: d.level,
    action: d.action, rules: d.rules_fired.map((r) => r.rule), flagged };
});
const adverse = rows.filter((r) => r.label === 'adverse');
const benign = rows.filter((r) => r.label === 'benign');
const tp = adverse.filter((r) => r.flagged).length;
const fn = adverse.length - tp;
const fp = benign.filter((r) => r.flagged).length;
const tn = benign.length - fp;
const quality = {
  scenarios: rows.length, adverse: adverse.length, benign: benign.length,
  true_positives: tp, false_negatives: fn, false_positives: fp, true_negatives: tn,
  detection_rate_pct: pct(tp, adverse.length), false_negative_rate_pct: pct(fn, adverse.length),
  false_positive_rate_pct: pct(fp, benign.length), precision_pct: pct(tp, tp + fp),
  accuracy_pct: pct(tp + tn, rows.length),
  blocked_adverse: adverse.filter((r) => r.action === 'deny').length,
};

// ---- Coverage ---------------------------------------------------------------------------
const fired = new Set(rows.flatMap((r) => r.rules));
const levels = new Set(rows.map((r) => r.level));
const boundaryScores = [29, 30, 59, 60, 84, 85];
const boundaryCheck = boundaryScores.map((score) => {
  const only = { R1_NEW_DEVICE: score };
  const d = evaluate({ newDevice: true }, { weights: only, thresholds: cfg.thresholds, version: 1 });
  const expected = score >= 85 ? 'critical' : score >= 60 ? 'high' : score >= 30 ? 'medium' : 'low';
  return { score, expected, got: d.level, ok: d.level === expected };
});
const coverage = {
  rules_total: RULE_IDS.length, rules_exercised: RULE_IDS.filter((r) => fired.has(r)).length,
  rules_not_exercised: RULE_IDS.filter((r) => !fired.has(r)),
  rule_coverage_pct: pct(RULE_IDS.filter((r) => fired.has(r)).length, RULE_IDS.length),
  levels_reached: [...levels].sort(), threshold_boundaries_checked: boundaryCheck, boundaries_ok: boundaryCheck.every((b) => b.ok),
};

// ---- Latency ----------------------------------------------------------------------------
// Pure engine decision time over many runs (after a warm-up), in microseconds.
const N = 20000;
for (let i = 0; i < 2000; i++) evaluate(scenarios[i % scenarios.length].signals, cfg);
const samples = new Array(N);
for (let i = 0; i < N; i++) {
  const sig = scenarios[i % scenarios.length].signals;
  const t0 = performance.now();
  evaluate(sig, cfg);
  samples[i] = (performance.now() - t0) * 1000;
}
samples.sort((a, b) => a - b);
const latency = {
  runs: N, unit: 'microseconds',
  p50: +quantile(samples, 0.5).toFixed(2), p95: +quantile(samples, 0.95).toFixed(2),
  p99: +quantile(samples, 0.99).toFixed(2), max: +samples[N - 1].toFixed(2),
  mean: +(samples.reduce((a, b) => a + b, 0) / N).toFixed(2),
};

// ---- End to end: how long a real sign-in takes (argon2id included) -----------------------
async function endToEnd() {
  const request = require('supertest');
  const { openDb } = require('../src/repo/db');
  const { createApp } = require('../src/server');
  process.env.TOTP_ENC_KEY = process.env.TOTP_ENC_KEY || 'a'.repeat(64);
  const db = openDb(':memory:');
  const app = createApp(db, { loginLimit: 100000, hour: () => 14 });
  const creds = { username: 'perf_user', email: 'perf@example.com', password: 'correct horse battery 42' };
  await request(app).post('/api/auth/register').send(creds);
  const times = [];
  for (let i = 0; i < 30; i++) {
    const t0 = performance.now();
    const r = await request(app).post('/api/auth/login').set('User-Agent', `Mozilla/5.0 (Macintosh) Chrome/${100 + i}`).send({ username: creds.username, password: creds.password });
    if (r.status !== 200) throw new Error(`unexpected status ${r.status}`);
    times.push(performance.now() - t0);
  }
  times.sort((a, b) => a - b);
  db.close();
  return { runs: times.length, unit: 'milliseconds', p50: +quantile(times, 0.5).toFixed(1), p95: +quantile(times, 0.95).toFixed(1), max: +times[times.length - 1].toFixed(1) };
}

(async () => {
  const e2e = await endToEnd();
  const result = {
    generated_at: new Date().toISOString(), engine_version: require('../src/engine/risk').ENGINE_VERSION,
    thresholds: cfg.thresholds, weights: cfg.weights, quality, coverage, latency, end_to_end_login: e2e, scenarios: rows,
  };
  fs.writeFileSync(path.join(__dirname, '../docs/evaluation-results.json'), `${JSON.stringify(result, null, 1)}\n`);

  const md = [];
  md.push('# Evaluation results', '',
    `Generated ${result.generated_at} by \`npm run evaluate\` (engine ${result.engine_version}, default configuration). Raw numbers: \`docs/evaluation-results.json\`. Scenarios: \`fixtures/scenarios.json\`.`, '',
    '**Read this first.** The scenarios are synthetic and labelled by the author from the written policy, not taken from real traffic. The numbers therefore show how the rules behave on a designed test set, and where the design is weak. They do not predict real-world accuracy.', '',
    '## Detection quality', '',
    `Positive means adverse. A scenario counts as flagged when the level is medium or higher.`, '',
    '| Measure | Value |', '|---|---|',
    `| Scenarios | ${quality.scenarios} (${quality.adverse} adverse, ${quality.benign} benign) |`,
    `| Detection rate (true positives) | ${quality.true_positives}/${quality.adverse} = ${quality.detection_rate_pct}% |`,
    `| False negatives | ${quality.false_negatives}/${quality.adverse} = ${quality.false_negative_rate_pct}% |`,
    `| False positives | ${quality.false_positives}/${quality.benign} = ${quality.false_positive_rate_pct}% |`,
    `| Precision | ${quality.precision_pct}% |`, `| Accuracy | ${quality.accuracy_pct}% |`,
    `| Adverse scenarios blocked outright | ${quality.blocked_adverse} |`, '',
    '### Misses and false alarms', '',
    '| ID | Kind | Scenario | Score | Level | Why |', '|---|---|---|---|---|---|');
  for (const r of rows.filter((x) => (x.label === 'adverse' && !x.flagged) || (x.label === 'benign' && x.flagged))) {
    md.push(`| ${r.id} | ${r.label === 'adverse' ? 'False negative' : 'False positive'} | ${r.desc} | ${r.score} | ${r.level} | ${r.note || r.rules.join(', ') || '-'} |`);
  }
  md.push('', '## Coverage', '',
    `- Rules exercised by at least one scenario: ${coverage.rules_exercised}/${coverage.rules_total} (${coverage.rule_coverage_pct}%)${coverage.rules_not_exercised.length ? `; not exercised: ${coverage.rules_not_exercised.join(', ')}` : ''}`,
    `- Levels reached: ${coverage.levels_reached.join(', ')}`,
    `- Threshold boundaries (scores 29/30, 59/60, 84/85): ${coverage.boundaries_ok ? 'all map to the right level' : 'MISMATCH'}`, '',
    '## Decision latency', '',
    `Scoring only (\`evaluate\`, ${latency.runs} runs after warm-up): p50 ${latency.p50} µs, p95 ${latency.p95} µs, p99 ${latency.p99} µs, max ${latency.max} µs.`, '',
    `Whole sign-in over HTTP including argon2id password check and database writes (${e2e.runs} runs, in-memory database, this machine): p50 ${e2e.p50} ms, p95 ${e2e.p95} ms, max ${e2e.max} ms. The password hash dominates; the risk decision is a rounding error.`, '',
    '## Every scenario', '', '| ID | Label | Scenario | Score | Level | Outcome | Rules fired |', '|---|---|---|---|---|---|---|');
  for (const r of rows) md.push(`| ${r.id} | ${r.label} | ${r.desc} | ${r.score} | ${r.level} | ${r.action} | ${r.rules.join(', ') || '-'} |`);
  md.push('');
  fs.writeFileSync(path.join(__dirname, '../docs/evaluation-results.md'), md.join('\n'));
  console.log(JSON.stringify({ quality, coverage: { ...coverage, threshold_boundaries_checked: undefined }, latency, end_to_end_login: e2e }, null, 1));
})();
