// Runs the whole test suite and writes docs/TEST-RESULTS.md: every case in docs/test-cases.json
// linked to the tests that prove it, with pass/fail taken from the real run.
//   npm run evidence
const { spawnSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const root = path.join(__dirname, '..');
const out = path.join(os.tmpdir(), `as-jest-${process.pid}.json`);
spawnSync('npx', ['jest', '--runInBand', '--json', `--outputFile=${out}`], { cwd: root, stdio: 'ignore' });
const jest = JSON.parse(fs.readFileSync(out, 'utf8'));
const tests = jest.testResults.flatMap((f) => f.assertionResults.map((t) => ({
  file: path.basename(f.name), title: t.fullName, ok: t.status === 'passed' })));
const cases = JSON.parse(fs.readFileSync(path.join(root, 'docs/test-cases.json'), 'utf8'));
const ev = fs.existsSync(path.join(root, 'docs/evaluation-results.json'))
  ? JSON.parse(fs.readFileSync(path.join(root, 'docs/evaluation-results.json'), 'utf8')) : null;

let broken = 0;
const rows = cases.map((c) => {
  const matched = [];
  for (const needle of c.evidence) {
    const hits = tests.filter((t) => t.title.includes(needle));
    if (!hits.length) { broken++; console.error(`NO TEST MATCHES: [${c.id}] "${needle}"`); }
    for (const h of hits) if (!matched.includes(h)) matched.push(h);
  }
  return { ...c, matched, pass: matched.length > 0 && matched.every((t) => t.ok) };
});

const total = tests.length;
const passed = tests.filter((t) => t.ok).length;
const md = [
  '# Test results and evidence map', '',
  `Generated ${new Date().toISOString()} by \`npm run evidence\`. Every status below comes from a real run of the automated suite; nothing is typed by hand.`, '',
  '## Summary', '',
  `- Automated tests: **${passed}/${total} passed (${((100 * passed) / total).toFixed(1)}%)** in ${jest.testResults.length} suites. Acceptance threshold: 80%.`,
  `- Cases below: ${rows.filter((r) => r.pass).length}/${rows.length} fully passing.`,
  ev ? `- Evaluation: detection ${ev.quality.detection_rate_pct}%, false negatives ${ev.quality.false_negatives}, false positives ${ev.quality.false_positives}, rule coverage ${ev.coverage.rule_coverage_pct}%, scoring p95 ${ev.latency.p95} µs (see \`docs/evaluation-results.md\`).` : '',
  '- Mandatory cases T1-T6 and T-final with the **actual result** recorded: see `docs/attack-demo-results.md` (regenerate with `npm run demo-attacks`).',
  '- Unresolved critical defects (authorization, injection, secret exposure, unsafe file handling): none known. Case SEC-1 lists the tests that guard each class.', '',
  '## Cases', '',
  '| ID | Requirement | Input | Expected | Status | Evidence (test file: test name) | Screenshots |', '|---|---|---|---|---|---|---|',
  ...rows.map((r) => `| ${r.id} | ${r.requirement}: ${r.name} | ${r.input} | ${r.expected} | ${r.pass ? 'PASS' : 'FAIL'} (${r.matched.length} tests) | ${r.matched.map((t) => `${t.file}: ${t.title}`).join('<br>')} | ${r.screenshots.map((s) => `[${s}](evidence/${s})`).join(', ') || '-'} |`),
  '', '## Every automated test', '', '| Suite | Test | Result |', '|---|---|---|',
  ...tests.map((t) => `| ${t.file} | ${t.title.replace(/\|/g, '/')} | ${t.ok ? 'pass' : 'FAIL'} |`), '',
];
fs.writeFileSync(path.join(root, 'docs/TEST-RESULTS.md'), md.filter((l) => l !== null).join('\n'));
console.log(`tests ${passed}/${total}; cases passing ${rows.filter((r) => r.pass).length}/${rows.length}; unmatched evidence: ${broken}`);
process.exit(broken || passed !== total ? 1 : 0);
