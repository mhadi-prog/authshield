const { run } = require('../scripts/attack-demo');

describe('mandatory evaluation cases run end to end (scripts/attack-demo.js)', () => {
  let cases;
  beforeAll(async () => { cases = await run(); }, 120000);
  test.each(['T1', 'T2', 'T3', 'T4', 'T5', 'T6', 'T-final'])('%s passes with input, expected, actual and evidence recorded', (id) => {
    const c = cases.find((x) => x.id === id);
    expect(c).toBeDefined();
    for (const k of ['input', 'expected', 'actual', 'evidence']) expect(typeof c[k]).toBe('string');
    expect(c.pass).toBe(true);
  });
});
