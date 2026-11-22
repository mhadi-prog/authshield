// Pure risk scoring: signals + config in, explainable decision out. No database, no clock.
// Everything that touches the world (collecting signals, saving the decision) lives in assess.js.

const ENGINE_VERSION = '1.0.0';

// "Usual" hours are 06:00 (inclusive) to 23:00 (exclusive), server local time.
const USUAL_HOURS = { start: 6, end: 23 };

const pad = (n) => String(n).padStart(2, '0');

// Each rule returns an evidence string when it fires, otherwise a falsy value.
const RULES = [
  { id: 'R1_NEW_DEVICE', label: 'new device',
    test: (s) => s.newDevice && 'device fingerprint not seen before for this user' },
  { id: 'R2_NEW_IP_RANGE', label: 'new IP range',
    test: (s) => s.newIpRange && `${s.ipPrefix} not seen in the last 30 days` },
  { id: 'R3_RECENT_FAILURES', label: 'recent failed attempts',
    test: (s) => s.recentFailures >= 3 && `${s.recentFailures} failed attempts in the last 15 minutes` },
  { id: 'R4_UNUSUAL_HOUR', label: 'unusual hour',
    test: (s) => (s.hour < USUAL_HOURS.start || s.hour >= USUAL_HOURS.end)
      && `activity at ${pad(s.hour)}:00, outside ${pad(USUAL_HOURS.start)}:00-${pad(USUAL_HOURS.end)}:00` },
  { id: 'R5_RAPID_RETRY', label: 'rapid retries',
    test: (s) => s.attemptsLastMinute > 5 && `${s.attemptsLastMinute} attempts from this network in the last minute` },
  { id: 'R6_RECOVERY_CODE_USED', label: 'recovery code used',
    test: (s) => s.usedRecoveryCode && 'login completed with a recovery code' },
  { id: 'R7_SENSITIVE_ACTION', label: 'sensitive action',
    test: (s) => s.context === 'sensitive_action' && 'sensitive action requested' },
  { id: 'R8_TRUSTED_DEVICE', label: 'trusted device',
    test: (s) => s.trustedDevice && 'device previously verified with a second factor' },
];

const RULE_IDS = RULES.map((r) => r.id);

const ACTION_TEXT = {
  allow: 'Password is enough.',
  require_totp: 'TOTP required.',
  step_up: 'TOTP and fresh step-up required.',
  deny: 'Blocked.',
};

function levelFor(score, t) {
  if (score >= t.critical) return { level: 'critical', action: 'deny' };
  if (score >= t.high) return { level: 'high', action: 'step_up' };
  if (score >= t.medium) return { level: 'medium', action: 'require_totp' };
  return { level: 'low', action: 'allow' };
}

function joinList(items) {
  if (items.length <= 1) return items.join('');
  return `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`;
}

// signals: see assess.js. cfg: { weights, thresholds: {medium, high, critical}, version }.
function evaluate(signals, cfg) {
  const fired = [];
  let total = 0;
  for (const rule of RULES) {
    const weight = cfg.weights[rule.id];
    if (!weight) continue; // weight 0 (or missing) means the rule is switched off
    const evidence = rule.test(signals);
    if (evidence) {
      fired.push({ rule: rule.id, weight, evidence });
      total += weight;
    }
  }
  const score = Math.max(0, Math.min(100, total));
  const { level, action } = levelFor(score, cfg.thresholds);

  const label = (id) => RULES.find((r) => r.id === id).label;
  const raising = fired.filter((f) => f.weight > 0).map((f) => label(f.rule));
  const lowering = fired.filter((f) => f.weight < 0).map((f) => label(f.rule));
  let reason = `Score ${score} (${level}): `;
  reason += raising.length ? joinList(raising) : 'no risk signals';
  if (lowering.length) reason += `; ${joinList(lowering)} lowered the score`;
  reason += `. ${ACTION_TEXT[action]}`;

  return {
    score, level, action,
    rules_fired: fired,
    thresholds: { ...cfg.thresholds },
    config_version: cfg.version,
    engine_version: ENGINE_VERSION,
    reason,
  };
}

module.exports = { evaluate, ENGINE_VERSION, RULE_IDS, USUAL_HOURS };
