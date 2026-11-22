const { evaluate } = require('./risk');
const riskRepo = require('../repo/risk');
const { getConfig, getConfigVersion } = require('../repo/config');

const MINUTE = 60 * 1000;
const DAY = 24 * 60 * MINUTE;

// Reads the live weights and thresholds. Changing them in `config` changes the next decision.
function loadRiskConfig(db) {
  return {
    weights: getConfig(db, 'risk.weights'),
    thresholds: {
      medium: getConfig(db, 'risk.threshold.medium'),
      high: getConfig(db, 'risk.threshold.high'),
      critical: getConfig(db, 'risk.threshold.critical'),
    },
    version: getConfigVersion(db),
  };
}

// Collects signals, scores them, and stores the decision with its reasons.
//   context: 'login' | 'sensitive_action'
//   device:  the user's device row for this request, or null if this device has never been seen
function assess(db, {
  context, user, device = null, ipPrefix = null, usedRecoveryCode = false,
  sessionIdHash = null, now = new Date(), hour,
}) {
  const cfg = loadRiskConfig(db);
  const since = (ms) => new Date(now.getTime() - ms).toISOString();

  // A user with no sessions yet has no baseline, so their first login is not "new device / new IP".
  const hasHistory = riskRepo.hasPriorSessions(db, user.id);
  const isLogin = context === 'login';

  const signals = {
    context,
    ipPrefix,
    newDevice: isLogin && hasHistory && !device,
    newIpRange: isLogin && hasHistory && !!ipPrefix && !riskRepo.ipSeenSince(db, user.id, ipPrefix, since(30 * DAY)),
    recentFailures: riskRepo.countRecentFailures(db, user.id, since(15 * MINUTE)),
    attemptsLastMinute: riskRepo.countAttemptsFromIp(db, ipPrefix, since(MINUTE)),
    hour: hour ?? now.getHours(),
    usedRecoveryCode,
    trustedDevice: !!(device && device.trusted),
  };

  const decision = evaluate(signals, cfg);
  const id = riskRepo.insertDecision(db, {
    ...decision, user_id: user.id, session_id_hash: sessionIdHash, device_id: device ? device.id : null, context,
  });
  return { ...decision, id, context };
}

module.exports = { assess, loadRiskConfig };
