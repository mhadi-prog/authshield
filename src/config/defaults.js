// Default configuration, seeded into the `config` table on first run.
// Admins can change these at runtime; every change bumps the version and is audited.
const DEFAULT_CONFIG = {
  'risk.weights': {
    R1_NEW_DEVICE: 30,
    R2_NEW_IP_RANGE: 15,
    R3_RECENT_FAILURES: 25,
    R4_UNUSUAL_HOUR: 10,
    R5_RAPID_RETRY: 20,
    R6_RECOVERY_CODE_USED: 20,
    R7_SENSITIVE_ACTION: 30,
    R8_TRUSTED_DEVICE: -20,
  },
  'risk.threshold.medium': 30,
  'risk.threshold.high': 60,
  'risk.threshold.critical': 85,
  'auth.max_failed_attempts': 5,
  'auth.lockout_minutes': 15,
  'session.idle_minutes': 15,
  'session.absolute_hours': 8,
  'stepup.fresh_minutes': 5,
  'ratelimit.login_per_ip_per_min': 10,
};

module.exports = { DEFAULT_CONFIG };
