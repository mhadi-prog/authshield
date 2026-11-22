// Turns a risk decision into what the login flow must do. Kept separate from scoring so the
// rule "what does a score mean for THIS user" is stated in exactly one place.
//
//   decision.action  user has TOTP                  user has no TOTP
//   allow            TOTP challenge (own choice)    session
//   require_totp     TOTP challenge                 session, flagged "enrol TOTP"
//   step_up          TOTP challenge, step-up fresh  blocked (cannot be satisfied)
//   deny             blocked and account locked     blocked and account locked
function planLogin(decision, user) {
  switch (decision.action) {
    case 'deny':
      return { type: 'deny', lock: true, status: 423, code: 'ACCOUNT_LOCKED', message: 'Account temporarily locked' };
    case 'step_up':
      return user.totp_enabled
        ? { type: 'challenge' }
        : { type: 'deny', lock: false, status: 403, code: 'FORBIDDEN', message: 'Login blocked by risk policy' };
    case 'require_totp':
      return user.totp_enabled ? { type: 'challenge' } : { type: 'session', enrollTotpRecommended: true };
    default:
      return user.totp_enabled ? { type: 'challenge' } : { type: 'session' };
  }
}

module.exports = { planLogin };
