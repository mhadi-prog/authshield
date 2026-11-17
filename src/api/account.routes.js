const express = require('express');
const { getConfig } = require('../repo/config');
const { appendAudit } = require('../repo/audit');
const sessionsRepo = require('../repo/sessions');
const { requireAuth, requireCsrf, SESSION_COOKIE } = require('./middleware');
const { ipPrefix, sendError } = require('./util');

const SESSION_ID = /^[0-9a-f]{64}$/;
const UUID = /^[0-9a-f-]{36}$/;

// FR-5: the user's own devices and sessions. Everything is scoped to req.user: another user's
// session or device is reported as "not found", never as "forbidden", so IDs cannot be probed.
function accountRouter(db) {
  const router = express.Router();
  router.use(requireAuth(db), requireCsrf(db));

  const audit = (req, details) =>
    appendAudit(db, {
      actor_id: req.user.id, actor_role: req.user.role, action: 'auth.session_revoked',
      target: `user:${req.user.id}`, outcome: 'success', request_id: req.id, ip_prefix: ipPrefix(req.ip), details,
    });

  // ---- GET /api/account/sessions: active sessions only ---------------------
  router.get('/sessions', (req, res) => {
    const now = Date.now();
    const idleCutoff = new Date(now - getConfig(db, 'session.idle_minutes') * 60000).toISOString();
    const rows = db.prepare(
      `SELECT s.id_hash, s.created_at, s.last_seen_at, s.expires_at, s.ip_prefix, s.risk_level,
              d.id AS device_id, d.label AS device_label
         FROM sessions s JOIN devices d ON d.id = s.device_id
        WHERE s.user_id = ? AND s.revoked_at IS NULL AND s.expires_at > ? AND s.last_seen_at > ?
        ORDER BY s.last_seen_at DESC`
    ).all(req.user.id, new Date(now).toISOString(), idleCutoff);
    res.json({
      sessions: rows.map((r) => ({
        id: r.id_hash, current: r.id_hash === req.session.id_hash, device_id: r.device_id,
        device_label: r.device_label, ip_prefix: r.ip_prefix, risk_level: r.risk_level,
        created_at: r.created_at, last_seen_at: r.last_seen_at, expires_at: r.expires_at,
      })),
    });
  });

  // ---- DELETE /api/account/sessions/:id -----------------------------------
  router.delete('/sessions/:id', (req, res) => {
    const { id } = req.params;
    if (!SESSION_ID.test(id)) return sendError(req, res, 400, 'VALIDATION_FAILED', 'Invalid session id');
    const row = db.prepare('SELECT id_hash FROM sessions WHERE id_hash = ? AND user_id = ? AND revoked_at IS NULL')
      .get(id, req.user.id);
    if (!row) return sendError(req, res, 404, 'NOT_FOUND', 'Session not found');
    sessionsRepo.revokeSession(db, id);
    const self = id === req.session.id_hash;
    if (self) res.clearCookie(SESSION_COOKIE, { path: '/' });
    audit(req, { session: id.slice(0, 12), self });
    res.json({ ok: true, self });
  });

  // ---- GET /api/account/devices -------------------------------------------
  router.get('/devices', (req, res) => {
    const rows = db.prepare(
      'SELECT id, label, trusted, ip_prefix, first_seen_at, last_seen_at FROM devices WHERE user_id = ? ORDER BY last_seen_at DESC'
    ).all(req.user.id);
    res.json({
      devices: rows.map((d) => ({ ...d, trusted: !!d.trusted, current: d.id === req.session.device_id })),
    });
  });

  // ---- DELETE /api/account/devices/:id: forget a device and end its sessions ----
  router.delete('/devices/:id', (req, res) => {
    const { id } = req.params;
    if (!UUID.test(id)) return sendError(req, res, 400, 'VALIDATION_FAILED', 'Invalid device id');
    const row = db.prepare('SELECT id FROM devices WHERE id = ? AND user_id = ?').get(id, req.user.id);
    if (!row) return sendError(req, res, 404, 'NOT_FOUND', 'Device not found');
    if (id === req.session.device_id) {
      return sendError(req, res, 400, 'VALIDATION_FAILED', 'You are signed in on this device. Sign out first.');
    }
    // sessions.device_id has ON DELETE CASCADE, so this also ends every session on that device.
    db.prepare('DELETE FROM devices WHERE id = ? AND user_id = ?').run(id, req.user.id);
    audit(req, { reason: 'device_removed', device: id.slice(0, 8) });
    res.json({ ok: true });
  });

  return router;
}

module.exports = { accountRouter };
