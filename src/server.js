const crypto = require('crypto');
const path = require('path');
const express = require('express');
const helmet = require('helmet');
const cookieParser = require('cookie-parser');
const { openDb } = require('./repo/db');
const { appendAudit } = require('./repo/audit');
const { authRouter } = require('./api/auth.routes');
const { mfaRouter } = require('./api/mfa.routes');
const { riskRouter } = require('./api/risk.routes');
const { adminRouter } = require('./api/admin.routes');
const { accountRouter } = require('./api/account.routes');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');

function createApp(db, opts = {}) {
  const app = express();
  app.disable('x-powered-by');

  // Helmet's defaults plus a stricter policy: no inline scripts or styles, no framing.
  // 'upgrade-insecure-requests' is dropped outside production: on http://localhost it makes
  // Safari try https for every asset, so the page would not load.
  const directives = { 'style-src': ["'self'"], 'frame-ancestors': ["'none'"] };
  if (process.env.NODE_ENV !== 'production') directives['upgrade-insecure-requests'] = null;
  app.use(helmet({ contentSecurityPolicy: { useDefaults: true, directives } }));
  app.use(express.json({ limit: '10kb' })); // spec: body max 10 KB, JSON only
  app.use(cookieParser());

  app.use((req, res, next) => {
    req.id = crypto.randomUUID();
    res.setHeader('X-Request-Id', req.id);
    next();
  });

  app.get('/health', (req, res) => res.json({ status: 'ok' }));

  // API responses can contain personal and security data: never let a browser or proxy cache them.
  app.use('/api', (req, res, next) => { res.setHeader('Cache-Control', 'no-store'); next(); });

  app.use('/api/auth', authRouter(db, opts));
  app.use('/api/mfa', mfaRouter(db, opts));
  app.use('/api/risk', riskRouter(db));
  app.use('/api/account', accountRouter(db));
  app.use('/api/admin', adminRouter(db));
  // Next routers plug in here (report export).

  // The browser interface. All security decisions stay on the server; these files only render.
  app.use(express.static(PUBLIC_DIR, { dotfiles: 'ignore', maxAge: 0 }));

  app.use((req, res) => {
    res.status(404).json({ error: { code: 'NOT_FOUND', message: 'Not found', request_id: req.id } });
  });

  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    // Stable error codes, never a stack trace.
    if (err.type === 'entity.too.large' || err.type === 'entity.parse.failed') {
      try {
        appendAudit(db, {
          action: 'input.rejected', outcome: 'blocked', request_id: req.id,
          details: { error_code: 'VALIDATION_FAILED', reason: err.type },
        });
      } catch (_) { /* audit failure must not leak */ }
      return res.status(err.type === 'entity.too.large' ? 413 : 400).json({
        error: { code: 'VALIDATION_FAILED', message: 'Invalid request body', request_id: req.id },
      });
    }
    console.error(`[${req.id}]`, err.message);
    res.status(500).json({ error: { code: 'INTERNAL_ERROR', message: 'Something went wrong', request_id: req.id } });
  });

  return app;
}

if (require.main === module) {
  require('dotenv').config();
  require('./engine/totp').getKey(); // fail fast if TOTP_ENC_KEY is missing or malformed
  const db = openDb();
  const app = createApp(db);
  const port = Number(process.env.PORT) || 3000;
  app.listen(port, () => {
    appendAudit(db, { action: 'system.start', outcome: 'success', details: { port } });
    console.log(`AuthShield listening on http://localhost:${port}`);
  });
}

module.exports = { createApp };
