const express = require('express');
const config = require('./config');
const db = require('./db');
const sec = require('./security');

const DEFAULT_TEMPLATES = [
  ['critical_alert', 'Critical diagnostic alert', 'A critical diagnostic event was reported. Open the central dashboard for sanitized details.'],
  ['security_advisory', 'Nexuzy security advisory', 'A security advisory has been published. Review the Security Intelligence page for affected products and recommended actions.'],
  ['hotel_notification', 'Nexuzy diagnostics notice', 'There is a new diagnostic notice for your hotel. Sign in to the central dashboard or contact support.']
];

let startupPromise = null;
function initializeDatabase() {
  if (!startupPromise) {
    startupPromise = (async () => {
      await db.init();
      for (const [name, subject, body] of DEFAULT_TEMPLATES) {
        const existing = await db.one('SELECT id FROM email_templates WHERE name = ?', [name]);
        if (!existing) {
          await db.query('INSERT INTO email_templates (id, name, subject, body, updated_at) VALUES (?, ?, ?, ?, ?)',
            [sec.uuid(), name, subject, body, sec.now()]);
        }
      }
    })().catch(err => {
      startupPromise = null;
      throw err;
    });
  }
  return startupPromise;
}
const { router: apiRouter } = require('./api');
const webAuth = require('./web-auth');
const webApp = require('./web-app');
const webAdmin = require('./web-admin');
const webDeveloper = require('./web-developer');

function createApp() {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  // Vercel invokes this exported Express app directly, without src/server.js.
  // Initialize the schema once per warm serverless instance before handling requests.
  app.use((req, res, next) => {
    initializeDatabase().then(next).catch(err => {
      console.error('Database initialization failed:', err && (err.stack || err.message));
      if (!res.headersSent) res.status(503).json({ ok: false, error: 'Service temporarily unavailable.' });
    });
  });

  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    res.setHeader('Content-Security-Policy', "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'self'");
    if (config.nodeEnv === 'production' && config.baseUrl.startsWith('https://')) {
      res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
      if (req.get('x-forwarded-proto') === 'http' && req.path !== '/api/v1/health') {
        return res.redirect(308, `https://${req.get('host')}${req.originalUrl}`);
      }
    }
    return next();
  });

  app.get('/', (req, res) => res.redirect('/dashboard'));

  // Device API. Must be mounted before HTML routers so JSON errors stay JSON.
  app.use('/api/v1', apiRouter);

  app.use('/', webAuth.router);
  app.use('/', webApp.router);
  app.use('/', webAdmin.router);
  app.use('/', webDeveloper.router);

  app.use((req, res) => {
    if (req.path.startsWith('/api/')) return res.status(404).json({ ok: false, error: 'Not found.', code: 'NOT_FOUND' });
    return res.status(404).send('Not found.');
  });

  // Final error handler. Never leak stack traces in production.
  app.use((err, req, res, next) => {
    if (res.headersSent) return next(err);
    console.error('request error', req.method, req.path, err && (err.stack || err.message));
    if (req.path.startsWith('/api/')) {
      return res.status(500).json({ ok: false, error: 'Server error.', code: 'SERVER' });
    }
    return res.status(500).send('Something went wrong. The error was logged.');
  });

  return app;
}

// Export the Express application itself for Vercel's Node.js runtime.
// Keep createApp as a property for the traditional src/server.js entry point.
const app = createApp();
app.createApp = createApp;
module.exports = app;
