const express = require('express');
const config = require('./config');
const { router: apiRouter } = require('./api');
const webAuth = require('./web-auth');
const webApp = require('./web-app');
const webAdmin = require('./web-admin');
const webDeveloper = require('./web-developer');

function createApp() {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);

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

module.exports = { createApp };
