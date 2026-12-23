const config = require('./config');
const db = require('./db');
const sec = require('./security');
const { createApp } = require('./app');
const jobs = require('./services/jobs');

const DEFAULT_TEMPLATES = [
  ['critical_alert', 'Critical diagnostic alert', 'A critical diagnostic event was reported. Open the central dashboard for sanitized details.'],
  ['security_advisory', 'Nexuzy security advisory', 'A security advisory has been published. Review the Security Intelligence page for affected products and recommended actions.'],
  ['hotel_notification', 'Nexuzy diagnostics notice', 'There is a new diagnostic notice for your hotel. Sign in to the central dashboard or contact support.']
];

async function seedTemplates() {
  for (const [name, subject, body] of DEFAULT_TEMPLATES) {
    const existing = await db.one('SELECT id FROM email_templates WHERE name = ?', [name]);
    if (!existing) {
      await db.query('INSERT INTO email_templates (id, name, subject, body, updated_at) VALUES (?, ?, ?, ?, ?)',
        [sec.uuid(), name, subject, body, sec.now()]);
    }
  }
}

async function start() {
  await db.init();
  await seedTemplates();
  jobs.start();
  const app = createApp();
  const server = app.listen(config.port, config.host, () => {
    console.log(`Nexuzy Central Diagnostics listening on port ${config.port} (${config.nodeEnv})`);
  });
  const shutdown = () => {
    jobs.stop();
    server.close(async () => {
      await db.close();
      process.exit(0);
    });
    setTimeout(() => process.exit(0), 5000).unref();
  };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
  return server;
}

if (require.main === module) {
  start().catch(err => {
    console.error('Failed to start:', err.message);
    process.exit(1);
  });
}

module.exports = { start };
