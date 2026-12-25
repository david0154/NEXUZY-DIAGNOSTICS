const config = require('./config');
const db = require('./db');
const { createApp } = require('./app');
const jobs = require('./services/jobs');
const mailer = require('./services/mailer');

async function start() {
  await db.init();
  await mailer.seedTemplates();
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
