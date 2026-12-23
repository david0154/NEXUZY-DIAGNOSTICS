const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// Minimal .env loader (does not overwrite existing environment variables).
function loadDotEnv() {
  const file = path.join(__dirname, '..', '.env');
  if (!fs.existsSync(file)) return;
  for (const line of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq < 1) continue;
    const key = trimmed.slice(0, eq).trim();
    let value = trimmed.slice(eq + 1).trim();
    if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
      value = value.slice(1, -1);
    }
    if (process.env[key] === undefined) process.env[key] = value;
  }
}
loadDotEnv();

const env = process.env;
const isTest = env.NODE_ENV === 'test';
let appKey = env.APP_KEY || '';
if (!appKey) {
  if (env.NODE_ENV === 'production') {
    throw new Error('APP_KEY is required in production. Add it to the service environment variables. Generate one with: node -e "console.log(require(\'crypto\').randomBytes(48).toString(\'hex\'))"');
  }
  appKey = crypto.randomBytes(48).toString('hex');
}
if (appKey.length < 32) {
  throw new Error('APP_KEY must be at least 32 characters.');
}

// Report every missing required variable at once, before the server starts.
const dbDriver = env.DB_DRIVER || (isTest ? 'memory' : 'pg');
if (env.NODE_ENV === 'production') {
  const missing = [];
  if (!env.DATABASE_URL && dbDriver !== 'memory') missing.push('DATABASE_URL');
  if (!env.BASE_URL) missing.push('BASE_URL');
  if (missing.length) {
    throw new Error('Missing required environment variables: ' + missing.join(', ') + '. Add them to the service environment variables and deploy again.');
  }
}

const config = {
  port: Number(env.PORT || 8090),
  host: env.HOST || '0.0.0.0',
  baseUrl: (env.BASE_URL || 'https://nx.onvoroa.com').replace(/\/+$/, ''),
  nodeEnv: env.NODE_ENV || 'development',
  isTest,
  dbDriver,
  databaseUrl: env.DATABASE_URL || '',
  appKey,
  setupToken: env.DIAGNOSTICS_SETUP_TOKEN || '',
  cookieSecure: env.COOKIE_SECURE !== undefined ? env.COOKIE_SECURE === '1' : env.NODE_ENV === 'production',
  sessionHours: Number(env.SESSION_HOURS || 8),
  smtp: {
    host: env.SMTP_HOST || '',
    port: Number(env.SMTP_PORT || 587),
    secure: env.SMTP_SECURE || 'starttls',
    user: env.SMTP_USER || '',
    pass: env.SMTP_PASS || '',
    senderName: env.SMTP_FROM_NAME || 'Nexuzy Diagnostics',
    senderEmail: env.SMTP_FROM_EMAIL || ''
  },
  ai: {
    baseUrl: env.AI_BASE_URL || 'https://api.openai.com/v1',
    apiKey: env.AI_API_KEY || '',
    model: env.AI_MODEL || 'gpt-4o-mini',
    timeoutMs: Number(env.AI_TIMEOUT_MS || 30000)
  },
  version: '1.0.0'
};
module.exports = config;
