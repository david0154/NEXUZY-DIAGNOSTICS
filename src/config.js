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
const dataDir = env.DATA_DIR || path.join(__dirname, '..', 'data');
let appKey = env.APP_KEY || '';
let appKeySource = 'env';
if (!appKey) {
  if (env.NODE_ENV === 'production') {
    // Keep the service running when APP_KEY is not set. The generated key is
    // saved to the data folder and read again on every restart. Set APP_KEY in
    // the service environment to use your own key instead.
    const keyFile = path.join(dataDir, 'app-key');
    try {
      if (fs.existsSync(keyFile)) {
        appKey = fs.readFileSync(keyFile, 'utf8').trim();
        appKeySource = 'file';
      }
    } catch (err) { appKey = ''; }
    if (appKey.length < 32) {
      const generated = crypto.randomBytes(48).toString('hex');
      try {
        fs.mkdirSync(dataDir, { recursive: true });
        fs.writeFileSync(keyFile, generated, { mode: 0o600 });
        try { fs.chmodSync(keyFile, 0o600); } catch (err) { /* Windows */ }
        appKey = generated;
        appKeySource = 'file';
        console.warn(`[config] APP_KEY is not set. Generated a key and saved it to ${keyFile}. Back up this file, or set APP_KEY in the service environment.`);
      } catch (err) {
        appKey = generated;
        appKeySource = 'ephemeral';
        console.warn('[config] APP_KEY is not set and the data folder is not writable. Using a temporary key; encrypted data is lost on restart. Set APP_KEY in the service environment.');
      }
    }
  } else {
    appKey = crypto.randomBytes(48).toString('hex');
    appKeySource = 'dev';
  }
}
if (appKey.length < 32) {
  throw new Error('APP_KEY must be at least 32 characters.');
}

// Vercel's Supabase integration prefixes connection variables with NX_.
// Prefer the pooled connection for serverless deployments.
const databaseUrl = env.DATABASE_URL
  || env.NX_POSTGRES_URL
  || env.NX_POSTGRES_PRISMA_URL
  || env.NX_POSTGRES_URL_NON_POOLING
  || '';

// Report every missing required variable at once, before the server starts.
const dbDriver = env.DB_DRIVER || (isTest ? 'memory' : 'pg');
if (env.NODE_ENV === 'production') {
  const missing = [];
  if (!databaseUrl && dbDriver !== 'memory') missing.push('DATABASE_URL or NX_POSTGRES_URL');
  if (missing.length) {
    throw new Error('Missing required environment variables: ' + missing.join(', ') + '. Add them to the service environment variables and deploy again.');
  }
}

const config = {
  port: Number(env.PORT || 8090),
  host: env.HOST || '0.0.0.0',
  baseUrl: (env.BASE_URL || 'https://ncds.nexuzy.in').replace(/\/+$/, ''),
  nodeEnv: env.NODE_ENV || 'development',
  isTest,
  dbDriver,
  databaseUrl,
  appKey,
  appKeySource,
  dataDir,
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
