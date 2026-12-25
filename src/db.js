const config = require('./config');
const { SCHEMA } = require('./schema');

let pool = null;
let ready = null;

function createPool() {
  if (config.dbDriver === 'memory') {
    const { newDb } = require('pg-mem');
    const mem = newDb();
    const adapter = mem.adapters.createPg();
    return new adapter.Pool();
  }
  const { Pool } = require('pg');
  if (!config.databaseUrl) throw new Error('DATABASE_URL is required when DB_DRIVER=pg.');

  // node-postgres treats sslmode=require as certificate verification and lets
  // URL SSL parameters override the explicit ssl object. Supabase's default
  // connection URL can therefore fail with SELF_SIGNED_CERT_IN_CHAIN.
  // Remove URL SSL options and configure TLS explicitly. For full certificate
  // verification, set SUPABASE_CA_CERT to the PEM contents of Supabase's
  // project CA certificate in the deployment environment.
  const connection = new URL(config.databaseUrl);
  for (const key of ['sslmode', 'sslrootcert', 'sslcert', 'sslkey', 'uselibpqcompat']) {
    connection.searchParams.delete(key);
  }
  const ca = process.env.SUPABASE_CA_CERT || '';
  const ssl = ca
    ? { ca, rejectUnauthorized: true }
    : { rejectUnauthorized: false };

  if (!ca && config.nodeEnv === 'production') {
    console.warn('[database] TLS is enabled but certificate verification is disabled. Set SUPABASE_CA_CERT to the Supabase project CA certificate for verified TLS.');
  }

  return new Pool({
    connectionString: connection.toString(),
    max: 8,
    idleTimeoutMillis: 30000,
    ssl
  });
}

function getPool() {
  if (!pool) pool = createPool();
  return pool;
}

// Convert '?' placeholders to PostgreSQL '$1, $2' placeholders. Quoted SQL
// strings are skipped so a literal question mark in text stays untouched.
function toPgPlaceholders(sql) {
  let out = '';
  let index = 0;
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < sql.length; i += 1) {
    const ch = sql[i];
    if (ch === "'" && !inDouble) {
      if (inSingle && sql[i + 1] === "'") { out += "''"; i += 1; continue; }
      inSingle = !inSingle;
      out += ch;
    } else if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      out += ch;
    } else if (ch === '?' && !inSingle && !inDouble) {
      index += 1;
      out += `$${index}`;
    } else {
      out += ch;
    }
  }
  return out;
}

async function query(text, params = []) {
  const result = await getPool().query(toPgPlaceholders(text), params);
  return result.rows;
}

async function one(text, params = []) {
  const rows = await query(text, params);
  return rows[0] || null;
}

async function init() {
  if (!ready) {
    ready = (async () => {
      const statements = SCHEMA.split(';').map(s => s.trim()).filter(Boolean);
      for (const statement of statements) {
        await query(statement);
      }
      // Additive upgrades for databases created before resolution tracking.
      // A fresh database already has these columns from SCHEMA, so duplicate
      // column errors are expected and ignored.
      const upgrades = [
        'ALTER TABLE diagnostic_events ADD COLUMN resolved_at TEXT',
        'ALTER TABLE diagnostic_events ADD COLUMN resolved_by TEXT',
        'ALTER TABLE crash_reports ADD COLUMN resolved_at TEXT',
        'ALTER TABLE crash_reports ADD COLUMN resolved_by TEXT'
      ];
      for (const statement of upgrades) {
        try {
          await query(statement);
        } catch (err) {
          if (!/already exists|duplicate column/i.test(String(err && err.message || ''))) throw err;
        }
      }
    })();
  }
  return ready;
}

async function close() {
  if (pool) {
    try { await pool.end(); } catch (err) { /* ignore */ }
  }
  pool = null;
  ready = null;
}

module.exports = { query, one, init, close, getPool };
