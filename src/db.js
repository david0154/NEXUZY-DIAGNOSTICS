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
  return new Pool({
    connectionString: config.databaseUrl,
    max: 8,
    idleTimeoutMillis: 30000,
    ssl: /sslmode=require/.test(config.databaseUrl) ? { rejectUnauthorized: false } : false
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
