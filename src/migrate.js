#!/usr/bin/env node
// Creates all tables and indexes. Safe to run on every deploy.
const db = require('./db');

(async () => {
  await db.init();
  console.log('Database schema is ready.');
  await db.close();
})().catch(err => {
  console.error('Migration failed:', err.message);
  process.exit(1);
});
