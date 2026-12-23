const db = require('../db');
const sec = require('../security');

let timer = null;

async function getRetentionDays() {
  const row = await db.one("SELECT value FROM privacy_settings WHERE key = 'retention'");
  if (!row) return { diagnosticsDays: 90, healthDays: 30, securityDays: 180, auditDays: 365 };
  try {
    return { diagnosticsDays: 90, healthDays: 30, securityDays: 180, auditDays: 365, ...JSON.parse(row.value) };
  } catch (err) {
    return { diagnosticsDays: 90, healthDays: 30, securityDays: 180, auditDays: 365 };
  }
}

async function saveRetention(input) {
  const clean = {};
  for (const key of ['diagnosticsDays', 'healthDays', 'securityDays', 'auditDays']) {
    clean[key] = Math.max(7, Math.min(3650, Number(input[key]) || 90));
  }
  const nowIso = sec.now();
  const existing = await db.one("SELECT key FROM privacy_settings WHERE key = 'retention'");
  if (existing) {
    await db.query("UPDATE privacy_settings SET value = ?, updated_at = ? WHERE key = 'retention'", [JSON.stringify(clean), nowIso]);
  } else {
    await db.query("INSERT INTO privacy_settings (key, value, updated_at) VALUES ('retention', ?, ?)", [JSON.stringify(clean), nowIso]);
  }
  return clean;
}

function daysAgo(days) {
  return new Date(Date.now() - days * 24 * 3600 * 1000).toISOString();
}

async function runRetention() {
  const r = await getRetentionDays();
  await db.query('DELETE FROM diagnostic_events WHERE created_at < ?', [daysAgo(r.diagnosticsDays)]);
  await db.query('DELETE FROM crash_reports WHERE last_seen_at < ?', [daysAgo(r.diagnosticsDays)]);
  await db.query('DELETE FROM health_snapshots WHERE captured_at < ?', [daysAgo(r.healthDays)]);
  await db.query('DELETE FROM security_events WHERE created_at < ?', [daysAgo(r.securityDays)]);
  await db.query('DELETE FROM used_nonces WHERE seen_at < ?', [daysAgo(1)]);
  await db.query('DELETE FROM admin_sessions WHERE expires_at < ?', [daysAgo(2)]);
  await db.query('DELETE FROM audit_logs WHERE created_at < ?', [daysAgo(r.auditDays)]);
}

async function crashTrendAlert() {
  // Alert when today's crash occurrences are much higher than the previous 7-day average.
  const startToday = new Date(new Date().toISOString().slice(0, 10) + 'T00:00:00.000Z').toISOString();
  const weekAgo = new Date(Date.now() - 7 * 24 * 3600 * 1000).toISOString();
  const today = await db.one('SELECT COALESCE(SUM(occurrence_count),0) AS n FROM crash_reports WHERE last_seen_at >= ?', [startToday]);
  const past = await db.one('SELECT COALESCE(SUM(occurrence_count),0) AS n FROM crash_reports WHERE last_seen_at >= ? AND last_seen_at < ?', [weekAgo, startToday]);
  const todayCount = Number(today.n || 0);
  const avg = Number(past.n || 0) / 7;
  if (todayCount >= 10 && todayCount > avg * 2.5) {
    const notifications = require('./notifications');
    await notifications.emit({
      type: 'crash_increase', severity: 'high',
      title: 'Sudden crash increase detected',
      body: `Today has ${todayCount} crash occurrences. The previous 7-day daily average was ${avg.toFixed(1)}.`,
      dedupeKey: `trend:${startToday}`
    });
  }
}

async function tick() {
  try { await runRetention(); } catch (err) { console.error('retention job', err.message); }
  try { await crashTrendAlert(); } catch (err) { console.error('trend job', err.message); }
}

function start() {
  if (timer) return;
  timer = setInterval(tick, 5 * 60 * 1000);
  if (timer.unref) timer.unref();
  const first = setTimeout(() => { tick().catch(() => {}); }, 15000);
  if (first.unref) first.unref();
}

function stop() {
  if (timer) clearInterval(timer);
  timer = null;
}

module.exports = { start, stop, tick, runRetention, getRetentionDays, saveRetention };
