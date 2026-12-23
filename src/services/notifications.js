const db = require('../db');
const sec = require('../security');

const DEDUPE_COOLDOWN_MINUTES = 6 * 60;

async function emit(item) {
  try {
    const nowIso = sec.now();
    if (item.dedupeKey) {
      const existing = await db.one(
        'SELECT id, cooldown_until FROM notifications WHERE dedupe_key = ? ORDER BY created_at DESC LIMIT 1',
        [item.dedupeKey]
      );
      if (existing && existing.cooldown_until && existing.cooldown_until > nowIso) {
        return { skipped: true, reason: 'cooldown', id: existing.id };
      }
    }
    const id = sec.uuid();
    const cooldown = new Date(Date.now() + DEDUPE_COOLDOWN_MINUTES * 60 * 1000).toISOString();
    await db.query(
      `INSERT INTO notifications (id, type, severity, title, body, hotel_id, installation_id, dedupe_key, status, cooldown_until, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?)`,
      [id, item.type || 'system', item.severity || 'info', String(item.title || 'Notification').slice(0, 300),
        item.body ? String(item.body).slice(0, 2000) : null, item.hotelId || null, item.installationId || null,
        item.dedupeKey || null, cooldown, nowIso]
    );
    if (item.emailTo || item.severity === 'critical') {
      // Email is optional and must never break notification recording.
      setImmediate(() => {
        const mailer = require('./mailer');
        mailer.sendCriticalNotification({ ...item, id }).catch(() => {});
      });
    }
    return { id };
  } catch (err) {
    console.error('notification error', err.message);
    return { skipped: true, reason: 'error' };
  }
}

async function list(limit = 100) {
  return db.query('SELECT * FROM notifications ORDER BY created_at DESC LIMIT ?', [limit]);
}

async function markRead(id) {
  await db.query('UPDATE notifications SET status = ?, read_at = ? WHERE id = ?', ['read', sec.now(), id]);
}

module.exports = { emit, list, markRead };
