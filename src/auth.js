const config = require('./config');
const db = require('./db');
const sec = require('./security');

const ROLES = ['super_admin', 'technical_admin', 'security_admin', 'read_only'];

const ROLE_PERMISSIONS = {
  super_admin: ['*'],
  technical_admin: [
    'dashboard.view', 'hotels.view', 'installations.view', 'diagnostics.view', 'crashes.view',
    'security.view', 'health.view', 'developer.view', 'developer.manage', 'ai.run', 'notifications.view',
    'diagnostics.manage', 'crashes.manage', 'releases.manage'
  ],
  security_admin: [
    'dashboard.view', 'hotels.view', 'installations.view', 'diagnostics.view', 'crashes.view',
    'security.view', 'security.manage', 'health.view', 'ai.run', 'notifications.view', 'developer.view'
  ],
  read_only: [
    'dashboard.view', 'hotels.view', 'installations.view', 'diagnostics.view', 'crashes.view',
    'security.view', 'health.view', 'developer.view', 'notifications.view'
  ]
};

function can(role, permission) {
  const perms = ROLE_PERMISSIONS[role] || [];
  return perms.includes('*') || perms.includes(permission);
}

function parseCookies(req) {
  const out = {};
  const header = req.headers.cookie || '';
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (!key) continue;
    try { out[key] = decodeURIComponent(val); } catch (err) { out[key] = val; }
  }
  return out;
}

function cookieOptions(maxAgeSeconds) {
  return {
    httpOnly: true,
    secure: config.cookieSecure,
    sameSite: 'strict',
    path: '/',
    maxAge: maxAgeSeconds * 1000
  };
}

function setCookie(res, name, value, options) {
  res.cookie(name, value, options);
}

function clearCookie(res, name) {
  res.clearCookie(name, { path: '/', httpOnly: true, sameSite: 'strict', secure: config.cookieSecure });
}

async function getAuth(req) {
  const cookies = parseCookies(req);
  const token = cookies.nxcd_session;
  if (!token) return null;
  const tokenHash = sec.sha256Hex(token);
  const session = await db.one('SELECT * FROM admin_sessions WHERE token_hash = ?', [tokenHash]);
  if (!session || session.revoked_at || session.expires_at < sec.now()) return null;
  const user = await db.one('SELECT * FROM admin_users WHERE id = ?', [session.user_id]);
  if (!user || user.status !== 'active') return null;
  return { session, user, cookies };
}

async function createSession(req, res, userId, stage) {
  const token = sec.randomToken(32);
  const csrf = sec.randomToken(24);
  const nowIso = sec.now();
  const hours = stage === 'partial' ? 0.25 : config.sessionHours;
  const expires = new Date(Date.now() + hours * 3600 * 1000).toISOString();
  const id = sec.uuid();
  await db.query(
    `INSERT INTO admin_sessions (id, user_id, token_hash, csrf_token, stage, ip, user_agent, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [id, userId, sec.sha256Hex(token), csrf, stage, req.ip || null, String(req.get('user-agent') || '').slice(0, 250), expires, nowIso]
  );
  setCookie(res, 'nxcd_session', token, cookieOptions(hours * 3600));
  return { id, csrf };
}

async function promoteSession(sessionId, stage) {
  const hours = config.sessionHours;
  const expires = new Date(Date.now() + hours * 3600 * 1000).toISOString();
  await db.query('UPDATE admin_sessions SET stage = ?, expires_at = ? WHERE id = ?', [stage || 'full', expires, sessionId]);
}

async function destroySession(req, res) {
  const cookies = parseCookies(req);
  if (cookies.nxcd_session) {
    await db.query('UPDATE admin_sessions SET revoked_at = ? WHERE token_hash = ?', [sec.now(), sec.sha256Hex(cookies.nxcd_session)]);
  }
  clearCookie(res, 'nxcd_session');
}

async function revokeAllSessions(userId, exceptSessionId) {
  if (exceptSessionId) {
    await db.query('UPDATE admin_sessions SET revoked_at = ? WHERE user_id = ? AND id <> ? AND revoked_at IS NULL', [sec.now(), userId, exceptSessionId]);
  } else {
    await db.query('UPDATE admin_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL', [sec.now(), userId]);
  }
}

function formToken(req, res) {
  const cookies = parseCookies(req);
  if (cookies.nxcd_form && /^[a-f0-9]{32,}$/.test(cookies.nxcd_form)) return cookies.nxcd_form;
  const token = sec.randomToken(24);
  setCookie(res, 'nxcd_form', token, { httpOnly: true, secure: config.cookieSecure, sameSite: 'strict', path: '/', maxAge: 2 * 3600 * 1000 });
  return token;
}

function verifyFormToken(req, auth, bodyToken) {
  const token = String(bodyToken || req.get('x-csrf-token') || '');
  if (!token) return false;
  if (auth && auth.session && sec.safeEqual(token, auth.session.csrf_token)) return true;
  const cookies = parseCookies(req);
  return Boolean(cookies.nxcd_form && sec.safeEqual(token, cookies.nxcd_form));
}

// Middleware for HTML routes.
function requireAuth(permission) {
  return async (req, res, next) => {
    try {
      const auth = await getAuth(req);
      if (!auth || auth.session.stage !== 'full') {
        return res.redirect('/login');
      }
      if (permission && !can(auth.user.role, permission)) {
        return res.status(403).send('Forbidden: your role cannot open this page.');
      }
      req.auth = auth;
      return next();
    } catch (err) {
      return next(err);
    }
  };
}

async function writeAudit(actor, action, targetType, targetId, details = {}, ip = null) {
  try {
    await db.query(
      'INSERT INTO audit_logs (id, actor_id, actor_email, action, target_type, target_id, details, ip, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
      [sec.uuid(), actor ? actor.id : null, actor ? actor.email : 'system', action, targetType || null, targetId || null,
        JSON.stringify(details || {}), ip, sec.now()]
    );
  } catch (err) { /* audit must never break an action */ }
}

module.exports = {
  ROLES, ROLE_PERMISSIONS, can, parseCookies, setCookie, clearCookie, getAuth,
  createSession, promoteSession, destroySession, revokeAllSessions,
  formToken, verifyFormToken, requireAuth, writeAudit, cookieOptions
};
