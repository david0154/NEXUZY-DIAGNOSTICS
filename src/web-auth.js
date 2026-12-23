const express = require('express');
const config = require('./config');
const db = require('./db');
const sec = require('./security');
const au = require('./auth');
const V = require('./views');
const { e, authLayout, flash } = V;

const router = express.Router();
router.use(express.urlencoded({ extended: false, limit: '100kb' }));

const wrap = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const loginBuckets = new Map();
function loginRateOk(key) {
  const nowMs = Date.now();
  const entry = loginBuckets.get(key);
  if (!entry || nowMs - entry.start > 15 * 60 * 1000) {
    loginBuckets.set(key, { start: nowMs, count: 1 });
    if (loginBuckets.size > 10000) loginBuckets.clear();
    return true;
  }
  entry.count += 1;
  return entry.count <= 30;
}

async function adminCount() {
  const row = await db.one('SELECT COUNT(*) AS n FROM admin_users');
  return Number(row.n || 0);
}

async function logLogin(userId, identifier, req, success, reason) {
  await db.query(
    'INSERT INTO login_history (id, user_id, identifier, ip, user_agent, success, reason, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
    [sec.uuid(), userId || null, String(identifier || '').slice(0, 190), req.ip || null,
      String(req.get('user-agent') || '').slice(0, 250), success ? 1 : 0, reason || null, sec.now()]
  );
}

function validEmail(value) {
  return /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(String(value || ''));
}

// ---------- First-run setup ----------
router.get('/setup', wrap(async (req, res) => {
  const count = await adminCount();
  if (count > 0) {
    return res.status(410).send(authLayout({ title: 'Setup closed', body: `<h1>Setup is closed</h1><p class="muted">An administrator already exists. The first-run setup route is permanently disabled.</p><p><a href="/login">Go to login</a></p>` }));
  }
  if (!config.setupToken) {
    return res.status(503).send(authLayout({ title: 'Setup token needed', body: `<h1>Setup token needed</h1><p class="muted">Set <code>DIAGNOSTICS_SETUP_TOKEN</code> in the server environment, restart the service, then open this page again. The token is never shown in the browser or source code.</p>` }));
  }
  const token = au.formToken(req, res);
  res.send(authLayout({
    title: 'First administrator setup',
    body: `<h1>Create the first administrator</h1>
      <p class="muted small">This page works only once, and only with the server setup token.</p>
      ${flash(req.query)}
      <form method="post" action="/setup">
        <input type="hidden" name="_csrf" value="${e(token)}">
        <label>Setup token</label><input type="password" name="setupToken" required autocomplete="off">
        <label>Full name</label><input name="fullName" required maxlength="120">
        <label>Email</label><input type="email" name="email" required maxlength="190">
        <label>Username</label><input name="username" required maxlength="32" pattern="[A-Za-z0-9_.-]{3,32}">
        <label>Password (at least 12 characters)</label><input type="password" name="password" minlength="12" required autocomplete="new-password">
        <label>Confirm password</label><input type="password" name="passwordConfirm" minlength="12" required autocomplete="new-password">
        <button type="submit">Create administrator</button>
      </form>`
  }));
}));

router.post('/setup', wrap(async (req, res) => {
  const fail = msg => res.redirect(`/setup?error=${encodeURIComponent(msg)}`);
  if (!au.verifyFormToken(req, null, req.body._csrf)) return fail('The form expired. Reload the page and try again.');
  if (!config.setupToken) return fail('Setup is not configured on the server.');
  const count = await adminCount();
  if (count > 0) return fail('Setup is already closed.');
  if (!sec.safeEqual(String(req.body.setupToken || ''), config.setupToken)) return fail('The setup token is not correct.');
  const fullName = String(req.body.fullName || '').trim();
  const email = String(req.body.email || '').trim().toLowerCase();
  const username = String(req.body.username || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  const confirm = String(req.body.passwordConfirm || '');
  if (fullName.length < 2 || fullName.length > 120) return fail('Enter your full name.');
  if (!validEmail(email)) return fail('Enter a valid email address.');
  if (!/^[a-z0-9_.-]{3,32}$/.test(username)) return fail('Username must be 3 to 32 letters, numbers, dot, dash or underscore.');
  if (password.length < 12) return fail('The password must have at least 12 characters.');
  if (password !== confirm) return fail('The two passwords do not match.');
  const nowIso = sec.now();
  const id = sec.uuid();
  try {
    await db.query(
      `INSERT INTO admin_users (id, full_name, email, username, password_hash, role, status, recovery_codes, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, 'super_admin', 'active', '[]', ?, ?)`,
      [id, fullName, email, username, sec.hashPassword(password), nowIso, nowIso]
    );
  } catch (err) {
    return fail('Could not create the administrator. An account may already exist.');
  }
  await au.writeAudit({ id, email }, 'admin.bootstrap_created', 'admin_user', id, { username }, req.ip);
  res.redirect('/login?message=' + encodeURIComponent('Administrator created. Sign in to set up two-factor authentication.'));
}));

// ---------- Login ----------
router.get('/login', wrap(async (req, res) => {
  if (await adminCount() === 0) return res.redirect('/setup');
  const token = au.formToken(req, res);
  res.send(authLayout({
    title: 'Administrator login',
    body: `<h1>Administrator login</h1>
      ${flash(req.query)}
      <form method="post" action="/login">
        <input type="hidden" name="_csrf" value="${e(token)}">
        <label>Username or email</label><input name="identifier" required autocomplete="username">
        <label>Password</label><input type="password" name="password" required autocomplete="current-password">
        <button type="submit">Sign in</button>
      </form>
      <p class="small muted" style="margin-top:12px"><a href="/forgot-password">Recover access with a recovery code</a></p>`
  }));
}));

router.post('/login', wrap(async (req, res) => {
  const fail = (msg, code = 400) => {
    res.status(code);
    const token = au.formToken(req, res);
    return res.send(authLayout({
      title: 'Administrator login',
      body: `<h1>Administrator login</h1><div class="error">${e(msg)}</div>
        <form method="post" action="/login">
          <input type="hidden" name="_csrf" value="${e(token)}">
          <label>Username or email</label><input name="identifier" value="${e(req.body.identifier || '')}" required autocomplete="username">
          <label>Password</label><input type="password" name="password" required autocomplete="current-password">
          <button type="submit">Sign in</button>
        </form>`
    }));
  };
  if (!loginRateOk(`ip:${req.ip}`) || !loginRateOk(`id:${String(req.body.identifier || '').toLowerCase()}`)) {
    return fail('Too many sign-in attempts. Wait 15 minutes and try again.', 429);
  }
  if (!au.verifyFormToken(req, null, req.body._csrf)) return fail('The form expired. Reload the page and try again.');
  const identifier = String(req.body.identifier || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  const user = await db.one('SELECT * FROM admin_users WHERE email = ? OR username = ?', [identifier, identifier]);
  if (!user) {
    await logLogin(null, identifier, req, false, 'unknown_account');
    return fail('The username or password is not correct.');
  }
  if (user.status !== 'active') {
    await logLogin(user.id, identifier, req, false, 'inactive');
    return fail('This administrator account is not active.');
  }
  if (user.locked_until && user.locked_until > sec.now()) {
    await logLogin(user.id, identifier, req, false, 'locked');
    return fail('This account is locked for a short time after failed sign-in attempts. Try again later.', 429);
  }
  if (!sec.verifyPassword(password, user.password_hash)) {
    const attempts = Number(user.failed_attempts || 0) + 1;
    const lockedUntil = attempts >= 5 ? new Date(Date.now() + 15 * 60 * 1000).toISOString() : null;
    await db.query('UPDATE admin_users SET failed_attempts = ?, locked_until = ?, updated_at = ? WHERE id = ?',
      [attempts >= 5 ? 0 : attempts, lockedUntil, sec.now(), user.id]);
    await logLogin(user.id, identifier, req, false, 'bad_password');
    return fail('The username or password is not correct.');
  }
  if (!user.totp_enabled) {
    // Mandatory 2FA: create or reuse the pending authenticator secret.
    if (!user.totp_secret_enc) {
      await db.query('UPDATE admin_users SET totp_secret_enc = ?, updated_at = ? WHERE id = ?',
        [sec.encrypt(sec.generateTotpSecret()), sec.now(), user.id]);
    }
    await au.createSession(req, res, user.id, 'partial');
    await logLogin(user.id, identifier, req, true, 'password_ok_2fa_setup');
    return res.redirect('/security/2fa/setup');
  }
  await au.createSession(req, res, user.id, 'partial');
  await logLogin(user.id, identifier, req, true, 'password_ok_2fa_needed');
  return res.redirect('/login/2fa');
}));

router.get('/login/2fa', wrap(async (req, res) => {
  const auth = await au.getAuth(req);
  if (!auth || auth.session.stage !== 'partial') return res.redirect('/login');
  res.send(authLayout({
    title: 'Two-factor code',
    body: `<h1>Two-factor authentication</h1>
      <p class="muted small">Enter the 6-digit code from your authenticator app, or one recovery code.</p>
      ${flash(req.query)}
      <form method="post" action="/login/2fa">
        <input type="hidden" name="_csrf" value="${e(auth.session.csrf_token)}">
        <label>Authenticator code or recovery code</label><input name="code" required autocomplete="one-time-code">
        <button type="submit">Verify</button>
      </form>`
  }));
}));

router.post('/login/2fa', wrap(async (req, res) => {
  const auth = await au.getAuth(req);
  if (!auth || auth.session.stage !== 'partial') return res.redirect('/login');
  if (!au.verifyFormToken(req, auth, req.body._csrf)) return res.redirect('/login/2fa?error=' + encodeURIComponent('The form expired. Try again.'));
  if (!loginRateOk(`2fa:${auth.user.id}`)) return res.redirect('/login/2fa?error=' + encodeURIComponent('Too many attempts. Wait 15 minutes.'));
  const user = auth.user;
  const code = String(req.body.code || '').trim();
  const secret = user.totp_secret_enc ? sec.decrypt(user.totp_secret_enc) : null;
  let ok = Boolean(secret && sec.verifyTotp(secret, code));
  if (!ok && code.length >= 8) {
    const consumed = sec.consumeRecoveryCode(user.recovery_codes, code);
    if (consumed.ok) {
      ok = true;
      await db.query('UPDATE admin_users SET recovery_codes = ?, updated_at = ? WHERE id = ?', [JSON.stringify(consumed.remaining), sec.now(), user.id]);
      await au.writeAudit(user, 'admin.recovery_code_used', 'admin_user', user.id, {}, req.ip);
    }
  }
  if (!ok) {
    await logLogin(user.id, user.username, req, false, 'bad_2fa');
    return res.redirect('/login/2fa?error=' + encodeURIComponent('That code did not match.'));
  }
  await au.promoteSession(auth.session.id, 'full');
  await db.query('UPDATE admin_users SET last_login_at = ?, failed_attempts = 0, locked_until = NULL, updated_at = ? WHERE id = ?',
    [sec.now(), sec.now(), user.id]);
  await logLogin(user.id, user.username, req, true, '2fa_ok');
  await au.writeAudit(user, 'admin.login', 'admin_user', user.id, {}, req.ip);
  return res.redirect('/dashboard');
}));

router.get('/security/2fa/setup', wrap(async (req, res) => {
  const auth = await au.getAuth(req);
  if (!auth || auth.session.stage !== 'partial') return res.redirect('/login');
  if (auth.user.totp_enabled) {
    await au.promoteSession(auth.session.id, 'full');
    return res.redirect('/dashboard');
  }
  let secret = auth.user.totp_secret_enc ? sec.decrypt(auth.user.totp_secret_enc) : null;
  if (!secret) {
    secret = sec.generateTotpSecret();
    await db.query('UPDATE admin_users SET totp_secret_enc = ?, updated_at = ? WHERE id = ?', [sec.encrypt(secret), sec.now(), auth.user.id]);
  }
  const uri = sec.totpUri('Nexuzy Diagnostics', auth.user.email, secret);
  res.send(authLayout({
    title: 'Set up two-factor authentication',
    body: `<h1>Set up two-factor authentication</h1>
      <p class="muted small">Two-factor authentication is required for every administrator. Add this key to your authenticator app, then enter the 6-digit code.</p>
      ${flash(req.query)}
      <div class="panel"><div class="small muted">Manual key</div><code style="font-size:14px;letter-spacing:1px">${e(secret.replace(/(.{4})/g, '$1 ').trim())}</code>
      <div class="small muted" style="margin-top:8px">Setup link</div><code style="word-break:break-all">${e(uri)}</code></div>
      <form method="post" action="/security/2fa/setup">
        <input type="hidden" name="_csrf" value="${e(auth.session.csrf_token)}">
        <label>6-digit code from the app</label><input name="code" required inputmode="numeric" autocomplete="one-time-code">
        <button type="submit">Turn on two-factor authentication</button>
      </form>`
  }));
}));

router.post('/security/2fa/setup', wrap(async (req, res) => {
  const auth = await au.getAuth(req);
  if (!auth || auth.session.stage !== 'partial') return res.redirect('/login');
  if (!au.verifyFormToken(req, auth, req.body._csrf)) return res.redirect('/security/2fa/setup?error=' + encodeURIComponent('The form expired. Try again.'));
  const user = auth.user;
  if (!user.totp_secret_enc) return res.redirect('/security/2fa/setup');
  const secret = sec.decrypt(user.totp_secret_enc);
  if (!secret || !sec.verifyTotp(secret, String(req.body.code || ''))) {
    return res.redirect('/security/2fa/setup?error=' + encodeURIComponent('That code did not match. Check the phone clock and try the current code.'));
  }
  const codes = sec.generateRecoveryCodes(10);
  const hashes = codes.map(sec.hashRecoveryCode);
  await db.query('UPDATE admin_users SET totp_enabled = 1, recovery_codes = ?, last_login_at = ?, failed_attempts = 0, locked_until = NULL, updated_at = ? WHERE id = ?',
    [JSON.stringify(hashes), sec.now(), sec.now(), user.id]);
  await au.promoteSession(auth.session.id, 'full');
  await logLogin(user.id, user.username, req, true, '2fa_enabled');
  await au.writeAudit(user, 'admin.2fa_enabled', 'admin_user', user.id, {}, req.ip);
  res.send(authLayout({
    title: 'Recovery codes',
    body: `<h1>Two-factor authentication is on</h1>
      <p class="muted small">Save these recovery codes now. They are shown only once. Each code works once.</p>
      <div class="panel"><pre>${e(codes.join('\n'))}</pre></div>
      <p><a href="/dashboard">Open the dashboard</a></p>`
  }));
}));

// ---------- Password recovery with a recovery code ----------
router.get('/forgot-password', wrap(async (req, res) => {
  const token = au.formToken(req, res);
  res.send(authLayout({
    title: 'Recover access',
    body: `<h1>Recover access</h1>
      <p class="muted small">Use one recovery code to set a new password. Recovery codes are created when you set up two-factor authentication. Passwords are never sent by email.</p>
      ${flash(req.query)}
      <form method="post" action="/forgot-password">
        <input type="hidden" name="_csrf" value="${e(token)}">
        <label>Username or email</label><input name="identifier" required>
        <label>Recovery code</label><input name="recoveryCode" required autocomplete="off">
        <label>New password (at least 12 characters)</label><input type="password" name="password" minlength="12" required autocomplete="new-password">
        <label>Confirm new password</label><input type="password" name="passwordConfirm" minlength="12" required autocomplete="new-password">
        <button type="submit">Set new password</button>
      </form>`
  }));
}));

router.post('/forgot-password', wrap(async (req, res) => {
  const fail = msg => res.redirect('/forgot-password?error=' + encodeURIComponent(msg));
  if (!loginRateOk(`forgot:${req.ip}`)) return fail('Too many attempts. Wait 15 minutes.');
  if (!au.verifyFormToken(req, null, req.body._csrf)) return fail('The form expired. Reload and try again.');
  const identifier = String(req.body.identifier || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  const confirm = String(req.body.passwordConfirm || '');
  if (password.length < 12) return fail('The password must have at least 12 characters.');
  if (password !== confirm) return fail('The two passwords do not match.');
  const user = await db.one('SELECT * FROM admin_users WHERE email = ? OR username = ?', [identifier, identifier]);
  if (!user || user.status !== 'active') return fail('The details did not match an active account.');
  const consumed = sec.consumeRecoveryCode(user.recovery_codes, req.body.recoveryCode);
  if (!consumed.ok) {
    await logLogin(user.id, identifier, req, false, 'bad_recovery_code');
    return fail('The details did not match an active account.');
  }
  await db.query('UPDATE admin_users SET password_hash = ?, recovery_codes = ?, totp_enabled = 0, failed_attempts = 0, locked_until = NULL, updated_at = ? WHERE id = ?',
    [sec.hashPassword(password), JSON.stringify(consumed.remaining), sec.now(), user.id]);
  await au.revokeAllSessions(user.id);
  await logLogin(user.id, identifier, req, true, 'password_reset_recovery_code');
  await au.writeAudit(user, 'admin.password_reset_recovery_code', 'admin_user', user.id, {}, req.ip);
  res.redirect('/login?message=' + encodeURIComponent('Password changed. Sign in and set up two-factor authentication again.'));
}));

// ---------- Logout ----------
router.post('/logout', wrap(async (req, res) => {
  const auth = await au.getAuth(req);
  if (!auth) return res.redirect('/login');
  if (!au.verifyFormToken(req, auth, req.body._csrf)) return res.redirect('/dashboard');
  await au.destroySession(req, res);
  await au.writeAudit(auth.user, 'admin.logout', 'admin_user', auth.user.id, {}, req.ip);
  res.redirect('/login?message=' + encodeURIComponent('You are signed out.'));
}));

router.post('/logout-all', wrap(async (req, res) => {
  const auth = await au.getAuth(req);
  if (!auth) return res.redirect('/login');
  if (!au.verifyFormToken(req, auth, req.body._csrf)) return res.redirect('/settings');
  await au.revokeAllSessions(auth.user.id);
  await au.destroySession(req, res);
  await au.writeAudit(auth.user, 'admin.logout_all', 'admin_user', auth.user.id, {}, req.ip);
  res.redirect('/login?message=' + encodeURIComponent('All sessions were ended.'));
}));

module.exports = { router, wrap, validEmail, logLogin, adminCount };
