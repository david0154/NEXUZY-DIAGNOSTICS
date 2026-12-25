const express = require('express');
const db = require('./db');
const sec = require('./security');
const au = require('./auth');
const V = require('./views');
const api = require('./api');
const { wrap } = require('./web-auth');
const { e, layout, badge, csrf, flash } = V;

const router = express.Router();
router.use(express.urlencoded({ extended: false, limit: '100kb' }));

const PERMISSION_BY_NAV = Object.fromEntries(V.NAV.map(([href, , perm]) => [href, perm]));

function render(req, res, title, active, body) {
  res.send(layout({
    title, active, auth: req.auth, body: `${flash(req.query)}${body}`
  }));
}

function can(permission) {
  return (req, res, next) => {
    if (!au.can(req.auth.user.role, permission)) return res.status(403).send('Forbidden: your role cannot do this action.');
    return next();
  };
}

function csrfOk(req, res, fallback) {
  if (au.verifyFormToken(req, req.auth, req.body._csrf)) return true;
  res.redirect(`${fallback}?error=${encodeURIComponent('The form expired. Reload the page and try again.')}`);
  return false;
}

function onlineCutoff() {
  return new Date(Date.now() - 15 * 60 * 1000).toISOString();
}

function isOnline(inst) {
  return Boolean(inst.last_heartbeat_at && inst.last_heartbeat_at >= onlineCutoff());
}

function qs(obj) {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(obj)) if (v !== undefined && v !== null && v !== '') p.set(k, v);
  const s = p.toString();
  return s ? `?${s}` : '';
}

function hidden(obj) {
  return Object.entries(obj).filter(([, v]) => v).map(([k, v]) => `<input type="hidden" name="${e(k)}" value="${e(v)}">`).join('');
}

// ---------- Dashboard ----------
router.get('/dashboard', au.requireAuth('dashboard.view'), wrap(async (req, res) => {
  const cutoff = onlineCutoff();
  const [hotels, installations, evCounts, openFindings, notifCount] = await Promise.all([
    db.one('SELECT COUNT(*) AS n FROM hotels'),
    db.query('SELECT * FROM installations'),
    db.query('SELECT severity, status, COUNT(*) AS n FROM diagnostic_events GROUP BY severity, status'),
    db.one("SELECT COUNT(*) AS n FROM security_findings WHERE status NOT IN ('resolved','false_positive','accepted_risk')"),
    db.one("SELECT COUNT(*) AS n FROM notifications WHERE status = 'open'")
  ]);
  const totalInst = installations.length;
  const pms = installations.filter(i => i.product === 'pms').length;
  const booking = installations.filter(i => i.product === 'booking').length;
  const online = installations.filter(isOnline).length;
  const counts = { critical: 0, high: 0 };
  let activeEvents = 0;
  let resolvedEvents = 0;
  for (const row of evCounts) {
    const n = Number(row.n || 0);
    const resolved = row.status === 'resolved' || row.status === 'false_positive';
    if (resolved) resolvedEvents += n;
    else {
      activeEvents += n;
      if (row.severity === 'critical' || row.severity === 'high') counts[row.severity] += n;
    }
  }
  const crashGroups = await db.query(
    `SELECT fingerprint, MAX(error_title) AS title, MAX(product) AS product, SUM(occurrence_count) AS occurrences,
            COUNT(DISTINCT hotel_id) AS hotels, COUNT(DISTINCT installation_id) AS installations, MAX(last_seen_at) AS last_seen
     FROM crash_reports WHERE status NOT IN ('resolved','false_positive') GROUP BY fingerprint ORDER BY occurrences DESC LIMIT 6`
  );
  // One placeholder only: PostgreSQL requires the GROUP BY expression to match
  // the selected expression exactly. Two placeholders become $1 and $2, which
  // look different to PostgreSQL and cause an error.
  const versions = await db.query(
    `SELECT product, version, COUNT(*) AS installations FROM (
       SELECT product, COALESCE(app_version, ?) AS version FROM installations
     ) v GROUP BY product, version ORDER BY product, version`,
    ['unknown']
  );
  const latest = await db.query("SELECT * FROM diagnostic_events WHERE status NOT IN ('resolved','false_positive') ORDER BY created_at DESC LIMIT 8");
  const cards = [
    [hotels.n, 'Total hotels'], [totalInst, 'Installations'], [pms, 'PMS installations'],
    [booking, 'Website installations'], [online, 'Online (15 min)'], [totalInst - online, 'Offline'],
    [activeEvents, 'Active issues'], [resolvedEvents, 'Resolved issues'],
    [counts.critical, 'Critical errors'], [counts.high, 'High-severity errors'],
    [openFindings.n, 'Open security findings'], [notifCount.n, 'Open notifications']
  ].map(([n, l]) => `<div class="card"><div class="n">${e(n)}</div><div class="l">${e(l)}</div></div>`).join('');

  const body = `
    <h1>Overview</h1>
    <div class="cards">${cards}</div>
    <div class="two">
      <div><h2>Recent crash groups</h2>
        <table><tr><th>Crash</th><th>Product</th><th>Occurrences</th><th>Hotels</th><th>Installations</th><th>Last seen</th></tr>
        ${crashGroups.map(g => `<tr><td><a href="/crashes/${e(g.fingerprint)}">${e(g.title)}</a></td><td>${e(String(g.product || '').toUpperCase())}</td>
          <td>${e(g.occurrences)}</td><td>${e(g.hotels)}</td><td>${e(g.installations)}</td><td class="small muted">${e(g.last_seen)}</td></tr>`).join('') || '<tr><td colspan="6" class="muted">No crashes yet.</td></tr>'}
        </table></div>
      <div><h2>Version distribution</h2>
        <table><tr><th>Product</th><th>Version</th><th>Installations</th></tr>
        ${versions.map(v => `<tr><td>${e(String(v.product).toUpperCase())}</td><td>${e(v.version)}</td><td>${e(v.installations)}</td></tr>`).join('') || '<tr><td colspan="3" class="muted">No installations yet.</td></tr>'}
        </table></div>
    </div>
    <h2>Latest diagnostic activity</h2>
    <table><tr><th>Time</th><th>Product</th><th>Severity</th><th>Title</th><th>Module</th><th>Occurrences</th></tr>
    ${latest.map(ev => `<tr><td class="small muted">${e(ev.last_seen_at)}</td><td>${e(String(ev.product).toUpperCase())}</td><td>${badge(ev.severity)}</td>
      <td>${e(ev.title)}</td><td>${e(ev.module || '')}</td><td>${e(ev.occurrence_count)}</td></tr>`).join('') || '<tr><td colspan="6" class="muted">No diagnostic events yet.</td></tr>'}
    </table>`;
  render(req, res, 'Overview', '/dashboard', body);
}));

// ---------- Hotels ----------
router.get('/hotels', au.requireAuth('hotels.view'), wrap(async (req, res) => {
  const hotels = await db.query('SELECT * FROM hotels ORDER BY created_at DESC LIMIT 300');
  const insts = await db.query('SELECT hotel_id, COUNT(*) AS n, SUM(CASE WHEN last_heartbeat_at >= ? THEN 1 ELSE 0 END) AS online FROM installations GROUP BY hotel_id', [onlineCutoff()]);
  const byHotel = {};
  for (const row of insts) byHotel[row.hotel_id] = { n: Number(row.n || 0), online: Number(row.online || 0) };
  const manage = au.can(req.auth.user.role, 'hotels.manage');
  const body = `
    <h1>Hotels</h1>
    ${manage ? `<div class="panel"><h2 style="margin-top:0">Register hotel master identity</h2>
      <form method="post" action="/hotels/create">${csrf(req.auth)}
        <div class="filters">
          <div><label>Hotel code (for example NEX-10001)</label><input name="hotelCode" required pattern="[A-Za-z0-9-]{3,32}"></div>
          <div><label>Hotel name</label><input name="name" required maxlength="200"></div>
          <div><label>Owner name</label><input name="ownerName" required maxlength="160"></div>
          <div><label>Owner email</label><input type="email" name="ownerEmail" required maxlength="190"></div>
          <div><label>Phone</label><input name="phone" maxlength="40"></div>
          <div><label>City</label><input name="city" maxlength="80"></div>
          <div><label>Country</label><input name="country" maxlength="80"></div>
        </div>
        <label style="display:inline"><input type="checkbox" name="newHotel" value="1" checked> New hotel (create master record now)</label>
        <button type="submit">Create hotel</button>
      </form></div>` : ''}
    <p class="small muted">Hotel contact details come from the installation during enrollment and heartbeat, or from an administrator with Edit. Blank fields are shown as "Not set". Saved values are never overwritten by an installation.</p>
    <table><tr><th>Hotel code</th><th>Hotel name</th><th>Owner / manager</th><th>Email</th><th>Phone</th><th>City</th><th>Country</th><th>Installations</th><th>Online</th><th>Status</th><th>Registered</th></tr>
    ${hotels.map(h => {
      const stat = byHotel[h.id] || { n: 0, online: 0 };
      const owner = h.owner_name && h.owner_name !== '-' ? h.owner_name : '';
      const email = h.owner_email && h.owner_email !== 'unknown@invalid' ? h.owner_email : '';
      const val = (value) => value ? e(value) : '<span class="muted">Not set</span>';
      return `<tr><td><code>${e(h.hotel_code)}</code></td><td>${e(h.name)}<div class="small muted">${e(h.id)}</div></td>
        <td>${val(owner)}</td><td class="small">${val(email)}</td>
        <td class="small">${val(h.phone)}</td><td class="small">${val(h.city)}</td><td class="small">${val(h.country)}</td>
        <td>${e(stat.n)}</td><td>${e(stat.online)}</td><td>${badge(h.status)}${manage ? ` <a class="small" href="/hotels/${e(h.id)}/edit">Edit</a>` : ''}</td><td class="small muted">${e(h.created_at)}</td></tr>`;
    }).join('') || '<tr><td colspan="11" class="muted">No hotels yet. Create one, then create an enrollment token in Settings. New installations enroll automatically.</td></tr>'}
    </table>`;
  render(req, res, 'Hotels', '/hotels', body);
}));

router.post('/hotels/create', au.requireAuth('hotels.manage'), wrap(async (req, res) => {
  if (!csrfOk(req, res, '/hotels')) return;
  const code = String(req.body.hotelCode || '').trim().toUpperCase();
  const name = String(req.body.name || '').trim();
  const ownerName = String(req.body.ownerName || '').trim();
  const ownerEmail = String(req.body.ownerEmail || '').trim().toLowerCase();
  if (!/^[A-Z0-9][A-Z0-9-]{2,31}$/.test(code)) return res.redirect('/hotels?error=' + encodeURIComponent('Hotel code must be 3 to 32 letters, numbers or dashes.'));
  if (!name || !ownerName || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(ownerEmail)) return res.redirect('/hotels?error=' + encodeURIComponent('Name, owner name and a valid owner email are required.'));
  const existing = await db.one('SELECT id FROM hotels WHERE hotel_code = ?', [code]);
  if (existing) return res.redirect('/hotels?error=' + encodeURIComponent('That hotel code already exists.'));
  const nowIso = sec.now();
  const id = sec.uuid();
  await db.query(
    `INSERT INTO hotels (id, hotel_code, name, owner_name, owner_email, phone, city, country, status, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)`,
    [id, code, name.slice(0, 200), ownerName.slice(0, 160), ownerEmail, String(req.body.phone || '').slice(0, 40),
      String(req.body.city || '').slice(0, 80), String(req.body.country || '').slice(0, 80), nowIso, nowIso]
  );
  await au.writeAudit(req.auth.user, 'hotel.created', 'hotel', id, { hotelCode: code, name }, req.ip);
  res.redirect(`/hotels?message=${encodeURIComponent('Hotel created. Create an enrollment token in Settings to connect installations.')}`);
}));

router.get('/hotels/:id/edit', au.requireAuth('hotels.manage'), wrap(async (req, res) => {
  const hotel = await db.one('SELECT * FROM hotels WHERE id = ?', [req.params.id]);
  if (!hotel) return res.redirect('/hotels?error=' + encodeURIComponent('Hotel not found.'));
  const ownerName = hotel.owner_name === '-' ? '' : (hotel.owner_name || '');
  const ownerEmail = hotel.owner_email === 'unknown@invalid' ? '' : (hotel.owner_email || '');
  const body = `
    <h1>Edit hotel ${e(hotel.hotel_code)}</h1>
    <p class="small muted">Contact details saved here are shown on the Hotels page. An installation can fill blank fields during enrollment, but it never overwrites values you save here.</p>
    <div class="panel"><form method="post" action="/hotels/${e(hotel.id)}/update">${csrf(req.auth)}
      <div class="filters">
        <div><label>Hotel name</label><input name="name" required maxlength="200" value="${e(hotel.name || '')}"></div>
        <div><label>Owner or manager name</label><input name="ownerName" maxlength="160" value="${e(ownerName)}"></div>
        <div><label>Contact email</label><input type="email" name="ownerEmail" maxlength="190" value="${e(ownerEmail)}"></div>
        <div><label>Phone</label><input name="phone" maxlength="40" value="${e(hotel.phone || '')}"></div>
        <div><label>City</label><input name="city" maxlength="80" value="${e(hotel.city || '')}"></div>
        <div><label>Country</label><input name="country" maxlength="80" value="${e(hotel.country || '')}"></div>
      </div>
      <button type="submit">Save hotel details</button> <a class="btn secondary" href="/hotels">Cancel</a>
    </form></div>`;
  render(req, res, 'Edit hotel', '/hotels', body);
}));

router.post('/hotels/:id/update', au.requireAuth('hotels.manage'), wrap(async (req, res) => {
  if (!csrfOk(req, res, '/hotels')) return;
  const hotel = await db.one('SELECT * FROM hotels WHERE id = ?', [req.params.id]);
  if (!hotel) return res.redirect('/hotels?error=' + encodeURIComponent('Hotel not found.'));
  const clean = (value, max) => String(value || '').trim().slice(0, max);
  const name = clean(req.body.name, 200);
  const ownerName = clean(req.body.ownerName, 160) || '-';
  const ownerEmail = clean(req.body.ownerEmail, 190).toLowerCase();
  if (!name) return res.redirect(`/hotels/${hotel.id}/edit?error=` + encodeURIComponent('Hotel name is required.'));
  if (ownerEmail && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(ownerEmail)) return res.redirect(`/hotels/${hotel.id}/edit?error=` + encodeURIComponent('Enter a valid email address.'));
  await db.query(
    'UPDATE hotels SET name = ?, owner_name = ?, owner_email = ?, phone = ?, city = ?, country = ?, updated_at = ? WHERE id = ?',
    [name, ownerName, ownerEmail || 'unknown@invalid', clean(req.body.phone, 40) || null, clean(req.body.city, 80) || null,
      clean(req.body.country, 80) || null, sec.now(), hotel.id]
  );
  await au.writeAudit(req.auth.user, 'hotel.updated', 'hotel', hotel.id, { name }, req.ip);
  res.redirect('/hotels?message=' + encodeURIComponent('Hotel details saved.'));
}));

router.post('/hotels/:id/status', au.requireAuth('hotels.manage'), wrap(async (req, res) => {
  if (!csrfOk(req, res, '/hotels')) return;
  const status = ['active', 'suspended'].includes(req.body.status) ? req.body.status : null;
  const hotel = await db.one('SELECT * FROM hotels WHERE id = ?', [req.params.id]);
  if (!hotel || !status) return res.redirect('/hotels?error=' + encodeURIComponent('Hotel or status is not valid.'));
  await db.query('UPDATE hotels SET status = ?, updated_at = ? WHERE id = ?', [status, sec.now(), hotel.id]);
  await au.writeAudit(req.auth.user, 'hotel.status_changed', 'hotel', hotel.id, { status }, req.ip);
  res.redirect('/hotels?message=' + encodeURIComponent(`Hotel is now ${status}.`));
}));

// ---------- Installations ----------
router.get('/installations', au.requireAuth('installations.view'), wrap(async (req, res) => {
  // Merge duplicate rows for the same host before the list is shown, so the
  // page never shows old duplicate installations for one website or PMS.
  await api.consolidateAllInstallations();
  const rows = await db.query(
    `SELECT i.*, h.name AS hotel_name, h.hotel_code, h.owner_email AS hotel_email, h.phone AS hotel_phone,
            h.city AS hotel_city, h.country AS hotel_country
     FROM installations i LEFT JOIN hotels h ON h.id = i.hotel_id
     ORDER BY i.created_at DESC LIMIT 500`
  );
  const manage = au.can(req.auth.user.role, 'installations.manage');
  const body = `
    <h1>Installations</h1>
    <p class="muted small">Every PMS and website installation has its own UUID and credential. Revoking one installation does not affect others.</p>
    <table><tr><th>Installation</th><th>Hotel</th><th>Product</th><th>Version / Runtime</th><th>OS</th><th>Last heartbeat</th><th>Credential</th><th>Status</th>${manage ? '<th>Actions</th>' : ''}</tr>
    ${rows.map(i => `<tr>
      <td>${e(i.name || '')}<div class="small muted">${e(i.id)}</div></td>
      <td>${e(i.hotel_name || '')}<div class="small muted">${e(i.hotel_code || '')}</div>
        <div class="small muted">${e([i.hotel_email && i.hotel_email !== 'unknown@invalid' ? i.hotel_email : '', i.hotel_phone || '', i.hotel_city || '', i.hotel_country || ''].filter(Boolean).join(' · ') || 'No hotel contact yet')}</div></td>
      <td>${e(String(i.product).toUpperCase())}<div class="small muted">${e(i.environment || '')} ${e(i.domain || '')}</div></td>
      <td>${e(i.app_version || 'unknown')}<div class="small muted">${e(i.runtime_version || '')}</div></td>
      <td class="small">${e(i.os || '')} ${e(i.arch || '')}</td>
      <td class="small">${e(i.last_heartbeat_at || 'never')}<div>${badge(isOnline(i) ? 'online' : 'offline')}</div></td>
      <td>${badge(i.credential_status)}</td><td>${badge(i.status)}</td>
      ${manage ? `<td>
        ${i.status === 'active' && i.credential_status === 'active'
          ? `<form class="inline" method="post" action="/installations/${e(i.id)}/status">${csrf(req.auth)}<input type="hidden" name="status" value="suspended"><button class="secondary" style="margin:0;padding:4px 8px;font-size:11px">Suspend</button></form>`
          : `<form class="inline" method="post" action="/installations/${e(i.id)}/status">${csrf(req.auth)}<input type="hidden" name="status" value="active"><button class="secondary" style="margin:0;padding:4px 8px;font-size:11px">Activate</button></form>`}
        ${i.status !== 'revoked' || i.credential_status !== 'revoked' ? `<form class="inline" method="post" action="/installations/${e(i.id)}/revoke" onsubmit="return confirm('Revoke this installation? Its credential stops working immediately.')">${csrf(req.auth)}<button class="danger" style="margin:0;padding:4px 8px;font-size:11px">Revoke</button></form>` : ''}
      </td>` : ''}
    </tr>`).join('') || `<tr><td colspan="${manage ? 9 : 8}" class="muted">No installations registered yet.</td></tr>`}
    </table>`;
  render(req, res, 'Installations', '/installations', body);
}));

router.post('/installations/:id/status', au.requireAuth('installations.manage'), wrap(async (req, res) => {
  if (!csrfOk(req, res, '/installations')) return;
  const status = ['active', 'suspended'].includes(req.body.status) ? req.body.status : null;
  const inst = await db.one('SELECT * FROM installations WHERE id = ?', [req.params.id]);
  if (!inst || !status) return res.redirect('/installations?error=' + encodeURIComponent('Installation or status is not valid.'));
  const nowIso = sec.now();
  if (status === 'active') {
    // Reactivation must restore both the installation row and the newest
    // credential. Revoking or suspending changed credential_status, so only
    // changing installation.status left every signed request rejected.
    const latest = await db.one(
      'SELECT id FROM installation_credentials WHERE installation_id = ? ORDER BY created_at DESC LIMIT 1',
      [inst.id]
    );
    if (latest) {
      await db.query(
        "UPDATE installation_credentials SET status = 'revoked', revoked_at = COALESCE(revoked_at, ?) WHERE installation_id = ? AND id <> ? AND status <> 'revoked'",
        [nowIso, inst.id, latest.id]
      );
      await db.query("UPDATE installation_credentials SET status = 'active', revoked_at = NULL, rotated_at = NULL WHERE id = ?", [latest.id]);
      await db.query("UPDATE installations SET status = 'active', credential_status = 'active', updated_at = ? WHERE id = ?", [nowIso, inst.id]);
    } else {
      await db.query("UPDATE installations SET status = 'active', credential_status = 'suspended', updated_at = ? WHERE id = ?", [nowIso, inst.id]);
    }
  } else {
    await db.query("UPDATE installations SET status = 'suspended', credential_status = 'suspended', updated_at = ? WHERE id = ?", [nowIso, inst.id]);
    await db.query("UPDATE installation_credentials SET status = 'suspended' WHERE installation_id = ? AND status = 'active'", [inst.id]);
  }
  await au.writeAudit(req.auth.user, 'installation.status_changed', 'installation', inst.id, { status }, req.ip);
  res.redirect('/installations?message=' + encodeURIComponent(`Installation is now ${status}.`));
}));

router.post('/installations/:id/revoke', au.requireAuth('installations.manage'), wrap(async (req, res) => {
  if (!csrfOk(req, res, '/installations')) return;
  const inst = await db.one('SELECT * FROM installations WHERE id = ?', [req.params.id]);
  if (!inst) return res.redirect('/installations?error=' + encodeURIComponent('Installation not found.'));
  const nowIso = sec.now();
  await db.query("UPDATE installations SET status = 'revoked', credential_status = 'revoked', updated_at = ? WHERE id = ?", [nowIso, inst.id]);
  await db.query("UPDATE installation_credentials SET status = 'revoked', revoked_at = ? WHERE installation_id = ? AND status <> 'revoked'", [nowIso, inst.id]);
  await au.writeAudit(req.auth.user, 'installation.revoked', 'installation', inst.id, { product: inst.product }, req.ip);
  res.redirect('/installations?message=' + encodeURIComponent('Installation revoked. Its credential no longer works. Other installations are not affected.'));
}));

// ---------- Diagnostics ----------
function diagnosticView(value) {
  return ['active', 'resolved', 'all'].includes(value) ? value : 'active';
}

async function diagnosticCounts() {
  const active = await db.one("SELECT COUNT(*) AS n FROM diagnostic_events WHERE status NOT IN ('resolved','false_positive')");
  const resolved = await db.one("SELECT COUNT(*) AS n FROM diagnostic_events WHERE status IN ('resolved','false_positive')");
  const all = await db.one('SELECT COUNT(*) AS n FROM diagnostic_events');
  return { active: Number(active.n || 0), resolved: Number(resolved.n || 0), all: Number(all.n || 0) };
}

function buildDiagnosticFilter(query, view) {
  const where = [];
  const params = [];
  const allowed = ['hotel_id', 'installation_id', 'product', 'severity', 'category', 'status', 'from', 'to'];
  for (const key of allowed) {
    const val = query[key];
    if (!val || typeof val !== 'string') continue;
    if (key === 'from' && /^\d{4}-\d{2}-\d{2}$/.test(val)) { where.push('e.created_at >= ?'); params.push(`${val}T00:00:00.000Z`); continue; }
    if (key === 'to' && /^\d{4}-\d{2}-\d{2}$/.test(val)) { where.push('e.created_at <= ?'); params.push(`${val}T23:59:59.999Z`); continue; }
    if (['hotel_id', 'installation_id', 'product', 'severity', 'category', 'status'].includes(key)) {
      where.push(`e.${key} = ?`);
      params.push(val);
    }
  }
  if (!(query.status && typeof query.status === 'string')) {
    if (view === 'active') where.push("e.status NOT IN ('resolved','false_positive')");
    else if (view === 'resolved') where.push("e.status IN ('resolved','false_positive')");
  }
  const q = query.q && typeof query.q === 'string' ? query.q.trim() : '';
  if (q) { where.push('(e.title LIKE ? OR e.module LIKE ? OR e.error_code LIKE ?)'); params.push(`%${q}%`, `%${q}%`, `%${q}%`); }
  return { clause: where.length ? `WHERE ${where.join(' AND ')}` : '', params };
}

// First stack frame from app code, not Node internals. This is the exact file
// and line to open for the problem.
function errorLocation(stack) {
  const lines = String(stack || '').split(/\r?\n/).map(s => s.trim());
  for (const line of lines) {
    if (!/^at\s/.test(line) || /node:|node_modules/i.test(line)) continue;
    const m = line.match(/\(?([^()\s]+\.(?:js|ts|tsx|jsx|php):\d+(?::\d+)?)\)?$/i);
    if (m) return m[1];
  }
  return null;
}

function whereLine(stack) {
  const location = errorLocation(stack);
  return location ? `<div class="small">Where: <code>${e(location)}</code></div>` : '';
}

router.get('/diagnostics', au.requireAuth('diagnostics.view'), wrap(async (req, res) => {
  const view = diagnosticView(req.query.view);
  const { clause, params } = buildDiagnosticFilter(req.query, view);
  const [events, counts, hotels, installs] = await Promise.all([
    db.query(
      `SELECT e.*, h.name AS hotel_name, h.hotel_code FROM diagnostic_events e LEFT JOIN hotels h ON h.id = e.hotel_id
       ${clause} ORDER BY e.created_at DESC LIMIT 300`, params
    ),
    diagnosticCounts(),
    db.query('SELECT id, name, hotel_code FROM hotels ORDER BY name LIMIT 500'),
    db.query('SELECT id, name, hotel_id FROM installations ORDER BY created_at DESC LIMIT 500')
  ]);
  const manage = au.can(req.auth.user.role, 'diagnostics.manage');
  const q = req.query;
  const resolvedInfo = (ev) => ev.resolved_at ? `Resolved: ${e(ev.resolved_at)}${ev.resolved_by ? ` by ${e(ev.resolved_by)}` : ''}` : '';
  const body = `
    <h1>Diagnostics</h1>
    <div class="filters" role="tablist" aria-label="Diagnostic issue views">
      <a class="btn ${view === 'active' ? '' : 'secondary'}" href="/diagnostics?view=active">Active Issues (<span data-count="active">${e(counts.active)}</span>)</a>
      <a class="btn ${view === 'resolved' ? '' : 'secondary'}" href="/diagnostics?view=resolved">Resolved Issues (<span data-count="resolved">${e(counts.resolved)}</span>)</a>
      <a class="btn ${view === 'all' ? '' : 'secondary'}" href="/diagnostics?view=all">All Issues (<span data-count="all">${e(counts.all)}</span>)</a>
    </div>
    <p class="small muted">${view === 'active' ? 'Active issues are unresolved and newly recurring problems. Resolved issues move to the Resolved Issues view and stay in history.' : view === 'resolved' ? 'Resolved issues stay here as history. If the same error occurs again, it is reopened as an active issue.' : 'All diagnostic issues, active and resolved.'}</p>
    <form method="get" action="/diagnostics" class="filters">
      <input type="hidden" name="view" value="${e(view)}">
      <div><label>Hotel</label><select name="hotel_id"><option value="">All</option>${hotels.map(h => `<option value="${e(h.id)}" ${q.hotel_id === h.id ? 'selected' : ''}>${e(h.name)} (${e(h.hotel_code)})</option>`).join('')}</select></div>
      <div><label>Installation</label><select name="installation_id"><option value="">All</option>${installs.map(i => `<option value="${e(i.id)}" ${q.installation_id === i.id ? 'selected' : ''}>${e(i.name || i.id)}</option>`).join('')}</select></div>
      <div><label>Product</label><select name="product"><option value="">All</option><option value="pms" ${q.product === 'pms' ? 'selected' : ''}>PMS</option><option value="booking" ${q.product === 'booking' ? 'selected' : ''}>Booking</option></select></div>
      <div><label>Severity</label><select name="severity"><option value="">All</option>${['critical', 'high', 'medium', 'low', 'info'].map(s => `<option ${q.severity === s ? 'selected' : ''}>${s}</option>`).join('')}</select></div>
      <div><label>Category</label><input name="category" value="${e(q.category || '')}" placeholder="startup, database..."></div>
      <div><label>Status</label><select name="status"><option value="">All</option>${['new', 'investigating', 'resolved', 'false_positive'].map(s => `<option ${q.status === s ? 'selected' : ''}>${s}</option>`).join('')}</select></div>
      <div><label>From</label><input type="date" name="from" value="${e(q.from || '')}"></div>
      <div><label>To</label><input type="date" name="to" value="${e(q.to || '')}"></div>
      <div><label>Search</label><input name="q" value="${e(q.q || '')}"></div>
      <button type="submit">Filter</button> <a class="btn secondary" href="/diagnostics?view=${e(view)}">Reset</a>
    </form>
    <table id="diagnostics-table"><thead><tr><th>Last seen</th><th>Hotel / Installation</th><th>Product</th><th>Severity</th><th>Event</th><th>Module</th><th>Count</th><th>Status</th></tr></thead><tbody>
    ${events.map(ev => `<tr data-event-row="${e(ev.id)}">
      <td class="small muted">${e(ev.last_seen_at)}</td>
      <td class="small">${e(ev.hotel_name || '')}<div class="muted">${e(ev.hotel_code || '')}</div></td>
      <td>${e(String(ev.product).toUpperCase())}</td><td>${badge(ev.severity)}</td>
      <td><details><summary>${e(ev.title)}</summary>
        <div class="small" style="margin-top:4px">${e(ev.message || '')}</div>
        ${ev.error_code ? `<div class="small muted">Code: ${e(ev.error_code)}</div>` : ''}
        ${whereLine(ev.stack_trace)}
        ${ev.stack_trace ? `<pre>${e(ev.stack_trace)}</pre>` : ''}
        <div class="small muted">Fingerprint: ${e(ev.fingerprint || '')}</div>
        <div class="small muted">Resolved: ${ev.resolved_at ? `${e(ev.resolved_at)}${ev.resolved_by ? ` by ${e(ev.resolved_by)}` : ''}` : 'not resolved'}</div>
      </details></td>
      <td class="small">${e(ev.module || '')}</td><td>${e(ev.occurrence_count)}</td>
      <td>${manage ? `<form method="post" action="/diagnostics/${e(ev.id)}/status" data-status-form data-view="${e(view)}">${csrf(req.auth)}${hidden({ view })}<select name="status" style="max-width:130px;padding:4px">${['new', 'investigating', 'resolved', 'false_positive'].map(s => `<option ${ev.status === s ? 'selected' : ''}>${s}</option>`).join('')}</select><button class="secondary" style="margin:4px 0 0;padding:3px 8px;font-size:11px">Save</button> <span class="small muted" data-status-msg></span></form>` : badge(ev.status)}<div class="small muted" data-resolved-info>${resolvedInfo(ev)}</div></td>
    </tr>`).join('') || '<tr data-empty-row><td colspan="8" class="muted">No diagnostic events match this view.</td></tr>'}
    </tbody></table>
    <script>
    (function () {
      function setCounts(counts) {
        if (!counts) return;
        document.querySelectorAll('[data-count]').forEach(function (el) {
          var key = el.getAttribute('data-count');
          if (counts[key] !== undefined) el.textContent = String(counts[key]);
        });
      }
      document.querySelectorAll('form[data-status-form]').forEach(function (form) {
        form.addEventListener('submit', async function (event) {
          event.preventDefault();
          var body = new URLSearchParams(new FormData(form));
          body.set('ajax', '1');
          var msg = form.querySelector('[data-status-msg]');
          if (msg) msg.textContent = 'Saving...';
          try {
            var res = await fetch(form.action, {
              method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Accept': 'application/json' }, body: body.toString(), credentials: 'same-origin'
            });
            var data = await res.json().catch(function () { return null; });
            if (!res.ok || !data || !data.ok) throw new Error((data && data.error) || 'Could not update the status.');
            var resolved = data.status === 'resolved' || data.status === 'false_positive';
            var view = form.getAttribute('data-view') || 'active';
            var row = form.closest('tr');
            var select = form.querySelector('select[name="status"]');
            if (select) select.value = data.status;
            if (resolved && (view === 'active' || view === 'all')) {
              if (row) row.remove();
            }
            if (resolved) {
              if (row) {
                var info = row.querySelector('[data-resolved-info]');
                if (info) info.textContent = 'Resolved: ' + data.resolved_at + (data.resolved_by ? ' by ' + data.resolved_by : '');
                var detailInfo = row.querySelector('details .small.muted:last-child');
                if (detailInfo && detailInfo.textContent.indexOf('Resolved:') === 0) detailInfo.textContent = 'Resolved: ' + data.resolved_at + (data.resolved_by ? ' by ' + data.resolved_by : '');
              }
            } else if (row) {
              var info2 = row.querySelector('[data-resolved-info]');
              if (info2) info2.textContent = '';
              var detailInfo2 = row.querySelector('details .small.muted:last-child');
              if (detailInfo2 && detailInfo2.textContent.indexOf('Resolved:') === 0) detailInfo2.textContent = 'Resolved: not resolved';
            }
            if (msg) msg.textContent = 'Saved.';
            setCounts(data.counts);
            var table = document.getElementById('diagnostics-table');
            if (table && !table.querySelector('tr[data-event-row]')) {
              var tbody = table.querySelector('tbody');
              if (tbody) tbody.innerHTML = '<tr data-empty-row><td colspan="8" class="muted">No diagnostic events match this view.</td></tr>';
            }
          } catch (err) {
            if (msg) msg.textContent = '';
            window.alert(err.message || 'Could not update the status.');
          }
        });
      });
    })();
    </script>`;
  render(req, res, 'Diagnostics', '/diagnostics', body);
}));

router.post('/diagnostics/:id/status', au.requireAuth('diagnostics.manage'), wrap(async (req, res) => {
  const wantsJson = req.body.ajax === '1' || String(req.get('accept') || '').includes('application/json');
  if (!au.verifyFormToken(req, req.auth, req.body._csrf)) {
    if (wantsJson) return res.status(400).json({ ok: false, error: 'The form expired. Reload the page and try again.' });
    return res.redirect('/diagnostics?error=' + encodeURIComponent('The form expired. Reload the page and try again.'));
  }
  const view = diagnosticView(req.body.view);
  const status = ['new', 'investigating', 'resolved', 'false_positive'].includes(req.body.status) ? req.body.status : null;
  if (!status) {
    if (wantsJson) return res.status(400).json({ ok: false, error: 'Invalid status.' });
    return res.redirect('/diagnostics?error=' + encodeURIComponent('Invalid status.'));
  }
  const ev = await db.one('SELECT id, title FROM diagnostic_events WHERE id = ?', [req.params.id]);
  if (!ev) {
    if (wantsJson) return res.status(404).json({ ok: false, error: 'Diagnostic event not found.' });
    return res.redirect('/diagnostics?error=' + encodeURIComponent('Diagnostic event not found.'));
  }
  const nowIso = sec.now();
  const resolved = status === 'resolved' || status === 'false_positive';
  const actor = req.auth.user.email || req.auth.user.username || req.auth.user.name || req.auth.user.id || 'admin';
  await db.query(
    'UPDATE diagnostic_events SET status = ?, resolved_at = ?, resolved_by = ? WHERE id = ?',
    [status, resolved ? nowIso : null, resolved ? actor : null, ev.id]
  );
  await au.writeAudit(req.auth.user, 'diagnostic_event.status_changed', 'diagnostic_event', ev.id, { status, resolved_at: resolved ? nowIso : null, resolved_by: resolved ? actor : null }, req.ip);
  if (wantsJson) {
    return res.json({ ok: true, status, resolved_at: resolved ? nowIso : null, resolved_by: resolved ? actor : null, counts: await diagnosticCounts() });
  }
  res.redirect(`/diagnostics?view=${view}&message=` + encodeURIComponent(resolved ? 'Issue marked resolved. It is now in Resolved Issues.' : 'Status updated.'));
}));

// ---------- Crashes ----------
function crashView(value) {
  return ['active', 'resolved', 'all'].includes(value) ? value : 'active';
}

async function crashCounts() {
  const active = await db.one("SELECT COUNT(DISTINCT fingerprint) AS n FROM crash_reports WHERE status NOT IN ('resolved','false_positive')");
  const resolved = await db.one("SELECT COUNT(DISTINCT fingerprint) AS n FROM crash_reports WHERE status IN ('resolved','false_positive')");
  const all = await db.one('SELECT COUNT(DISTINCT fingerprint) AS n FROM crash_reports');
  return { active: Number(active.n || 0), resolved: Number(resolved.n || 0), all: Number(all.n || 0) };
}

function crashFilter(query, view) {
  const where = [];
  const params = [];
  for (const key of ['product', 'os', 'status']) {
    if (query[key] && typeof query[key] === 'string') { where.push(`c.${key} = ?`); params.push(query[key]); }
  }
  if (!(query.status && typeof query.status === 'string')) {
    if (view === 'active') where.push("c.status NOT IN ('resolved','false_positive')");
    else if (view === 'resolved') where.push("c.status IN ('resolved','false_positive')");
  }
  if (query.version && typeof query.version === 'string') { where.push('c.app_version = ?'); params.push(query.version); }
  if (query.hotel_id && typeof query.hotel_id === 'string') { where.push('c.hotel_id = ?'); params.push(query.hotel_id); }
  return { clause: where.length ? `WHERE ${where.join(' AND ')}` : '', params };
}

router.get('/crashes', au.requireAuth('crashes.view'), wrap(async (req, res) => {
  const view = crashView(req.query.view);
  const { clause, params } = crashFilter(req.query, view);
  const rows = await db.query(
    `SELECT c.* FROM crash_reports c ${clause} ORDER BY c.last_seen_at DESC LIMIT 3000`, params
  );
  const counts = await crashCounts();
  const hotels = await db.query('SELECT id, name, hotel_code FROM hotels ORDER BY name LIMIT 1000');
  const map = new Map();
  for (const r of rows) {
    let g = map.get(r.fingerprint);
    if (!g) {
      g = {
        fingerprint: r.fingerprint, error_title: r.error_title, error_code: r.error_code, module: r.module,
        product: r.product, occurrences: 0, hotels: new Set(), installations: new Set(),
        first_seen: r.first_seen_at, last_seen: r.last_seen_at, versions: new Set(),
        status: r.status || 'new', resolved_at: r.resolved_at || null, resolved_by: r.resolved_by || ''
      };
      map.set(r.fingerprint, g);
    }
    g.occurrences += Number(r.occurrence_count || 0);
    g.hotels.add(r.hotel_id);
    g.installations.add(r.installation_id);
    if (r.app_version) g.versions.add(r.app_version);
    if (r.first_seen_at < g.first_seen) g.first_seen = r.first_seen_at;
    if (r.last_seen_at > g.last_seen) g.last_seen = r.last_seen_at;
    if (r.status === 'resolved' || r.status === 'false_positive') {
      g.status = r.status;
      if (r.resolved_at) { g.resolved_at = r.resolved_at; g.resolved_by = r.resolved_by || ''; }
    }
  }
  const groups = [...map.values()]
    .map(g => ({ ...g, hotels: g.hotels.size, installations: g.installations.size, versions: [...g.versions].join(', ') }))
    .sort((a, b) => b.occurrences - a.occurrences)
    .slice(0, 200);
  const body = `
    <h1>Crash Reports</h1>
    <p class="muted small">Repeated crashes from the same error fingerprint are grouped. Counts show installations, not just reports. Resolved crash groups stay in history and reopen if the crash occurs again.</p>
    <div class="filters" role="tablist" aria-label="Crash views">
      <a class="btn ${view === 'active' ? '' : 'secondary'}" href="/crashes?view=active">Active (<span data-count="active">${e(counts.active)}</span>)</a>
      <a class="btn ${view === 'resolved' ? '' : 'secondary'}" href="/crashes?view=resolved">Resolved (<span data-count="resolved">${e(counts.resolved)}</span>)</a>
      <a class="btn ${view === 'all' ? '' : 'secondary'}" href="/crashes?view=all">All (<span data-count="all">${e(counts.all)}</span>)</a>
    </div>
    <form method="get" action="/crashes" class="filters">
      <input type="hidden" name="view" value="${e(view)}">
      <div><label>Hotel</label><select name="hotel_id"><option value="">All hotels</option>${hotels.map(h => `<option value="${e(h.id)}" ${req.query.hotel_id === h.id ? 'selected' : ''}>${e(h.name)} (${e(h.hotel_code)})</option>`).join('')}</select></div>
      <div><label>Product</label><select name="product"><option value="">All</option><option value="pms" ${req.query.product === 'pms' ? 'selected' : ''}>PMS</option><option value="booking" ${req.query.product === 'booking' ? 'selected' : ''}>Booking</option></select></div>
      <div><label>Operating system</label><input name="os" value="${e(req.query.os || '')}" placeholder="win32, linux..."></div>
      <div><label>Version</label><input name="version" value="${e(req.query.version || '')}"></div>
      <div><label>Status</label><select name="status"><option value="">All</option>${['new', 'investigating', 'resolved', 'false_positive'].map(s => `<option ${req.query.status === s ? 'selected' : ''}>${s}</option>`).join('')}</select></div>
      <button type="submit">Filter</button> <a class="btn secondary" href="/crashes?view=${e(view)}">Reset</a>
    </form>
    <table><tr><th>Error</th><th>Product</th><th>Versions</th><th>Module</th><th>Occurrences</th><th>Hotels</th><th>Installations</th><th>Status</th><th>First seen</th><th>Last seen</th></tr>
    ${groups.map((g, idx) => `<tr>
      <td><a href="/crashes/${e(g.fingerprint)}">${e(g.error_title)}</a><div class="small muted">${e(g.error_code || '')}</div></td>
      <td>${e(String(g.product || '').toUpperCase())}</td><td class="small">${e(g.versions || 'unknown')}</td>
      <td class="small">${e(g.module || '')}</td><td>${e(g.occurrences)}</td><td>${e(g.hotels)}</td><td>${e(g.installations)}</td>
      <td>${badge(g.status || 'new')}${g.resolved_at ? `<div class="small muted">Resolved: ${e(g.resolved_at)}${g.resolved_by ? ` by ${e(g.resolved_by)}` : ''}</div>` : ''}</td>
      <td class="small muted">${e(g.first_seen)}</td><td class="small muted">${e(g.last_seen)}</td>
    </tr>`).join('') || `<tr><td colspan="10" class="muted">No crash reports match the ${e(view)} view.</td></tr>`}
    </table>`;
  render(req, res, 'Crash Reports', '/crashes', body);
}));

router.get('/crashes/:fingerprint', au.requireAuth('crashes.view'), wrap(async (req, res) => {
  const fp = String(req.params.fingerprint || '');
  if (!/^[a-f0-9]{32,64}$/i.test(fp)) return res.status(404).send('Crash group not found.');
  const rows = await db.query(
    `SELECT c.*, h.name AS hotel_name, h.hotel_code FROM crash_reports c LEFT JOIN hotels h ON h.id = c.hotel_id
     WHERE c.fingerprint = ? ORDER BY c.last_seen_at DESC`, [fp]
  );
  if (!rows.length) return res.status(404).send('Crash group not found.');
  const totalOcc = rows.reduce((sum, r) => sum + Number(r.occurrence_count || 0), 0);
  const hotels = new Set(rows.map(r => r.hotel_id)).size;
  const installations = new Set(rows.map(r => r.installation_id)).size;
  const versions = [...new Set(rows.map(r => r.app_version).filter(Boolean))];
  const systems = [...new Set(rows.map(r => r.os).filter(Boolean))];
  const modules = [...new Set(rows.map(r => r.module).filter(Boolean))];
  const related = await db.query('SELECT * FROM diagnostic_events WHERE fingerprint = ? ORDER BY created_at DESC LIMIT 20', [fp]);
  const first = rows[rows.length - 1];
  const manage = au.can(req.auth.user.role, 'crashes.manage');
  const last = rows[0];
  const body = `
    <h1>${e(last.error_title)}</h1>
    <p class="small muted">Fingerprint: <code>${e(fp)}</code> · Status: ${badge(last.status)}</p>
    <div class="cards">
      <div class="card"><div class="n">${totalOcc}</div><div class="l">Total occurrences</div></div>
      <div class="card"><div class="n">${hotels}</div><div class="l">Affected hotels</div></div>
      <div class="card"><div class="n">${installations}</div><div class="l">Affected installations</div></div>
      <div class="card"><div class="n">${e(versions.length)}</div><div class="l">Versions</div></div>
    </div>
    <div class="panel two">
      <div><h2 style="margin-top:0">Technical details</h2>
        <div class="small">Error code: ${e(last.error_code || 'none')}</div>
        <div class="small">Module: ${e(modules.join(', ') || 'unknown')}</div>
        ${whereLine(last.stack_trace)}
        <div class="small">Versions: ${e(versions.join(', ') || 'unknown')}</div>
        <div class="small">Operating systems: ${e(systems.join(', ') || 'unknown')}</div>
        <div class="small">Product: ${e(String(last.product).toUpperCase())}</div>
        <div class="small">First seen: ${e(first.first_seen_at)}</div>
        <div class="small">Last seen: ${e(last.last_seen_at)}</div>
        ${last.stack_trace ? `<pre>${e(last.stack_trace)}</pre>` : ''}
      </div>
      <div><h2 style="margin-top:0">Related diagnostic events</h2>
        ${related.map(ev => `<div class="small">${badge(ev.severity)} ${e(ev.title)} <span class="muted">${e(ev.last_seen_at)}</span></div>`).join('') || '<div class="small muted">No related diagnostic events.</div>'}
        <h2>AI analysis</h2>
        <form method="post" action="/ai-diagnostics/run">${csrf(req.auth)}<input type="hidden" name="subjectType" value="crash_group"><input type="hidden" name="subjectId" value="${e(fp)}"><button type="submit">Analyse with AI</button></form>
      </div>
    </div>
    ${manage ? `<div class="panel"><h2 style="margin-top:0">Update crash status</h2>
      <form method="post" action="/crashes/status" data-crash-status-form>${csrf(req.auth)}<input type="hidden" name="fingerprint" value="${e(fp)}">
        <select name="status" style="max-width:160px">${['new', 'investigating', 'resolved', 'false_positive'].map(s => `<option ${last.status === s ? 'selected' : ''}>${s}</option>`).join('')}</select>
        <button type="submit">Save status</button> <span class="small muted" data-status-msg></span>
        <div class="small muted" data-resolved-info>${last.resolved_at ? `Resolved: ${e(last.resolved_at)}${last.resolved_by ? ` by ${e(last.resolved_by)}` : ''}` : ''}</div></form></div>` : ''}
    <script>
    (function () {
      document.querySelectorAll('form[data-crash-status-form]').forEach(function (form) {
        form.addEventListener('submit', async function (event) {
          event.preventDefault();
          var body = new URLSearchParams(new FormData(form));
          body.set('ajax', '1');
          var msg = form.querySelector('[data-status-msg]');
          if (msg) msg.textContent = 'Saving...';
          try {
            var res = await fetch(form.action, {
              method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Accept': 'application/json' }, body: body.toString(), credentials: 'same-origin'
            });
            var data = await res.json().catch(function () { return null; });
            if (!res.ok || !data || !data.ok) throw new Error((data && data.error) || 'Could not update the crash status.');
            var select = form.querySelector('select[name="status"]');
            if (select) select.value = data.status;
            var info = document.querySelector('[data-resolved-info]');
            if (info) info.textContent = data.resolved_at ? 'Resolved: ' + data.resolved_at + (data.resolved_by ? ' by ' + data.resolved_by : '') : '';
            if (msg) msg.textContent = 'Saved.';
          } catch (err) {
            if (msg) msg.textContent = '';
            window.alert(err.message || 'Could not update the crash status.');
          }
        });
      });
    })();
    </script>
    <h2>Affected installations</h2>
    <table><tr><th>Hotel</th><th>Installation</th><th>Version</th><th>OS</th><th>Occurrences</th><th>First seen</th><th>Last seen</th></tr>
    ${rows.map(r => `<tr><td>${e(r.hotel_name || '')}</td><td class="small">${e(r.installation_id)}</td><td>${e(r.app_version || '')}</td>
      <td>${e(r.os || '')}</td><td>${e(r.occurrence_count)}</td><td class="small muted">${e(r.first_seen_at)}</td><td class="small muted">${e(r.last_seen_at)}</td></tr>`).join('')}
    </table>`;
  render(req, res, 'Crash details', '/crashes', body);
}));

router.post('/crashes/status', au.requireAuth('crashes.manage'), wrap(async (req, res) => {
  const fp = String(req.body.fingerprint || '');
  const wantsJson = req.body.ajax === '1' || String(req.get('accept') || '').includes('application/json');
  if (!/^[a-f0-9]{32,64}$/i.test(fp)) {
    if (wantsJson) return res.status(400).json({ ok: false, error: 'Invalid crash fingerprint.' });
    return res.redirect('/crashes?error=' + encodeURIComponent('Invalid crash status request.'));
  }
  if (!au.verifyFormToken(req, req.auth, req.body._csrf)) {
    if (wantsJson) return res.status(400).json({ ok: false, error: 'The form expired. Reload the page and try again.' });
    return res.redirect(`/crashes/${fp}?error=` + encodeURIComponent('The form expired. Reload the page and try again.'));
  }
  const status = ['new', 'investigating', 'resolved', 'false_positive'].includes(req.body.status) ? req.body.status : null;
  if (!status) {
    if (wantsJson) return res.status(400).json({ ok: false, error: 'Invalid crash status.' });
    return res.redirect('/crashes?error=' + encodeURIComponent('Invalid crash status request.'));
  }
  const nowIso = sec.now();
  const resolved = status === 'resolved' || status === 'false_positive';
  const actor = req.auth.user.email || req.auth.user.username || req.auth.user.name || req.auth.user.id || 'admin';
  await db.query(
    'UPDATE crash_reports SET status = ?, resolved_at = ?, resolved_by = ? WHERE fingerprint = ?',
    [status, resolved ? nowIso : null, resolved ? actor : null, fp]
  );
  await au.writeAudit(req.auth.user, 'crash_group.status_changed', 'crash_fingerprint', fp, { status, resolved_at: resolved ? nowIso : null, resolved_by: resolved ? actor : null }, req.ip);
  if (wantsJson) {
    return res.json({ ok: true, status, resolved_at: resolved ? nowIso : null, resolved_by: resolved ? actor : null, counts: await crashCounts() });
  }
  res.redirect(`/crashes/${fp}?message=${encodeURIComponent('Crash status updated.')}`);
}));

// ---------- System health ----------
router.get('/system-health', au.requireAuth('health.view'), wrap(async (req, res) => {
  const hotelId = typeof req.query.hotel_id === 'string' ? req.query.hotel_id : '';
  const hotels = await db.query('SELECT id, name, hotel_code FROM hotels ORDER BY name LIMIT 1000');
  const installations = hotelId
    ? await db.query('SELECT i.*, h.name AS hotel_name, h.hotel_code FROM installations i LEFT JOIN hotels h ON h.id = i.hotel_id WHERE i.hotel_id = ? ORDER BY i.created_at DESC LIMIT 300', [hotelId])
    : await db.query('SELECT i.*, h.name AS hotel_name, h.hotel_code FROM installations i LEFT JOIN hotels h ON h.id = i.hotel_id ORDER BY i.created_at DESC LIMIT 300');
  const rows = [];
  for (const inst of installations) {
    const snap = await db.one('SELECT * FROM health_snapshots WHERE installation_id = ? ORDER BY captured_at DESC LIMIT 1', [inst.id]);
    rows.push({ inst, snap });
  }
  const metric = (value, digits = 1) => (typeof value === 'number' && Number.isFinite(value) ? (Math.round(value * 10 ** digits) / 10 ** digits).toString() : '');
  const mbText = (mb) => (typeof mb === 'number' && Number.isFinite(mb) ? (mb >= 1024 ? `${metric(mb / 1024, 1)} GB` : `${metric(mb, 0)} MB`) : '');
  const parseDetails = (snap) => { try { const d = JSON.parse((snap && snap.details) || '{}'); return d && typeof d === 'object' ? d : {}; } catch (err) { return {}; } };
  const body = `
    <h1>System Health</h1>
    <p class="muted small">Latest health snapshot for each installation. An installation is online when it sent a heartbeat in the last 15 minutes. Bands: CPU warning at 70% and critical at 90%; memory warning at 80% and critical at 92%; disk warning at 85% used and critical at 93% used.</p>
    <form method="get" action="/system-health" class="filters">
      <div><label>Hotel</label><select name="hotel_id"><option value="">All hotels</option>${hotels.map(h => `<option value="${e(h.id)}" ${hotelId === h.id ? 'selected' : ''}>${e(h.name)} (${e(h.hotel_code)})</option>`).join('')}</select></div>
      <button type="submit">Filter</button> <a class="btn secondary" href="/system-health">Reset</a>
    </form>
    <table><tr><th>Hotel / Installation</th><th>Product</th><th>Connection</th><th>Runtime</th><th>Database</th><th>CPU</th><th>Memory</th><th>Disk</th><th>Captured</th></tr>
    ${rows.map(({ inst, snap }) => {
      const d = parseDetails(snap);
      const cpuLine = [d.cpuUsagePct != null ? `${metric(d.cpuUsagePct)}% used` : '', d.processors != null ? `${metric(d.processors, 0)} cores` : '', d.loadAvg1 != null ? `load ${metric(d.loadAvg1, 2)}` : ''].filter(Boolean).join(' · ');
      const memLine = d.memoryTotalMb != null ? `${mbText(d.memoryUsedMb)} of ${mbText(d.memoryTotalMb)}${d.memoryUsedPct != null ? ` (${metric(d.memoryUsedPct)}%)` : ''}` : '';
      const diskLine = d.diskTotalGb != null ? `${metric(d.diskFreeGb)} GB free of ${metric(d.diskTotalGb)} GB${d.diskUsedPct != null ? ` (${metric(d.diskUsedPct)}% used)` : ''}` : '';
      const installRuntime = [inst.runtime_version || '', [inst.os || '', inst.arch || ''].filter(Boolean).join('/')].filter(Boolean).join(' · ');
      const runtimeLine = [snap ? (snap.runtime_version || '') : (inst.runtime_version || ''), snap ? (snap.os ? `${snap.os}${snap.arch ? '/' + snap.arch : ''}` : '') : [inst.os || '', inst.arch || ''].filter(Boolean).join('/'), d.uptimeHours != null ? `up ${metric(d.uptimeHours, 1)} h` : ''].filter(Boolean).join(' · ') || installRuntime;
      const noSnap = '<span class="small muted">No health snapshot yet</span>';
      return `<tr>
      <td>${e(inst.hotel_name || '')}<div class="small muted">${e(inst.name || inst.id)}</div></td>
      <td>${e(String(inst.product).toUpperCase())}<div class="small muted">${e(inst.app_version || '')}</div></td>
      <td>${badge(isOnline(inst) ? 'online' : 'offline')}<div class="small muted">${e(inst.last_heartbeat_at || 'never')}</div></td>
      <td>${snap ? badge(snap.runtime_ok ? 'ok' : 'failed') : badge('unknown')}<div class="small muted">${e(runtimeLine)}</div>${snap ? '' : '<div class="small muted">No health snapshot yet</div>'}</td>
      <td>${snap ? badge(snap.database_ok ? 'ok' : 'failed') : noSnap}</td>
      <td>${snap ? badge(snap.cpu_band) : noSnap}<div class="small">${e(cpuLine)}</div>${d.cpuModel ? `<div class="small muted">${e(d.cpuModel)}</div>` : ''}</td>
      <td>${snap ? badge(snap.memory_band) : noSnap}<div class="small">${e(memLine)}</div></td>
      <td>${snap ? badge(snap.disk_band) : noSnap}<div class="small">${e(diskLine)}</div></td>
      <td class="small muted">${e(snap ? snap.captured_at : 'never')}</td>
    </tr>`;
    }).join('') || '<tr><td colspan="9" class="muted">No installations yet.</td></tr>'}
    </table>`;
  render(req, res, 'System Health', '/system-health', body);
}));

module.exports = { router, wrap, render, csrfOk, qs, hidden, onlineCutoff, isOnline, can };
