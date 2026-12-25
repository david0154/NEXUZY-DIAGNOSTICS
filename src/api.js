const express = require('express');
const crypto = require('crypto');
const config = require('./config');
const db = require('./db');
const sec = require('./security');
const san = require('./sanitize');
const notifications = require('./services/notifications');
const mailer = require('./services/mailer');

const router = express.Router();

function sendWelcomeMail(hotel, product, installationName, appVersion) {
  const email = String(hotel && hotel.owner_email || '').trim();
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || /^unknown@/i.test(email) || /@invalid$/i.test(email)) return;
  const template = product === 'pms' ? 'welcome_pms' : 'welcome_booking';
  const vars = {
    hotel_name: hotel.name || 'Hotel',
    hotel_code: hotel.hotel_code || '',
    owner_name: hotel.owner_name && hotel.owner_name !== '-' ? hotel.owner_name : (hotel.name || 'Hotel Team'),
    product: product === 'pms' ? 'Nexuzy PMS' : 'Nexuzy Booking',
    installation_name: installationName || (product === 'pms' ? 'PMS installation' : 'Booking website'),
    app_version: appVersion || '',
    support_email: mailerBrandEmail()
  };
  return mailer.sendTemplate(template, email, vars).catch(err => {
    console.error('welcome mail warning', err.message);
  });
}

function mailerBrandEmail() { return 'info@nexuzy.in'; }

// ---- small in-memory rate limiter (per key) ----
const buckets = new Map();
function rateLimit(key, limit, windowMs) {
  const nowMs = Date.now();
  let entry = buckets.get(key);
  if (!entry || nowMs - entry.start > windowMs) {
    entry = { start: nowMs, count: 0 };
    buckets.set(key, entry);
  }
  entry.count += 1;
  if (buckets.size > 20000) buckets.clear();
  return entry.count <= limit;
}

function jsonError(res, status, error, code) {
  return res.status(status).json({ ok: false, error, code: code || undefined });
}

function extractSignatureHeaders(req) {
  return {
    installationId: req.get('x-nexuzy-installation') || '',
    keyId: req.get('x-nexuzy-key-id') || '',
    timestamp: req.get('x-nexuzy-timestamp') || '',
    nonce: req.get('x-nexuzy-nonce') || '',
    signature: req.get('x-nexuzy-signature') || ''
  };
}

function rawBody(req) {
  if (Buffer.isBuffer(req.rawBody)) return req.rawBody.toString('utf8');
  if (typeof req.rawBody === 'string') return req.rawBody;
  return '';
}

// Authenticate a signed installation request.
async function verifyInstallation(req, res, next) {
  try {
    const h = extractSignatureHeaders(req);
    if (!h.installationId || !h.keyId || !h.timestamp || !h.nonce || !h.signature) {
      return jsonError(res, 401, 'Missing installation signature headers.', 'AUTH_REQUIRED');
    }
    if (!/^[a-f0-9-]{36}$/i.test(h.installationId) || !/^[A-Za-z0-9_-]{8,80}$/.test(h.nonce)) {
      return jsonError(res, 401, 'Invalid authentication headers.', 'AUTH_INVALID');
    }
    if (!rateLimit(`inst:${h.installationId}`, 300, 60000)) {
      return jsonError(res, 429, 'Too many requests from this installation.', 'RATE_LIMITED');
    }
    const ts = Number(h.timestamp);
    if (!Number.isFinite(ts) || Math.abs(Date.now() - ts) > 5 * 60 * 1000) {
      return jsonError(res, 401, 'Request timestamp is outside the allowed window.', 'TIMESTAMP');
    }
    const cred = await db.one(
      'SELECT * FROM installation_credentials WHERE key_id = ? AND installation_id = ?',
      [h.keyId, h.installationId]
    );
    if (!cred || cred.status !== 'active' || !cred.secret_enc) {
      return jsonError(res, 401, 'Installation credential is not active.', 'CREDENTIAL_INACTIVE');
    }
    const installation = await db.one('SELECT * FROM installations WHERE id = ?', [h.installationId]);
    if (!installation || installation.status !== 'active' || installation.credential_status !== 'active') {
      return jsonError(res, 401, 'Installation is not active.', 'INSTALLATION_INACTIVE');
    }
    const hotel = await db.one('SELECT status FROM hotels WHERE id = ?', [installation.hotel_id]);
    if (hotel && hotel.status !== 'active') {
      return jsonError(res, 403, 'Hotel account is suspended.', 'HOTEL_SUSPENDED');
    }
    const secret = sec.decrypt(cred.secret_enc);
    if (!secret) return jsonError(res, 401, 'Credential cannot be read.', 'CREDENTIAL_ERROR');
    const bodyText = rawBody(req);
    const canonicalPath = `${req.baseUrl || ''}${req.path}`;
    const valid = sec.verifySignature(secret, req.method, canonicalPath, h.timestamp, h.nonce, bodyText, h.signature);
    if (!valid) {
      return jsonError(res, 401, 'Invalid request signature.', 'SIGNATURE');
    }
    // Replay protection: a nonce is accepted once per installation.
    try {
      await db.query('INSERT INTO used_nonces (id, installation_id, nonce, seen_at) VALUES (?, ?, ?, ?)',
        [sec.uuid(), h.installationId, h.nonce, sec.now()]);
    } catch (err) {
      return jsonError(res, 409, 'Replayed request.', 'REPLAY');
    }
    req.installation = installation;
    req.credential = cred;
    req.rawBodyText = bodyText;
    return next();
  } catch (err) {
    return next(err);
  }
}

function validateBodySize(req, res, next) {
  if (rawBody(req).length > 256 * 1024) {
    return jsonError(res, 413, 'Payload is too large.', 'TOO_LARGE');
  }
  return next();
}

function isDuplicateError(err) {
  return err && (err.code === '23505' || /unique|duplicate/i.test(String(err.message || '')));
}

router.use(express.json({ limit: '300kb', verify: (req, res, buf) => { req.rawBody = buf; } }));
router.use(validateBodySize);
// Convert body parser errors into the normal JSON error format.
router.use((err, req, res, next) => {
  if (err && (err.type === 'entity.too.large' || err.status === 413)) return jsonError(res, 413, 'Payload is too large.', 'TOO_LARGE');
  if (err && err.type === 'entity.parse.failed') return jsonError(res, 400, 'Request body is not valid JSON.', 'BAD_JSON');
  return next(err);
});

// ---- Enrollment ----
// Hotel contact details are business contact data of the hotel itself. They are
// never mixed with diagnostics events, guest data or secrets. Text is cleaned
// here without redaction, and an invalid email is ignored without failing the
// enrollment.
const HOTEL_EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
function cleanHotelText(value, max) {
  if (typeof value !== 'string' && typeof value !== 'number') return '';
  return String(value).replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max);
}
function cleanHotelContact(body) {
  const email = cleanHotelText(body.hotelEmail, 190).toLowerCase();
  return {
    name: cleanHotelText(body.hotelName, 200),
    ownerName: cleanHotelText(body.ownerName, 160),
    email: HOTEL_EMAIL_RE.test(email) ? email : '',
    phone: cleanHotelText(body.hotelPhone, 40),
    city: cleanHotelText(body.hotelCity, 80),
    country: cleanHotelText(body.hotelCountry, 80)
  };
}
// Fill only blank or placeholder fields, so a value entered by an administrator
// in the dashboard is never overwritten by an installation request.
async function fillHotelContact(hotel, contact, nowIso) {
  if (!hotel) return hotel;
  const next = { ...hotel };
  let changed = false;
  if ((!next.name || /^(pms|booking) installation$/i.test(next.name)) && contact.name) { next.name = contact.name; changed = true; }
  if ((!next.owner_name || next.owner_name === '-') && contact.ownerName) { next.owner_name = contact.ownerName; changed = true; }
  if ((!next.owner_email || next.owner_email === 'unknown@invalid' || /(\.invalid|@invalid)$/i.test(next.owner_email)) && contact.email) { next.owner_email = contact.email; changed = true; }
  if (!next.phone && contact.phone) { next.phone = contact.phone; changed = true; }
  if (!next.city && contact.city) { next.city = contact.city; changed = true; }
  if (!next.country && contact.country) { next.country = contact.country; changed = true; }
  if (changed) {
    await db.query(
      'UPDATE hotels SET name = ?, owner_name = ?, owner_email = ?, phone = ?, city = ?, country = ?, updated_at = ? WHERE id = ?',
      [next.name, next.owner_name, next.owner_email, next.phone || null, next.city || null, next.country || null, nowIso, hotel.id]
    );
    return next;
  }
  return hotel;
}

// Merge hotels that have the same contact email and hotel name. A new
// installation used to create a fresh AUTO- hotel when it sent no hotel code,
// which left duplicate rows with zero installations. Installations and their
// data move to the best primary row (a named hotel first), then duplicates go.
async function consolidateHotels(hotel, contact) {
  if (!hotel || !contact || !contact.email || !contact.name) return hotel;
  try {
    const matches = await db.query(
      `SELECT * FROM hotels WHERE LOWER(owner_email) = ? AND LOWER(name) = ? AND status = 'active'
       ORDER BY CASE WHEN hotel_code LIKE 'AUTO-%' THEN 1 ELSE 0 END, created_at ASC`,
      [contact.email, contact.name.toLowerCase()]
    );
    if (matches.length <= 1) return hotel;
    const primary = matches[0];
    for (const dup of matches.slice(1)) {
      if (dup.id === primary.id) continue;
      for (const table of ['installations', 'hotel_contacts', 'enrollment_tokens', 'diagnostic_events',
        'crash_reports', 'security_events', 'health_snapshots', 'security_findings',
        'dependency_findings', 'notifications']) {
        try { await db.query(`UPDATE ${table} SET hotel_id = ? WHERE hotel_id = ?`, [primary.id, dup.id]); } catch (err) { /* ignore */ }
      }
      try {
        await db.query('UPDATE audit_logs SET target_id = ? WHERE target_type = ? AND target_id = ?', [primary.id, 'hotel', dup.id]);
      } catch (err) { /* ignore */ }
      await db.query('DELETE FROM hotels WHERE id = ?', [dup.id]);
    }
    return primary;
  } catch (err) {
    console.error('hotel duplicate cleanup warning', err.message);
    return hotel;
  }
}

// One website or one PMS computer must appear once per hotel and product.
// Auto-enrollment used to add a new installation row each time the local agent
// lost its state or retried, which filled the Installations page with duplicate
// rows for the same host. A matching re-enrollment now reuses the existing row
// and rotates its credential, and duplicate rows are merged into the row that
// is still active.
function sameInstallKey(a, b) {
  const norm = (value) => String(value || '').trim().toLowerCase();
  const nameA = norm(a.name);
  const nameB = norm(b.name);
  if (!nameA || nameA !== nameB) return false;
  const domainA = norm(a.domain);
  const domainB = norm(b.domain);
  // An older duplicate row may have no saved domain yet, so an empty domain
  // matches. Two different non-empty domains mean two different hosts.
  return domainA === domainB || domainA === '' || domainB === '';
}

async function consolidateInstallations(keep, hotelId, product) {
  if (!keep || !keep.id) return;
  try {
    const rows = await db.query(
      'SELECT * FROM installations WHERE hotel_id = ? AND product = ? AND id <> ?',
      [hotelId, product, keep.id]
    );
    for (const dup of rows) {
      if (!sameInstallKey(keep, dup)) continue;
      for (const table of ['diagnostic_events', 'crash_reports', 'security_events', 'health_snapshots', 'security_findings', 'dependency_findings']) {
        try {
          await db.query(`UPDATE ${table} SET installation_id = ? WHERE installation_id = ?`, [keep.id, dup.id]);
        } catch (err) {
          try { await db.query(`DELETE FROM ${table} WHERE installation_id = ?`, [dup.id]); } catch (e2) { /* ignore */ }
        }
      }
      try { await db.query('DELETE FROM installation_credentials WHERE installation_id = ?', [dup.id]); } catch (err) { /* ignore */ }
      await db.query('DELETE FROM installations WHERE id = ?', [dup.id]);
    }
  } catch (err) {
    console.error('installation duplicate cleanup warning', err.message);
  }
}

// Clean duplicate rows for every hotel. Called when an administrator opens the
// Installations page, so old duplicates disappear without waiting for a
// heartbeat. The newest active row of each host is kept.
async function consolidateAllInstallations() {
  try {
    const rows = await db.query(
      `SELECT * FROM installations
       ORDER BY CASE WHEN status = 'active' THEN 0 ELSE 1 END, CASE WHEN credential_status = 'active' THEN 0 ELSE 1 END,
         last_heartbeat_at DESC, created_at DESC`
    );
    const kept = [];
    for (const row of rows) {
      const primary = kept.find(k => k.hotel_id === row.hotel_id && k.product === row.product && sameInstallKey(k, row));
      if (!primary) {
        kept.push(row);
        continue;
      }
      await consolidateInstallations(primary, row.hotel_id, row.product);
    }
  } catch (err) {
    console.error('installation cleanup warning', err.message);
  }
}

router.post('/installations/enroll', (req, res, next) => {
  if (!rateLimit(`enroll:${req.ip}`, 30, 60000)) return jsonError(res, 429, 'Too many enrollment attempts.', 'RATE_LIMITED');
  return next();
}, async (req, res) => {
  try {
    const body = req.body || {};
    const allowed = ['enrollmentToken', 'hotelCode', 'hotelName', 'hotelEmail', 'hotelPhone', 'hotelCity', 'hotelCountry', 'ownerName', 'product', 'name', 'environment', 'appVersion', 'runtimeVersion', 'os', 'arch', 'domain', 'installationUuid'];
    san.rejectUnknownKeys(body, allowed, 'enrollment request');
    const token = String(body.enrollmentToken || '').trim();
    const product = String(body.product || '').toLowerCase();
    if (!san.PRODUCTS.includes(product)) throw new san.ValidationError('product must be pms or booking.');
    const nowIso = sec.now();
    // Automatic enrollment: every PMS and Booking installation enrolls without
    // a token and receives its own credential. Set AUTO_ENROLL=0 to require
    // one-time enrollment tokens again.
    const autoEnroll = token === '';
    let record = null;
    let hotel = null;

    if (autoEnroll) {
      if (process.env.AUTO_ENROLL === '0') throw new san.ValidationError('enrollmentToken is required.');
      const hotelCode = String(body.hotelCode || '').trim().toUpperCase();
      const contact = cleanHotelContact(body);
      if (hotelCode) {
        if (!/^[A-Z0-9][A-Z0-9-]{2,31}$/.test(hotelCode)) throw new san.ValidationError('hotelCode must look like NEX-10001.');
        hotel = await db.one('SELECT * FROM hotels WHERE hotel_code = ?', [hotelCode]);
        if (hotel && hotel.status !== 'active') return jsonError(res, 403, 'Hotel account is suspended.', 'HOTEL_SUSPENDED');
      }
      // The same hotel already enrolled without a code: reuse that hotel record
      // instead of creating a second AUTO- record for every new installation.
      if (!hotel && contact.email && contact.name) {
        hotel = await db.one(
          `SELECT * FROM hotels WHERE LOWER(owner_email) = ? AND LOWER(name) = ? AND status = 'active'
           ORDER BY CASE WHEN hotel_code LIKE 'AUTO-%' THEN 1 ELSE 0 END, created_at ASC LIMIT 1`,
          [contact.email, contact.name.toLowerCase()]
        );
      }
      if (!hotel) {
        let code = hotelCode;
        if (!code) {
          code = `AUTO-${sec.randomToken(3).toUpperCase()}`;
          while (await db.one('SELECT id FROM hotels WHERE hotel_code = ?', [code])) {
            code = `AUTO-${sec.randomToken(3).toUpperCase()}`;
          }
        }
        const hotelName = contact.name || `${product.toUpperCase()} installation`;
        const fresh = {
          id: sec.uuid(), hotel_code: code, name: hotelName,
          owner_name: contact.ownerName || '-', owner_email: contact.email || 'unknown@invalid',
          phone: contact.phone || null, city: contact.city || null, country: contact.country || null,
          status: 'active'
        };
        let created = true;
        try {
          await db.query(
            'INSERT INTO hotels (id, hotel_code, name, owner_name, owner_email, phone, city, country, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [fresh.id, fresh.hotel_code, fresh.name, fresh.owner_name, fresh.owner_email, fresh.phone, fresh.city, fresh.country, 'active', nowIso, nowIso]
          );
        } catch (err) { created = false; }
        if (created) hotel = fresh;
        else {
          // Another request created the same hotel code at the same time.
          hotel = await db.one('SELECT * FROM hotels WHERE hotel_code = ?', [code]);
          if (!hotel) throw new Error('Could not create hotel record.');
          if (hotel.status !== 'active') return jsonError(res, 403, 'Hotel account is suspended.', 'HOTEL_SUSPENDED');
        }
      }
    } else {
      const tokenHash = sec.sha256Hex(token);
      record = await db.one('SELECT * FROM enrollment_tokens WHERE token_hash = ?', [tokenHash]);
      if (!record) return jsonError(res, 401, 'Enrollment token is not valid.', 'ENROLL_INVALID');
      if (record.used_at) return jsonError(res, 409, 'Enrollment token was already used.', 'ENROLL_USED');
      if (record.expires_at < nowIso) return jsonError(res, 401, 'Enrollment token has expired.', 'ENROLL_EXPIRED');
      if (record.product && record.product !== product) return jsonError(res, 403, 'Enrollment token is for another product.', 'ENROLL_PRODUCT');

      if (record.hotel_id) {
        hotel = await db.one('SELECT * FROM hotels WHERE id = ?', [record.hotel_id]);
        if (!hotel) return jsonError(res, 403, 'Enrollment token has no valid hotel association.', 'ENROLL_HOTEL');
        if (body.hotelCode && String(body.hotelCode) !== hotel.hotel_code) {
          return jsonError(res, 403, 'Hotel code does not match the enrollment token.', 'ENROLL_HOTEL');
        }
      } else {
        // Fresh hotel: the token authorises a new master hotel record.
        const hotelCode = String(body.hotelCode || '').trim().toUpperCase();
        const contact = cleanHotelContact(body);
        const hotelName = contact.name || san.str(body.hotelName, 200, 'hotelName', true);
        if (!/^[A-Z0-9][A-Z0-9-]{2,31}$/.test(hotelCode)) throw new san.ValidationError('hotelCode is required and must look like NEX-10001.');
        hotel = await db.one('SELECT * FROM hotels WHERE hotel_code = ?', [hotelCode]);
        if (hotel && hotel.status !== 'active') return jsonError(res, 403, 'Hotel account is suspended.', 'HOTEL_SUSPENDED');
        if (!hotel) {
          hotel = {
            id: sec.uuid(), hotel_code: hotelCode, name: hotelName,
            owner_name: contact.ownerName || '-', owner_email: contact.email || 'unknown@invalid',
            phone: contact.phone || null, city: contact.city || null, country: contact.country || null,
            status: 'active'
          };
          await db.query(
            'INSERT INTO hotels (id, hotel_code, name, owner_name, owner_email, phone, city, country, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [hotel.id, hotel.hotel_code, hotel.name, hotel.owner_name, hotel.owner_email, hotel.phone, hotel.city, hotel.country, 'active', nowIso, nowIso]
          );
        }
      }
    }
    if (hotel.status !== 'active') return jsonError(res, 403, 'Hotel account is suspended.', 'HOTEL_SUSPENDED');
    hotel = await fillHotelContact(hotel, cleanHotelContact(body), nowIso);
    hotel = await consolidateHotels(hotel, cleanHotelContact(body));

    const installName = san.str(body.name, 160, 'name') || `${product.toUpperCase()} installation`;
    const installDomain = san.str(body.domain, 200, 'domain');
    // Send the welcome mail only when this hotel gets its first installation of
    // the product. Re-enrollment of an existing site must not send it again.
    const priorInstall = await db.one('SELECT id FROM installations WHERE hotel_id = ? AND product = ?', [hotel.id, product]);
    let installationId = body.installationUuid ? String(body.installationUuid) : sec.uuid();
    if (!/^[a-f0-9-]{36}$/i.test(installationId)) throw new san.ValidationError('installationUuid must be a UUID.');

    // Automatic enrollment of the same host reuses its installation row. The
    // local agent can lose its state or retry an enrollment; without this the
    // Installations page collected a new duplicate row every time.
    if (autoEnroll) {
      const rows = await db.query('SELECT * FROM installations WHERE hotel_id = ? AND product = ?', [hotel.id, product]);
      const ordered = rows.slice().sort((a, b) =>
        String(b.last_heartbeat_at || b.created_at || '').localeCompare(String(a.last_heartbeat_at || a.created_at || '')));
      let reuse = ordered.find(row => row.id === installationId && row.status !== 'suspended' && row.status !== 'revoked' && row.credential_status !== 'revoked') || null;
      if (!reuse) {
        reuse = ordered.find(row => sameInstallKey({ name: installName, domain: installDomain }, row)
          && row.status !== 'suspended' && row.status !== 'revoked' && row.credential_status !== 'revoked') || null;
      }
      if (!reuse) {
        const blocked = ordered.find(row => row.id === installationId
          || sameInstallKey({ name: installName, domain: installDomain }, row));
        if (blocked && (blocked.status === 'suspended' || blocked.status === 'revoked' || blocked.credential_status === 'revoked')) {
          return jsonError(res, 403, 'This installation is suspended or revoked. Activate it in Central before it can enroll again.', 'INSTALLATION_DISABLED');
        }
      }
      if (reuse) {
        const keyId = `ik_${sec.randomToken(8)}`;
        const secret = sec.randomToken(32);
        await db.query(
          `UPDATE installations SET name = ?, environment = COALESCE(?, environment), app_version = ?, runtime_version = ?, os = ?, arch = ?,
             domain = COALESCE(?, domain), status = 'active', credential_status = 'active', last_heartbeat_at = ?, updated_at = ? WHERE id = ?`,
          [installName, san.str(body.environment, 40, 'environment') || null, san.str(body.appVersion, 40, 'appVersion'),
            san.str(body.runtimeVersion, 60, 'runtimeVersion'), san.str(body.os, 80, 'os'), san.str(body.arch, 40, 'arch'),
            installDomain || null, nowIso, nowIso, reuse.id]
        );
        await db.query("UPDATE installation_credentials SET status = 'rotated', rotated_at = ? WHERE installation_id = ? AND status = 'active'", [nowIso, reuse.id]);
        await db.query(
          'INSERT INTO installation_credentials (id, installation_id, key_id, secret_enc, status, created_at) VALUES (?, ?, ?, ?, ?, ?)',
          [sec.uuid(), reuse.id, keyId, sec.encrypt(secret), 'active', nowIso]
        );
        await consolidateInstallations({ ...reuse, name: installName, domain: installDomain }, hotel.id, product);
        await audit(null, 'installation.enrolled', 'installation', reuse.id, { product, hotelId: hotel.id, keyId, autoEnrolled: true, reused: true, ip: req.ip });
        if (!priorInstall) void sendWelcomeMail(hotel, product, installName, san.str(body.appVersion, 40, 'appVersion'));
        return res.status(201).json({
          ok: true,
          hotelId: hotel.id,
          hotelCode: hotel.hotel_code,
          installationId: reuse.id,
          product,
          keyId,
          secret,
          config: reportingConfig()
        });
      }
    }

    const existing = await db.one('SELECT id FROM installations WHERE id = ?', [installationId]);
    if (existing) return jsonError(res, 409, 'This installation UUID is already registered. Use a new installation UUID.', 'INSTALLATION_EXISTS');

    const keyId = `ik_${sec.randomToken(8)}`;
    const secret = sec.randomToken(32);
    const installation = {
      id: installationId,
      hotel_id: hotel.id,
      product,
      name: san.str(body.name, 160, 'name') || `${product.toUpperCase()} installation`,
      environment: san.str(body.environment, 40, 'environment') || 'production',
      app_version: san.str(body.appVersion, 40, 'appVersion'),
      runtime_version: san.str(body.runtimeVersion, 60, 'runtimeVersion'),
      os: san.str(body.os, 80, 'os'),
      arch: san.str(body.arch, 40, 'arch'),
      domain: san.str(body.domain, 200, 'domain'),
      status: 'active',
      credential_status: 'active'
    };
    // Mark token used first with a conditional update so two requests cannot both use it.
    if (record) {
      const claim = await db.query(
        'UPDATE enrollment_tokens SET used_at = ? WHERE id = ? AND used_at IS NULL RETURNING id',
        [nowIso, record.id]
      );
      if (!claim.length) return jsonError(res, 409, 'Enrollment token was already used.', 'ENROLL_USED');
    }

    await db.query(
      `INSERT INTO installations (id, hotel_id, product, name, environment, app_version, runtime_version, os, arch, domain, status, credential_status, last_heartbeat_at, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [installation.id, installation.hotel_id, installation.product, installation.name, installation.environment,
        installation.app_version, installation.runtime_version, installation.os, installation.arch, installation.domain,
        'active', 'active', nowIso, nowIso, nowIso]
    );
    await db.query(
      'INSERT INTO installation_credentials (id, installation_id, key_id, secret_enc, status, created_at) VALUES (?, ?, ?, ?, ?, ?)',
      [sec.uuid(), installation.id, keyId, sec.encrypt(secret), 'active', nowIso]
    );
    await audit(null, 'installation.enrolled', 'installation', installation.id, {
      product, hotelId: hotel.id, keyId, autoEnrolled: autoEnroll, ip: req.ip
    });
    notifications.emit({
      type: 'installation_registered', severity: 'info',
      title: `New ${product.toUpperCase()} installation registered`,
      body: `${hotel.name} (${hotel.hotel_code}) registered ${installation.name}.`,
      hotelId: hotel.id, installationId: installation.id
    }).catch(() => {});
    if (!priorInstall) void sendWelcomeMail(hotel, product, installation.name, installation.app_version);
    return res.status(201).json({
      ok: true,
      hotelId: hotel.id,
      hotelCode: hotel.hotel_code,
      installationId: installation.id,
      product,
      keyId,
      secret,
      config: reportingConfig()
    });
  } catch (err) {
    if (err instanceof san.ValidationError) return jsonError(res, err.status, err.message, 'VALIDATION');
    console.error('enroll error', err.message);
    return jsonError(res, 500, 'Enrollment failed.', 'SERVER');
  }
});

function reportingConfig() {
  return {
    enabled: true,
    heartbeatSeconds: 300,
    healthSnapshotSeconds: 900,
    batchMaxEvents: 50,
    queueMaxEvents: 500,
    queueMaxBytes: 2 * 1024 * 1024,
    retryBaseSeconds: 30,
    retryMaxSeconds: 3600,
    localLogRetentionDays: 14,
    telemetryVersion: 1
  };
}

async function audit(actorId, action, targetType, targetId, details = {}) {
  try {
    await db.query(
      'INSERT INTO audit_logs (id, actor_id, actor_email, action, target_type, target_id, details, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      [sec.uuid(), actorId, actorId ? null : 'system', action, targetType, targetId, JSON.stringify(details), sec.now()]
    );
  } catch (err) { /* audit must not break the request */ }
}

// ---- Signed endpoints ----

router.post('/diagnostics/events', verifyInstallation, async (req, res) => {
  try {
    const body = req.body || {};
    san.rejectUnknownKeys(body, ['events'], 'request');
    if (!Array.isArray(body.events) || body.events.length === 0) throw new san.ValidationError('events must be a non-empty array.');
    if (body.events.length > 50) throw new san.ValidationError('Send at most 50 events per request.');
    const inst = req.installation;
    let accepted = 0, duplicates = 0, reopened = 0;
    for (const raw of body.events) {
      const ev = san.sanitizeEvent(raw);
      if (!ev.fingerprint) {
        ev.fingerprint = san.computeFingerprint({
          product: inst.product, eventCode: ev.errorCode, category: ev.category,
          module: ev.module, title: ev.title, stackTrace: ev.stackTrace
        });
      }
      const nowIso = sec.now();
      // Reject a repeated delivery of the same event before it changes counts.
      if (ev.idempotencyKey) {
        try {
          await db.query(
            'INSERT INTO telemetry_idempotency (installation_id, idempotency_key, created_at) VALUES (?, ?, ?)',
            [inst.id, ev.idempotencyKey, nowIso]
          );
        } catch (err) {
          if (isDuplicateError(err)) { duplicates += 1; continue; }
          throw err;
        }
      }
      const existing = await db.one(
        'SELECT * FROM diagnostic_events WHERE installation_id = ? AND fingerprint = ? ORDER BY created_at ASC LIMIT 1',
        [inst.id, ev.fingerprint]
      );
      if (existing) {
        const occur = ev.occurredAt || nowIso;
        const firstSeen = existing.first_seen_at && existing.first_seen_at <= occur ? existing.first_seen_at : occur;
        const lastSeen = existing.last_seen_at && existing.last_seen_at >= occur ? existing.last_seen_at : occur;
        const wasResolved = ['resolved', 'false_positive'].includes(String(existing.status || ''));
        const nextStatus = wasResolved ? 'new' : existing.status;
        await db.query(
          `UPDATE diagnostic_events SET occurrence_count = occurrence_count + ?, first_seen_at = ?, last_seen_at = ?,
             app_version = COALESCE(?, app_version), severity = ?, category = COALESCE(?, category),
             event_code = COALESCE(?, event_code), title = ?, message = COALESCE(?, message),
             module = COALESCE(?, module), stack_trace = COALESCE(?, stack_trace),
             status = ?, resolved_at = ?, resolved_by = ? WHERE id = ?`,
          [ev.count, firstSeen, lastSeen, ev.appVersion || null, ev.severity, ev.category || null,
            ev.errorCode || null, ev.title, ev.message || null, ev.module || null, ev.stackTrace || null,
            nextStatus, wasResolved ? null : (existing.resolved_at || null), wasResolved ? null : (existing.resolved_by || null), existing.id]
        );
        if (wasResolved) {
          reopened += 1;
          await db.query(
            'INSERT INTO audit_logs (id, actor_id, actor_email, action, target_type, target_id, details, ip, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [sec.uuid(), null, null, 'diagnostic_event.reopened', 'diagnostic_event', existing.id,
              JSON.stringify({ fingerprint: ev.fingerprint, previousStatus: existing.status }), null, nowIso]
          );
        } else {
          duplicates += 1;
        }
      } else {
        const id = sec.uuid();
        try {
          await db.query(
            `INSERT INTO diagnostic_events (id, hotel_id, installation_id, product, app_version, category, severity, event_code, title, message, module, fingerprint, stack_trace, metadata, occurrence_count, first_seen_at, last_seen_at, status, idempotency_key, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'new', ?, ?)`,
            [id, inst.hotel_id, inst.id, inst.product, ev.appVersion, ev.category, ev.severity, ev.errorCode, ev.title,
              ev.message, ev.module, ev.fingerprint, ev.stackTrace, JSON.stringify(ev.metadata), ev.count,
              ev.occurredAt || nowIso, ev.occurredAt || nowIso, ev.idempotencyKey || null, nowIso]
          );
          accepted += 1;
        } catch (err) {
          if (isDuplicateError(err)) { duplicates += 1; continue; }
          throw err;
        }
      }
      if (ev.severity === 'critical') {
        notifications.emit({
          type: 'critical_error', severity: 'critical',
          title: `Critical error: ${ev.title}`.slice(0, 200),
          body: `${inst.product.toUpperCase()} installation reported a critical error.`,
          hotelId: inst.hotel_id, installationId: inst.id,
          dedupeKey: `critical:${inst.id}:${ev.fingerprint}`
        }).catch(() => {});
      }
    }
    await db.query('UPDATE installations SET last_heartbeat_at = ?, updated_at = ? WHERE id = ?', [sec.now(), sec.now(), inst.id]);
    return res.json({ ok: true, accepted, duplicates, reopened });
  } catch (err) {
    if (err instanceof san.ValidationError) return jsonError(res, err.status, err.message, 'VALIDATION');
    console.error('events error', err.message);
    return jsonError(res, 500, 'Could not store events.', 'SERVER');
  }
});

router.post('/diagnostics/crashes', verifyInstallation, async (req, res) => {
  try {
    const body = req.body || {};
    san.rejectUnknownKeys(body, ['crashes'], 'request');
    if (!Array.isArray(body.crashes) || body.crashes.length === 0) throw new san.ValidationError('crashes must be a non-empty array.');
    if (body.crashes.length > 50) throw new san.ValidationError('Send at most 50 crashes per request.');
    const inst = req.installation;
    let accepted = 0, duplicates = 0, reopened = 0;
    for (const raw of body.crashes) {
      const cr = san.sanitizeCrash(raw);
      if (!raw.fingerprint) {
        cr.fingerprint = san.computeFingerprint({
          product: inst.product, eventCode: cr.errorCode, category: 'crash', module: cr.module,
          errorTitle: cr.errorTitle, stackTrace: cr.stackTrace
        });
      }
      const nowIso = sec.now();
      if (cr.idempotencyKey) {
        try {
          await db.query(
            'INSERT INTO telemetry_idempotency (installation_id, idempotency_key, created_at) VALUES (?, ?, ?)',
            [inst.id, cr.idempotencyKey, nowIso]
          );
        } catch (err) {
          if (isDuplicateError(err)) { duplicates += 1; continue; }
          throw err;
        }
      }
      const existing = await db.one(
        'SELECT * FROM crash_reports WHERE installation_id = ? AND fingerprint = ?',
        [inst.id, cr.fingerprint]
      );
      if (existing) {
        const last = existing.last_seen_at || '';
        const occur = cr.occurredAt || nowIso;
        const wasResolved = ['resolved', 'false_positive'].includes(String(existing.status || ''));
        const nextStatus = wasResolved ? 'new' : existing.status;
        await db.query(
          `UPDATE crash_reports SET occurrence_count = occurrence_count + ?, first_seen_at = ?, last_seen_at = ?,
             app_version = COALESCE(?, app_version), runtime_version = COALESCE(?, runtime_version),
             os = COALESCE(?, os), stack_trace = COALESCE(?, stack_trace),
             status = ?, resolved_at = ?, resolved_by = ? WHERE id = ?`,
          [cr.count, occur < existing.first_seen_at ? occur : existing.first_seen_at,
            occur > last ? occur : last, cr.appVersion || null, cr.runtimeVersion || null,
            cr.os || null, cr.stackTrace || null, nextStatus,
            wasResolved ? null : (existing.resolved_at || null), wasResolved ? null : (existing.resolved_by || null), existing.id]
        );
        if (wasResolved) {
          reopened += 1;
          await db.query(
            'INSERT INTO audit_logs (id, actor_id, actor_email, action, target_type, target_id, details, ip, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [sec.uuid(), null, null, 'crash_group.reopened', 'crash_fingerprint', cr.fingerprint,
              JSON.stringify({ previousStatus: existing.status }), null, nowIso]
          );
        } else {
          duplicates += 1;
        }
      } else {
        try {
          await db.query(
            `INSERT INTO crash_reports (id, hotel_id, installation_id, product, app_version, runtime_version, os, module, error_title, error_code, fingerprint, stack_trace, metadata, occurrence_count, first_seen_at, last_seen_at, status, idempotency_key, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'new', ?, ?)`,
            [sec.uuid(), inst.hotel_id, inst.id, inst.product, cr.appVersion, cr.runtimeVersion, cr.os, cr.module,
              cr.errorTitle, cr.errorCode, cr.fingerprint, cr.stackTrace, JSON.stringify(cr.metadata), cr.count,
              cr.occurredAt || nowIso, cr.occurredAt || nowIso, cr.idempotencyKey || null, nowIso]
          );
          accepted += 1;
        } catch (err) {
          if (isDuplicateError(err)) { duplicates += 1; continue; }
          throw err;
        }
      }
      notifications.emit({
        type: 'application_crash', severity: cr.severity === 'critical' ? 'critical' : 'high',
        title: `Crash: ${cr.errorTitle}`.slice(0, 200),
        body: `A ${inst.product.toUpperCase()} installation reported a crash in ${cr.module || 'the application'}.`,
        hotelId: inst.hotel_id, installationId: inst.id,
        dedupeKey: `crash:${inst.id}:${cr.fingerprint}`
      }).catch(() => {});
    }
    await db.query('UPDATE installations SET last_heartbeat_at = ?, updated_at = ? WHERE id = ?', [sec.now(), sec.now(), inst.id]);
    return res.json({ ok: true, accepted, grouped: duplicates, reopened });
  } catch (err) {
    if (err instanceof san.ValidationError) return jsonError(res, err.status, err.message, 'VALIDATION');
    console.error('crashes error', err.message);
    return jsonError(res, 500, 'Could not store crashes.', 'SERVER');
  }
});

router.post('/security/events', verifyInstallation, async (req, res) => {
  try {
    const body = req.body || {};
    san.rejectUnknownKeys(body, ['events'], 'request');
    if (!Array.isArray(body.events) || body.events.length === 0 || body.events.length > 50) {
      throw new san.ValidationError('events must contain 1 to 50 security events.');
    }
    const inst = req.installation;
    let accepted = 0, duplicates = 0;
    for (const raw of body.events) {
      const ev = san.sanitizeSecurityEvent(raw);
      try {
        await db.query(
          `INSERT INTO security_events (id, hotel_id, installation_id, product, category, severity, title, detail, metadata, idempotency_key, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [sec.uuid(), inst.hotel_id, inst.id, inst.product, ev.category, ev.severity, ev.title, ev.detail,
            JSON.stringify(ev.metadata), ev.idempotencyKey, sec.now()]
        );
        accepted += 1;
        if (ev.severity === 'critical' || ev.severity === 'high') {
          notifications.emit({
            type: 'security_event', severity: ev.severity,
            title: `Security event: ${ev.title}`.slice(0, 200),
            body: `${inst.product.toUpperCase()} installation reported a ${ev.severity} security event (${ev.category}).`,
            hotelId: inst.hotel_id, installationId: inst.id,
            dedupeKey: `sec:${inst.id}:${ev.title}`
          }).catch(() => {});
        }
      } catch (err) {
        if (isDuplicateError(err)) { duplicates += 1; continue; }
        throw err;
      }
    }
    return res.json({ ok: true, accepted, duplicates });
  } catch (err) {
    if (err instanceof san.ValidationError) return jsonError(res, err.status, err.message, 'VALIDATION');
    console.error('security events error', err.message);
    return jsonError(res, 500, 'Could not store security events.', 'SERVER');
  }
});

router.post('/health/snapshots', verifyInstallation, async (req, res) => {
  try {
    const body = req.body || {};
    san.rejectUnknownKeys(body, ['snapshots'], 'request');
    if (!Array.isArray(body.snapshots) || body.snapshots.length === 0 || body.snapshots.length > 20) {
      throw new san.ValidationError('snapshots must contain 1 to 20 snapshots.');
    }
    const inst = req.installation;
    for (const raw of body.snapshots) {
      const h = san.sanitizeHealth(raw);
      await db.query(
        `INSERT INTO health_snapshots (id, hotel_id, installation_id, product, app_version, runtime_version, os, runtime_ok, database_ok, disk_band, memory_band, cpu_band, details, captured_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [sec.uuid(), inst.hotel_id, inst.id, inst.product, h.appVersion, h.runtimeVersion, h.os, h.runtimeOk,
          h.databaseOk, h.diskFreeBand, h.memoryBand, h.cpuBand, JSON.stringify(h.details), h.capturedAt, sec.now()]
      );
      await db.query(
        `UPDATE installations SET app_version = COALESCE(?, app_version), runtime_version = COALESCE(?, runtime_version),
           os = COALESCE(?, os), arch = COALESCE(?, arch), last_heartbeat_at = ?, updated_at = ? WHERE id = ?`,
        [h.appVersion, h.runtimeVersion, h.os, h.arch, sec.now(), sec.now(), inst.id]
      );
      if (h.databaseOk === 0) {
        notifications.emit({
          type: 'database_failure', severity: 'critical',
          title: 'Database connectivity failure',
          body: `${inst.product.toUpperCase()} installation reported a database connectivity failure.`,
          hotelId: inst.hotel_id, installationId: inst.id,
          dedupeKey: `db:${inst.id}`
        }).catch(() => {});
      }
    }
    return res.json({ ok: true, accepted: body.snapshots.length });
  } catch (err) {
    if (err instanceof san.ValidationError) return jsonError(res, err.status, err.message, 'VALIDATION');
    console.error('health error', err.message);
    return jsonError(res, 500, 'Could not store health snapshot.', 'SERVER');
  }
});

router.post('/findings', verifyInstallation, async (req, res) => {
  try {
    const body = req.body || {};
    san.rejectUnknownKeys(body, ['findings'], 'request');
    if (!Array.isArray(body.findings) || body.findings.length === 0 || body.findings.length > 100) {
      throw new san.ValidationError('findings must contain 1 to 100 findings.');
    }
    const inst = req.installation;
    let accepted = 0;
    for (const raw of body.findings) {
      const f = san.sanitizeFinding(raw);
      const nowIso = sec.now();
      const existing = await db.one('SELECT * FROM security_findings WHERE fingerprint = ? AND installation_id = ?', [f.fingerprint, inst.id]);
      if (existing) {
        await db.query(
          `UPDATE security_findings SET last_seen_at = ?, severity = ?, status = CASE WHEN status = 'resolved' THEN 'new' ELSE status END,
             evidence = ?, remediation = COALESCE(?, remediation) WHERE id = ?`,
          [nowIso, f.severity, JSON.stringify(f.evidence), f.remediation, existing.id]
        );
      } else {
        await db.query(
          `INSERT INTO security_findings (id, hotel_id, installation_id, product, finding_type, engine, title, description, severity, confidence, status, fingerprint, file_path, file_hash, rule_id, package_name, installed_version, fixed_version, cve, remediation, evidence, first_seen_at, last_seen_at, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'new', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [sec.uuid(), inst.hotel_id, inst.id, inst.product, f.findingType, f.engine, f.title, f.description,
            f.severity, f.confidence, f.fingerprint, f.filePath, f.fileHash, f.ruleId, f.packageName,
            f.installedVersion, f.fixedVersion, f.cve, f.remediation, JSON.stringify(f.evidence), nowIso, nowIso, nowIso]
        );
        accepted += 1;
      }
      if (f.findingType === 'dependency') {
        const depFp = san.computeFingerprint({ product: f.repository || '', eventCode: f.osvId || f.packageName || '', category: 'dependency', module: f.file || '', title: f.title });
        const dep = await db.one('SELECT id FROM dependency_findings WHERE fingerprint = ?', [depFp]);
        if (dep) {
          await db.query('UPDATE dependency_findings SET status = ?, updated_at = ? WHERE id = ?', [f.status, nowIso, dep.id]);
        } else {
          await db.query(
            `INSERT INTO dependency_findings (id, hotel_id, installation_id, product, repository, branch, commit_id, file, line, package_name, installed_version, fixed_version, osv_id, severity, exploitability, recommended_fix, status, fingerprint, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            [sec.uuid(), inst.hotel_id, inst.id, inst.product, f.repository || 'unknown', f.branch, f.commitId,
              f.file, f.line, f.packageName, f.installedVersion, f.fixedVersion, f.osvId, f.severity,
              f.exploitability, f.remediation, f.status, depFp, nowIso, nowIso]
          );
        }
      }
      if (f.severity === 'critical' || f.severity === 'high') {
        notifications.emit({
          type: f.findingType === 'malware' ? 'malware_detected' : 'security_finding',
          severity: f.severity,
          title: `${f.findingType === 'malware' ? 'Malware' : 'Security'} finding: ${f.title}`.slice(0, 200),
          body: `${inst.product.toUpperCase()} installation reported a ${f.severity} finding from ${f.engine || 'unknown engine'}.`,
          hotelId: inst.hotel_id, installationId: inst.id,
          dedupeKey: `finding:${inst.id}:${f.fingerprint}`
        }).catch(() => {});
      }
    }
    return res.json({ ok: true, accepted });
  } catch (err) {
    if (err instanceof san.ValidationError) return jsonError(res, err.status, err.message, 'VALIDATION');
    console.error('findings error', err.message);
    return jsonError(res, 500, 'Could not store findings.', 'SERVER');
  }
});

router.post('/installations/heartbeat', verifyInstallation, async (req, res) => {
  try {
    const body = req.body || {};
    san.rejectUnknownKeys(body, ['appVersion', 'runtimeVersion', 'os', 'arch', 'domain', 'status', 'queueDepth', 'metadata', 'hotelName', 'hotelEmail', 'hotelPhone', 'hotelCity', 'hotelCountry', 'ownerName'], 'heartbeat');
    const inst = req.installation;
    const nowIso = sec.now();
    const appVersion = san.str(body.appVersion, 40, 'appVersion');
    const runtimeVersion = san.str(body.runtimeVersion, 60, 'runtimeVersion');
    const osName = san.str(body.os, 80, 'os');
    const arch = san.str(body.arch, 40, 'arch');
    const domain = san.str(body.domain, 200, 'domain');
    const status = body.status && ['online', 'degraded'].includes(body.status) ? body.status : 'online';
    await db.query(
      `UPDATE installations SET last_heartbeat_at = ?, updated_at = ?, status = CASE WHEN status = 'suspended' OR status = 'revoked' THEN status ELSE 'active' END,
         app_version = COALESCE(?, app_version), runtime_version = COALESCE(?, runtime_version), os = COALESCE(?, os),
         arch = COALESCE(?, arch), domain = COALESCE(?, domain), environment = COALESCE(environment, 'production') WHERE id = ?`,
      [nowIso, nowIso, appVersion, runtimeVersion, osName, arch, domain, inst.id]
    );
    // A heartbeat can carry the hotel's own business contact details. Only
    // blank or placeholder fields are filled; saved admin values stay as they are.
    let hotel = await db.one('SELECT * FROM hotels WHERE id = ?', [inst.hotel_id]);
    const contact = cleanHotelContact(body);
    if (hotel) {
      hotel = await fillHotelContact(hotel, contact, nowIso);
      hotel = await consolidateHotels(hotel, contact);
      try {
        const fresh = await db.one('SELECT * FROM installations WHERE id = ?', [inst.id]);
        if (fresh) await consolidateInstallations(fresh, hotel.id, inst.product);
      } catch (cleanupErr) { /* cleanup must not break heartbeat */ }
    }
    return res.json({ ok: true, config: reportingConfig(), serverTime: sec.now(), reportedStatus: status });
  } catch (err) {
    if (err instanceof san.ValidationError) return jsonError(res, err.status, err.message, 'VALIDATION');
    console.error('heartbeat error', err.message);
    return jsonError(res, 500, 'Heartbeat failed.', 'SERVER');
  }
});

router.get('/installations/config', verifyInstallation, (req, res) => {
  return res.json({ ok: true, config: reportingConfig(), serverTime: sec.now() });
});

router.post('/installations/rotate-credentials', verifyInstallation, async (req, res) => {
  try {
    const body = req.body || {};
    san.rejectUnknownKeys(body, [], 'rotate request');
    const inst = req.installation;
    const keyId = `ik_${sec.randomToken(8)}`;
    const secret = sec.randomToken(32);
    const nowIso = sec.now();
    await db.query('UPDATE installation_credentials SET status = ?, rotated_at = ? WHERE id = ?', ['rotated', nowIso, req.credential.id]);
    await db.query(
      'INSERT INTO installation_credentials (id, installation_id, key_id, secret_enc, status, created_at) VALUES (?, ?, ?, ?, ?, ?)',
      [sec.uuid(), inst.id, keyId, sec.encrypt(secret), 'active', nowIso]
    );
    await audit(null, 'installation.credentials_rotated', 'installation', inst.id, { keyId, self: true });
    return res.json({ ok: true, keyId, secret, rotatedAt: nowIso });
  } catch (err) {
    if (err instanceof san.ValidationError) return jsonError(res, err.status, err.message, 'VALIDATION');
    console.error('rotate error', err.message);
    return jsonError(res, 500, 'Credential rotation failed.', 'SERVER');
  }
});

router.get('/health', async (req, res) => {
  try {
    await db.query('SELECT 1');
    return res.json({ ok: true, service: 'nexuzy-central-diagnostics', version: config.version, database: 'ok', time: sec.now() });
  } catch (err) {
    return res.status(503).json({ ok: false, database: 'error' });
  }
});

module.exports = { router, audit, rateLimit, reportingConfig, consolidateInstallations, consolidateAllInstallations };
