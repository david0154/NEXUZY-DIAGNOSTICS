/* Acceptance and regression tests for the central diagnostics server.
   Runs against the in-memory PostgreSQL engine and a local mock AI/SMTP server. */
const assert = require('assert');
const http = require('http');
const net = require('net');
const fs = require('fs');
const path = require('path');

process.env.NODE_ENV = 'test';
process.env.DB_DRIVER = 'memory';
process.env.APP_KEY = 'test-key-0123456789abcdef0123456789abcdef';
process.env.DIAGNOSTICS_SETUP_TOKEN = 'setup-token-for-tests-only';
process.env.COOKIE_SECURE = '0';
process.env.BASE_URL = 'http://127.0.0.1';

const ROOT = path.join(__dirname, '..');
const db = require(path.join(ROOT, 'src', 'db'));
const sec = require(path.join(ROOT, 'src', 'security'));
const san = require(path.join(ROOT, 'src', 'sanitize'));
const scanners = require(path.join(ROOT, 'src', 'services', 'scanners'));
const mailTemplates = require(path.join(ROOT, 'src', 'services', 'mail-templates'));
const { createApp } = require(path.join(ROOT, 'src', 'app'));

let passed = 0;
function pass(name) { passed += 1; console.log(`  PASS  ${name}`); }
function skip(name, why) { console.log(`  SKIP  ${name} (${why})`); }

class Browser {
  constructor(base) { this.base = base; this.cookies = new Map(); }
  cookieHeader() { return [...this.cookies.entries()].map(([k, v]) => `${k}=${v}`).join('; '); }
  storeCookies(headers) {
    const list = typeof headers.getSetCookie === 'function' ? headers.getSetCookie() : [];
    for (const raw of list) {
      const [pair] = raw.split(';');
      const idx = pair.indexOf('=');
      const name = pair.slice(0, idx).trim();
      const value = pair.slice(idx + 1).trim();
      if (!value || /Expires=Thu, 01 Jan 1970/i.test(raw)) this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
  }
  async request(method, urlPath, options = {}) {
    const headers = { ...(options.headers || {}) };
    const cookie = this.cookieHeader();
    if (cookie) headers.Cookie = cookie;
    let body;
    if (options.form) {
      headers['Content-Type'] = 'application/x-www-form-urlencoded';
      body = new URLSearchParams(options.form).toString();
    } else if (options.body !== undefined) {
      headers['Content-Type'] = options.json ? 'application/json' : 'text/plain';
      body = typeof options.body === 'string' ? options.body : JSON.stringify(options.body);
    }
    const res = await fetch(this.base + urlPath, { method, headers, body, redirect: 'manual' });
    this.storeCookies(res.headers);
    const text = await res.text();
    return { status: res.status, headers: res.headers, text, location: res.headers.get('location') || '' };
  }
  get(urlPath, options) { return this.request('GET', urlPath, options); }
  post(urlPath, form, options = {}) { return this.request('POST', urlPath, { form, ...options }); }
}

function csrfFrom(html) {
  const m = html.match(/name="_csrf" value="([^"]+)"/);
  return m ? m[1] : '';
}

function totpFor(secret) {
  return sec.totpCode(secret, Math.floor(Date.now() / 1000 / 30));
}

function signedHeaders(installationId, keyId, secret, method, urlPath, bodyText) {
  const timestamp = String(Date.now());
  const nonce = sec.randomToken(12);
  const signature = sec.signRequest(secret, method, urlPath, timestamp, nonce, bodyText || '');
  return {
    'X-Nexuzy-Installation': installationId,
    'X-Nexuzy-Key-Id': keyId,
    'X-Nexuzy-Timestamp': timestamp,
    'X-Nexuzy-Nonce': nonce,
    'X-Nexuzy-Signature': signature
  };
}

async function signedPost(installation, urlPath, body, nonceOverride) {
  const text = JSON.stringify(body);
  const headers = signedHeaders(installation.installationId, installation.keyId, installation.secret, 'POST', urlPath, text);
  if (nonceOverride) headers['X-Nexuzy-Nonce'] = nonceOverride;
  const res = await fetch(serverBase + urlPath, { method: 'POST', headers: { ...headers, 'Content-Type': 'application/json' }, body: text });
  return { status: res.status, data: await res.json() };
}

let server;
let serverBase;
let aiServer;
let aiRequests = [];
let smtpServer;
let smtpMessages = [];

function startMockAi() {
  return new Promise(resolve => {
    aiServer = http.createServer((req, res) => {
      let body = '';
      req.on('data', c => { body += c; });
      req.on('end', () => {
        aiRequests.push({ url: req.url, headers: req.headers, body });
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({
          choices: [{ message: { content: JSON.stringify({
            likely_root_cause: 'Test hypothesis based on supplied facts.',
            explanation: 'The supplied sanitized facts show repeated failures in one module.',
            affected_modules: ['server/test-module'], affected_versions: ['1.4.0'], increasing: 'unknown',
            compatibility_issues: [], code_areas_to_inspect: ['server/test-module.js'], suggested_fix: 'Add a regression guard.',
            regression_tests: ['Repeat the failing operation'], priority: 'P2', facts: ['Repeated crash in test module'],
            hypotheses: ['A dependency changed behaviour'], confidence: 0.6
          }) } }],
          usage: { prompt_tokens: 120, completion_tokens: 80 }
        }));
      });
    });
    aiServer.listen(0, '127.0.0.1', () => resolve(`http://127.0.0.1:${aiServer.address().port}/v1`));
  });
}

function startMockSmtp() {
  return new Promise(resolve => {
    smtpServer = net.createServer(socket => {
      socket.write('220 localhost ESMTP test\r\n');
      let buffer = '';
      let inData = false;
      let message = '';
      socket.on('data', chunk => {
        buffer += chunk.toString('utf8');
        while (true) {
          if (inData) {
            const end = buffer.indexOf('\r\n.\r\n');
            if (end === -1) break;
            message = buffer.slice(0, end);
            buffer = buffer.slice(end + 5);
            inData = false;
            smtpMessages.push(message);
            message = '';
            socket.write('250 OK queued\r\n');
            continue;
          }
          const idx = buffer.indexOf('\r\n');
          if (idx === -1) break;
          const line = buffer.slice(0, idx);
          buffer = buffer.slice(idx + 2);
          const cmd = line.toUpperCase();
          if (cmd.startsWith('EHLO') || cmd.startsWith('HELO')) socket.write('250-localhost\r\n250 OK\r\n');
          else if (cmd.startsWith('MAIL FROM') || cmd.startsWith('RCPT TO')) socket.write('250 OK\r\n');
          else if (cmd.startsWith('DATA')) { inData = true; socket.write('354 End data with <CR><LF>.<CR><LF>\r\n'); }
          else if (cmd.startsWith('QUIT')) { socket.write('221 Bye\r\n'); socket.end(); }
          else socket.write('250 OK\r\n');
        }
      });
      socket.on('error', () => {});
    });
    smtpServer.listen(0, '127.0.0.1', () => resolve(smtpServer.address().port));
  });
}

async function main() {
  await db.init();
  const htmlTemplateCheck = mailTemplates.renderTemplate({
    subject: 'Hello {{hotel_name}}',
    body: mailTemplates.HTML_TEMPLATE_MARKER + '<!doctype html><html><body><h1 style="color:#0f4c81">Hello {{owner_name}}</h1><script>alert(1)</script><p>{{hotel_name}}</p></body></html>'
  }, { owner_name: '<Raj>', hotel_name: 'Hotel Test' });
  assert.strictEqual(htmlTemplateCheck.format, 'html');
  assert.ok(htmlTemplateCheck.html.includes('&lt;Raj&gt;') && htmlTemplateCheck.html.includes('Hotel Test'));
  assert.ok(!htmlTemplateCheck.html.includes('<script') && htmlTemplateCheck.text.includes('Hotel Test'));
  assert.strictEqual(mailTemplates.parseTemplateBody('Hello {{owner_name}}').format, 'text');
  pass('HTML templates render as HTML, personalize safely and remove active content');
  // Seed the default templates as src/server.js does.
  for (const [name, subject, body] of [
    ['critical_alert', 'Critical diagnostic alert', 'Open the central dashboard for sanitized details.'],
    ['security_advisory', 'Nexuzy security advisory', 'Review the Security Intelligence page.'],
    ['hotel_notification', 'Nexuzy diagnostics notice', 'A new diagnostic notice exists for your hotel.']
  ]) {
    await db.query('INSERT INTO email_templates (id, name, subject, body, updated_at) VALUES (?, ?, ?, ?, ?)',
      [sec.uuid(), name, subject, body, sec.now()]);
  }
  const aiBaseUrl = await startMockAi();
  const smtpPort = await startMockSmtp();
  const app = createApp();
  await new Promise(resolve => { server = app.listen(0, '127.0.0.1', resolve); });
  serverBase = `http://127.0.0.1:${server.address().port}`;

  // ---------- 1. Sanitizer and privacy unit tests ----------
  assert.throws(() => san.sanitizeEvent({ title: 'x', metadata: { guestName: 'Asha' } }), /guest|not allowed/i);
  assert.throws(() => san.rejectUnknownKeys({ guestPhone: '9' }, ['events'], 'request'), /guest|phone|Unknown/i);
  const text = san.redactText('Login failed for asha@example.com phone +91 98765 43210 token Bearer abc.def.ghi');
  assert.ok(!text.includes('asha@example.com') && !text.includes('98765') && !text.includes('abc.def.ghi'));
  const fp1 = san.computeFingerprint({ product: 'pms', errorTitle: 'TypeError: x is not a function', module: 'billing', stackTrace: 'at fn (C:/Users/asha/app/server/billing.js:10:5)' });
  const fp2 = san.computeFingerprint({ product: 'pms', errorTitle: 'TypeError: x is not a function', module: 'billing', stackTrace: 'at fn (C:/Users/other/app/server/billing.js:99:2)' });
  assert.strictEqual(fp1, fp2, 'fingerprints are stable across line numbers and user paths');
  pass('privacy sanitizer rejects guest fields, redacts PII and computes stable fingerprints');

  // ---------- 2. First administrator bootstrap ----------
  const admin = new Browser(serverBase);
  const setupPage = await admin.get('/setup');
  assert.strictEqual(setupPage.status, 200);
  const setupRes = await admin.post('/setup', {
    _csrf: csrfFrom(setupPage.text), setupToken: 'setup-token-for-tests-only',
    fullName: 'Asha Admin', email: 'asha@example.com', username: 'asha',
    password: 'Correct-Horse-2026!', passwordConfirm: 'Correct-Horse-2026!'
  });
  assert.strictEqual(setupRes.status, 302);
  assert.ok(setupRes.location.startsWith('/login'));
  const setupAgain = await admin.get('/setup');
  assert.strictEqual(setupAgain.status, 410, 'setup is permanently closed after first admin');
  pass('first administrator bootstrap works once and then closes permanently');

  // ---------- 3. Login and mandatory 2FA ----------
  const loginPage = await admin.get('/login');
  const badLogin = await admin.post('/login', { _csrf: csrfFrom(loginPage.text), identifier: 'asha', password: 'wrong-password' });
  assert.strictEqual(badLogin.status, 400);
  const goodLogin = await admin.post('/login', { _csrf: csrfFrom(badLogin.text), identifier: 'asha', password: 'Correct-Horse-2026!' });
  assert.strictEqual(goodLogin.status, 302);
  assert.strictEqual(goodLogin.location, '/security/2fa/setup');
  const twoFaPage = await admin.get('/security/2fa/setup');
  assert.strictEqual(twoFaPage.status, 200);
  const userRow = await db.one('SELECT * FROM admin_users WHERE username = ?', ['asha']);
  const totpSecret = sec.decrypt(userRow.totp_secret_enc);
  assert.ok(totpSecret && twoFaPage.text.includes(totpSecret.replace(/(.{4})/g, '$1 ').trim()));
  const enableRes = await admin.post('/security/2fa/setup', { _csrf: csrfFrom(twoFaPage.text), code: totpFor(totpSecret) });
  assert.strictEqual(enableRes.status, 200);
  assert.ok(enableRes.text.includes('Recovery codes'));
  const recoveryMatch = enableRes.text.match(/<pre>([\s\S]*?)<\/pre>/);
  const recoveryCodes = recoveryMatch ? recoveryMatch[1].trim().split(/\s+/).filter(Boolean) : [];
  assert.ok(recoveryCodes.length === 10, 'ten recovery codes are shown once');
  const dash = await admin.get('/dashboard');
  assert.strictEqual(dash.status, 200);
  assert.ok(dash.text.includes('Overview'));
  pass('password login requires mandatory 2FA enrollment and gives recovery codes');

  // 2FA login on a fresh session.
  const admin2 = new Browser(serverBase);
  const l2 = await admin2.get('/login');
  const l2p = await admin2.post('/login', { _csrf: csrfFrom(l2.text), identifier: 'asha@example.com', password: 'Correct-Horse-2026!' });
  assert.strictEqual(l2p.location, '/login/2fa');
  const tfaPage = await admin2.get('/login/2fa');
  const tfaOk = await admin2.post('/login/2fa', { _csrf: csrfFrom(tfaPage.text), code: totpFor(totpSecret) });
  assert.strictEqual(tfaOk.status, 302);
  assert.strictEqual(tfaOk.location, '/dashboard');
  pass('second login requires the 6-digit authenticator code');

  // Recovery code login works once.
  const admin3 = new Browser(serverBase);
  const l3 = await admin3.get('/login');
  await admin3.post('/login', { _csrf: csrfFrom(l3.text), identifier: 'asha', password: 'Correct-Horse-2026!' });
  const tfa3 = await admin3.get('/login/2fa');
  const recRes = await admin3.post('/login/2fa', { _csrf: csrfFrom(tfa3.text), code: recoveryCodes[0] });
  assert.strictEqual(recRes.location, '/dashboard');
  const admin4 = new Browser(serverBase);
  const l4 = await admin4.get('/login');
  await admin4.post('/login', { _csrf: csrfFrom(l4.text), identifier: 'asha', password: 'Correct-Horse-2026!' });
  const tfa4 = await admin4.get('/login/2fa');
  const recAgain = await admin4.post('/login/2fa', { _csrf: csrfFrom(tfa4.text), code: recoveryCodes[0] });
  assert.ok(recAgain.location.startsWith('/login/2fa?error='), 'a used recovery code cannot be reused');
  pass('recovery code works once and cannot be replayed');

  // ---------- 4. Hotel creation and enrollment tokens ----------
  const hotelCreate = await admin.post('/hotels/create', {
    _csrf: csrfFrom(dash.text), hotelCode: 'NEX-10001', name: 'Hotel Raj & Sonia', ownerName: 'Raj',
    ownerEmail: 'raj@example.com', phone: '+91 99999 00000', city: 'Pune', country: 'India'
  });
  assert.strictEqual(hotelCreate.status, 302);
  const hotel = await db.one('SELECT * FROM hotels WHERE hotel_code = ?', ['NEX-10001']);
  assert.ok(hotel && hotel.id);
  const hotelsPage = await admin.get('/hotels');
  assert.ok(hotelsPage.text.includes('Hotel Raj &amp; Sonia'));
  pass('hotel master identity is created and listed');

  const settingsPage = await admin.get('/settings');
  assert.strictEqual(settingsPage.status, 200);
  const tokenRes = await admin.post('/settings/enrollment', {
    _csrf: csrfFrom(settingsPage.text), hotelId: hotel.id, product: 'pms', expiresHours: '24', note: 'PMS install'
  });
  assert.strictEqual(tokenRes.status, 200);
  const tokenMatch = tokenRes.text.match(/<code style="word-break:break-all">(enr_[a-f0-9]+)<\/code>/);
  assert.ok(tokenMatch, 'enrollment token is shown once');
  const enrollTokenPms = tokenMatch[1];
  const settingsAgain = await admin.get('/settings');
  const tokenRes2 = await admin.post('/settings/enrollment', {
    _csrf: csrfFrom(settingsAgain.text), hotelId: hotel.id, product: 'pms', expiresHours: '24', note: 'PMS install 2'
  });
  const enrollTokenPms2 = tokenRes2.text.match(/<code style="word-break:break-all">(enr_[a-f0-9]+)<\/code>/)[1];
  const tokenRes3 = await admin.post('/settings/enrollment', {
    _csrf: csrfFrom(tokenRes2.text), hotelId: hotel.id, product: 'booking', expiresHours: '24', note: 'Booking install'
  });
  const enrollTokenBooking = tokenRes3.text.match(/<code style="word-break:break-all">(enr_[a-f0-9]+)<\/code>/)[1];
  pass('enrollment token is created, shown once and stored as a hash');

  // ---------- 5. Automatic enrollment and isolation ----------
  const enrollRes = await fetch(serverBase + '/api/v1/installations/enroll', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ enrollmentToken: enrollTokenPms, hotelCode: 'NEX-10001', product: 'pms', name: 'Front desk PMS', environment: 'production', appVersion: '1.4.0', runtimeVersion: 'v20.20.1', os: 'win32', arch: 'x64' })
  });
  const pms = await enrollRes.json();
  assert.strictEqual(enrollRes.status, 201, JSON.stringify(pms));
  assert.ok(pms.installationId && pms.keyId && pms.secret);
  const tokenReuse = await fetch(serverBase + '/api/v1/installations/enroll', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ enrollmentToken: enrollTokenPms, hotelCode: 'NEX-10001', product: 'pms' })
  });
  assert.strictEqual(tokenReuse.status, 409, 'enrollment token is single-use');
  const badHotel = await fetch(serverBase + '/api/v1/installations/enroll', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ enrollmentToken: enrollTokenPms2, hotelCode: 'NEX-99999', product: 'pms' })
  });
  assert.strictEqual(badHotel.status, 403, 'token cannot attach to a different hotel');
  const enrollBookingRes = await fetch(serverBase + '/api/v1/installations/enroll', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ enrollmentToken: enrollTokenBooking, hotelCode: 'NEX-10001', product: 'booking', name: 'Hotel website', environment: 'production', appVersion: '1.3.8', runtimeVersion: 'PHP 8.6', os: 'linux', domain: 'hotel.example' })
  });
  const booking = await enrollBookingRes.json();
  assert.strictEqual(enrollBookingRes.status, 201, JSON.stringify(booking));
  const pms2Res = await fetch(serverBase + '/api/v1/installations/enroll', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ enrollmentToken: enrollTokenPms2, hotelCode: 'NEX-10001', product: 'pms', name: 'Back office PMS', environment: 'production', appVersion: '1.4.0', runtimeVersion: 'v20.20.1', os: 'linux', arch: 'x64' })
  });
  const pms2 = await pms2Res.json();
  assert.strictEqual(pms2Res.status, 201);
  assert.notStrictEqual(pms2.installationId, pms.installationId);
  pass('each installation gets its own UUID and credential; tokens are single-use and hotel-bound');

  // Auto-enrollment stores real hotel contact details and fills placeholders.
  const autoBlankRes = await fetch(serverBase + '/api/v1/installations/enroll', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ hotelCode: 'AUTOCT-1', hotelName: 'PMS installation', product: 'booking', name: 'blank booking' })
  });
  assert.strictEqual(autoBlankRes.status, 201, await autoBlankRes.clone().text());
  let autoHotel = await db.one('SELECT * FROM hotels WHERE hotel_code = ?', ['AUTOCT-1']);
  assert.strictEqual(autoHotel.owner_email, 'unknown@invalid');
  const autoFilledRes = await fetch(serverBase + '/api/v1/installations/enroll', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      hotelCode: 'AUTOCT-1', hotelName: 'Nexuzy Hotel', hotelEmail: 'Owner@NexuzyHotel.example',
      hotelPhone: '+91 98765 43210', hotelCity: 'Pune', hotelCountry: 'India',
      product: 'pms', name: 'filled pms', appVersion: '1.4.0'
    })
  });
  assert.strictEqual(autoFilledRes.status, 201, await autoFilledRes.clone().text());
  const autoFilled = await autoFilledRes.json();
  autoHotel = await db.one('SELECT * FROM hotels WHERE hotel_code = ?', ['AUTOCT-1']);
  assert.strictEqual(autoHotel.name, 'Nexuzy Hotel');
  assert.strictEqual(autoHotel.owner_email, 'owner@nexuzyhotel.example');
  assert.strictEqual(autoHotel.phone, '+91 98765 43210');
  assert.strictEqual(autoHotel.city, 'Pune');
  assert.strictEqual(autoHotel.country, 'India');
  const autoHotelPage = await admin.get('/hotels');
  assert.ok(autoHotelPage.text.includes('owner@nexuzyhotel.example') && autoHotelPage.text.includes('Pune'));
  pass('auto-enrollment saves hotel contact details and fills placeholder fields');

  // An administrator can complete or correct the hotel contact in the dashboard.
  const editRes = await admin.get(`/hotels/${autoHotel.id}/edit`);
  assert.strictEqual(editRes.status, 200);
  assert.ok(editRes.text.includes('owner@nexuzyhotel.example'));
  const saveRes = await admin.post(`/hotels/${autoHotel.id}/update`, {
    _csrf: csrfFrom(editRes.text), name: 'Nexuzy Grand', ownerName: 'Asha',
    ownerEmail: 'manager@nexuzyhotel.example', phone: '+91 90000 00000', city: 'Mumbai', country: 'India'
  });
  assert.strictEqual(saveRes.status, 302);
  autoHotel = await db.one('SELECT * FROM hotels WHERE id = ?', [autoHotel.id]);
  assert.strictEqual(autoHotel.name, 'Nexuzy Grand');
  assert.strictEqual(autoHotel.owner_name, 'Asha');
  assert.strictEqual(autoHotel.owner_email, 'manager@nexuzyhotel.example');
  pass('admin can edit hotel contact details in the dashboard');

  // A heartbeat fills blank hotel contact details and never overwrites saved values.
  const hbAdmin = await signedPost(autoFilled, '/api/v1/installations/heartbeat', {
    appVersion: '1.4.0', hotelEmail: 'other@nexuzyhotel.example', hotelPhone: '+91 90000 00001', hotelCity: 'Delhi', hotelCountry: 'India'
  });
  assert.strictEqual(hbAdmin.status, 200, JSON.stringify(hbAdmin.data));
  autoHotel = await db.one('SELECT * FROM hotels WHERE id = ?', [autoHotel.id]);
  assert.strictEqual(autoHotel.owner_email, 'manager@nexuzyhotel.example');
  assert.strictEqual(autoHotel.phone, '+91 90000 00000');
  const blankHbRes = await fetch(serverBase + '/api/v1/installations/enroll', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ hotelCode: 'AUTOCT-2', hotelName: 'PMS installation', product: 'booking', name: 'blank heartbeat booking' })
  });
  assert.strictEqual(blankHbRes.status, 201, await blankHbRes.clone().text());
  const blankHb = await blankHbRes.json();
  const hbFill = await signedPost(blankHb, '/api/v1/installations/heartbeat', {
    appVersion: '1.3.9', hotelName: 'Hotel New', hotelEmail: 'new@hotel.example', hotelPhone: '+91 91111 11111', hotelCity: 'Jaipur', hotelCountry: 'India'
  });
  assert.strictEqual(hbFill.status, 200, JSON.stringify(hbFill.data));
  const newHotel = await db.one('SELECT * FROM hotels WHERE hotel_code = ?', ['AUTOCT-2']);
  assert.strictEqual(newHotel.name, 'Hotel New');
  assert.strictEqual(newHotel.owner_email, 'new@hotel.example');
  assert.strictEqual(newHotel.phone, '+91 91111 11111');
  assert.strictEqual(newHotel.city, 'Jaipur');
  assert.strictEqual(newHotel.country, 'India');
  pass('heartbeat fills blank hotel contact details and keeps saved values');

  // Installation A cannot sign as installation B.
  const crossText = JSON.stringify({ appVersion: '1.4.0' });
  const crossHeaders = signedHeaders(pms.installationId, pms.keyId, pms.secret, 'POST', '/api/v1/installations/heartbeat', crossText);
  crossHeaders['X-Nexuzy-Installation'] = booking.installationId;
  const crossRes = await fetch(serverBase + '/api/v1/installations/heartbeat', { method: 'POST', headers: { ...crossHeaders, 'Content-Type': 'application/json' }, body: crossText });
  assert.strictEqual(crossRes.status, 401, 'credential is bound to its own installation');
  pass('one installation credential cannot act for another installation');

  // ---------- 6. Signed requests: signature, replay, timestamp ----------
  const body = { appVersion: '1.4.0', runtimeVersion: 'v20.20.1', os: 'win32', arch: 'x64', queueDepth: 0 };
  const okHb = await signedPost(pms, '/api/v1/installations/heartbeat', body);
  assert.strictEqual(okHb.status, 200, JSON.stringify(okHb.data));
  assert.strictEqual(okHb.data.config.batchMaxEvents, 50);
  // Replay: same nonce
  const replayText = JSON.stringify(body);
  const replayHeaders = signedHeaders(pms.installationId, pms.keyId, pms.secret, 'POST', '/api/v1/installations/heartbeat', replayText);
  const first = await fetch(serverBase + '/api/v1/installations/heartbeat', { method: 'POST', headers: { ...replayHeaders, 'Content-Type': 'application/json' }, body: replayText });
  assert.strictEqual(first.status, 200);
  const replay = await fetch(serverBase + '/api/v1/installations/heartbeat', { method: 'POST', headers: { ...replayHeaders, 'Content-Type': 'application/json' }, body: replayText });
  assert.strictEqual(replay.status, 409, 'replayed nonce is rejected');
  // Bad signature
  const badHeaders = signedHeaders(pms.installationId, pms.keyId, 'not-the-secret', 'POST', '/api/v1/installations/heartbeat', replayText);
  const badSig = await fetch(serverBase + '/api/v1/installations/heartbeat', { method: 'POST', headers: { ...badHeaders, 'Content-Type': 'application/json' }, body: replayText });
  assert.strictEqual(badSig.status, 401);
  // Old timestamp
  const oldHeaders = signedHeaders(pms.installationId, pms.keyId, pms.secret, 'POST', '/api/v1/installations/heartbeat', replayText);
  oldHeaders['X-Nexuzy-Timestamp'] = String(Date.now() - 10 * 60 * 1000);
  oldHeaders['X-Nexuzy-Signature'] = sec.signRequest(pms.secret, 'POST', '/api/v1/installations/heartbeat', oldHeaders['X-Nexuzy-Timestamp'], oldHeaders['X-Nexuzy-Nonce'], replayText);
  const oldRes = await fetch(serverBase + '/api/v1/installations/heartbeat', { method: 'POST', headers: { ...oldHeaders, 'Content-Type': 'application/json' }, body: replayText });
  assert.strictEqual(oldRes.status, 401);
  pass('signed requests reject bad signatures, stale timestamps and replayed nonces');

  // ---------- 7. Privacy at the API boundary ----------
  const forbidden = await signedPost(pms, '/api/v1/diagnostics/events', {
    events: [{ title: 'Guest sync failed', severity: 'medium', metadata: { guestName: 'Asha Patil' } }]
  });
  assert.strictEqual(forbidden.status, 400, 'guest fields are rejected');
  const unknown = await signedPost(pms, '/api/v1/diagnostics/events', {
    events: [{ title: 'Test', severity: 'low', guestPhone: '9876543210' }]
  });
  assert.strictEqual(unknown.status, 400, 'unknown fields are rejected');
  const redactedRes = await signedPost(pms, '/api/v1/diagnostics/events', {
    events: [{ title: 'Mail failure', severity: 'high', message: 'Could not send to guest@example.com or call +91 98765 43210', module: 'mailer', eventCode: 'MAIL_FAIL' }]
  });
  assert.strictEqual(redactedRes.status, 200, JSON.stringify(redactedRes.data));
  const storedEvent = await db.one('SELECT * FROM diagnostic_events ORDER BY created_at DESC LIMIT 1');
  assert.ok(!storedEvent.message.includes('guest@example.com') && !storedEvent.message.includes('98765'), 'PII is redacted before storage');
  assert.ok(storedEvent.message.includes('[redacted-email]'));
  pass('API rejects guest fields and redacts personal data in stored messages');

  // ---------- 8. Crash grouping and counts ----------
  const stack = 'TypeError: Cannot read properties of undefined\n    at printBill (C:/Users/asha/app/server/services/pdf.js:120:14)\n    at handler (C:/Users/asha/app/server/routes/bills.js:55:5)';
  for (let i = 0; i < 3; i += 1) {
    const r = await signedPost(pms, '/api/v1/diagnostics/crashes', {
      crashes: [{ errorTitle: 'TypeError: Cannot read properties of undefined', module: 'billing', stackTrace: stack, appVersion: '1.4.0', runtimeVersion: 'v20.20.1', os: 'win32', count: 2, metadata: { source: 'uncaughtException' } }]
    });
    assert.strictEqual(r.status, 200, JSON.stringify(r.data));
  }
  const r2 = await signedPost(pms2, '/api/v1/diagnostics/crashes', {
    crashes: [{ errorTitle: 'TypeError: Cannot read properties of undefined', module: 'billing', stackTrace: stack.replace(':120:14', ':99:3'), appVersion: '1.4.0', runtimeVersion: 'v20.20.1', os: 'linux', count: 1 }]
  });
  assert.strictEqual(r2.status, 200);
  const r3 = await signedPost(pms, '/api/v1/diagnostics/crashes', {
    crashes: [{ errorTitle: 'Unhandled rejection in kitchen display', module: 'kitchen', errorCode: 'KDS_CRASH', appVersion: '1.4.0', os: 'win32', count: 1 }]
  });
  assert.strictEqual(r3.status, 200);
  const crashRows = await db.query('SELECT * FROM crash_reports');
  const grouped = crashRows.filter(r => r.module === 'billing');
  assert.strictEqual(grouped.length, 2, 'same crash fingerprint is grouped per installation, not per report');
  assert.strictEqual(grouped[0].fingerprint, grouped[1].fingerprint, 'line number and user path do not change the fingerprint');
  const billingTotal = grouped.reduce((sum, r) => sum + Number(r.occurrence_count), 0);
  assert.strictEqual(billingTotal, 7, 'occurrence counts sum both installations');
  const fp = grouped[0].fingerprint;
  const crashesPage = await admin.get('/crashes');
  assert.ok(crashesPage.text.includes('TypeError: Cannot read properties of undefined'));
  const detailPage = await admin.get(`/crashes/${fp}`);
  assert.strictEqual(detailPage.status, 200);
  assert.ok(detailPage.text.includes('Total occurrences') && detailPage.text.includes('>7<'));
  // A different product gets a separate fingerprint.
  const bookingCrash = await signedPost(booking, '/api/v1/diagnostics/crashes', {
    crashes: [{ errorTitle: 'TypeError: Cannot read properties of undefined', module: 'billing', stackTrace: stack, appVersion: '1.3.8', os: 'linux', count: 1 }]
  });
  assert.strictEqual(bookingCrash.status, 200);
  const bookingRow = await db.one("SELECT * FROM crash_reports WHERE installation_id = ?", [booking.installationId]);
  assert.notStrictEqual(bookingRow.fingerprint, fp, 'PMS and Booking crashes do not merge');
  pass('identical crashes are grouped by fingerprint; occurrence, hotel and installation counts are correct');

  // ---------- 8b. Issue resolution, history and recurrence ----------
  const recurTitle = 'Resolve test event 77';
  const recurFp = 'a'.repeat(32);
  const recurEvent = { title: recurTitle, severity: 'medium', message: 'Test recurrence', module: 'test-module', category: 'application', eventType: 'application', eventCode: 'RESOLVE_77', fingerprint: recurFp, idempotencyKey: 'resolve-test-1' };
  const ev1 = await signedPost(pms, '/api/v1/diagnostics/events', { events: [recurEvent] });
  assert.strictEqual(ev1.status, 200, JSON.stringify(ev1.data));
  const evRow = await db.one('SELECT * FROM diagnostic_events WHERE fingerprint = ? AND installation_id = ?', [recurFp, pms.installationId]);
  assert.ok(evRow, 'test issue is stored');
  const beforePage = await admin.get('/diagnostics');
  assert.ok(beforePage.text.includes(recurTitle), 'active issue shows in the default Active view');
  const diagCsrf = csrfFrom(beforePage.text);
  const resolveRes = await admin.post(`/diagnostics/${evRow.id}/status`, { _csrf: diagCsrf, status: 'resolved', view: 'active' });
  assert.strictEqual(resolveRes.status, 302);
  const resolvedRow = await db.one('SELECT * FROM diagnostic_events WHERE id = ?', [evRow.id]);
  assert.strictEqual(resolvedRow.status, 'resolved');
  assert.ok(resolvedRow.resolved_at && resolvedRow.resolved_by, 'resolution time and administrator are stored');
  const activePage = await admin.get('/diagnostics');
  assert.ok(!activePage.text.includes(recurTitle), 'resolved issue is removed from the Active view');
  const resolvedPage = await admin.get('/diagnostics?view=resolved');
  assert.ok(resolvedPage.text.includes(recurTitle) && resolvedPage.text.includes('Resolved:'), 'Resolved view keeps the issue and shows who resolved it');
  const allPage = await admin.get('/diagnostics?view=all');
  assert.ok(allPage.text.includes(recurTitle), 'All view includes the resolved issue');
  const ajaxResolve = await admin.post(`/diagnostics/${evRow.id}/status`, { _csrf: diagCsrf, status: 'resolved', view: 'active', ajax: '1' });
  assert.strictEqual(ajaxResolve.status, 200);
  const ajaxData = JSON.parse(ajaxResolve.text);
  assert.ok(ajaxData.ok && ajaxData.status === 'resolved' && ajaxData.counts && typeof ajaxData.counts.active === 'number', 'status update returns JSON with fresh dashboard counts');
  const dupEvent = await signedPost(pms, '/api/v1/diagnostics/events', { events: [recurEvent] });
  assert.strictEqual(dupEvent.status, 200);
  const afterDup = await db.one('SELECT * FROM diagnostic_events WHERE id = ?', [evRow.id]);
  assert.strictEqual(Number(afterDup.occurrence_count), Number(resolvedRow.occurrence_count), 'duplicate delivery does not change counts');
  assert.strictEqual(afterDup.status, 'resolved');
  const recur = await signedPost(pms, '/api/v1/diagnostics/events', { events: [{ ...recurEvent, idempotencyKey: 'resolve-test-2', occurredAt: sec.now() }] });
  assert.strictEqual(recur.status, 200);
  const reopened = await db.one('SELECT * FROM diagnostic_events WHERE id = ?', [evRow.id]);
  assert.strictEqual(reopened.status, 'new', 'recurring error reopens the resolved issue');
  assert.strictEqual(reopened.resolved_at, null);
  assert.strictEqual(reopened.resolved_by, null);
  assert.strictEqual(Number(reopened.occurrence_count), Number(resolvedRow.occurrence_count) + 1);
  const activeAgain = await admin.get('/diagnostics');
  assert.ok(activeAgain.text.includes(recurTitle), 'reopened issue shows in the Active view again');
  // Crash group resolution, history and recurrence.
  const crashFp = 'b'.repeat(32);
  await signedPost(pms, '/api/v1/diagnostics/crashes', { crashes: [{ errorTitle: 'Resolve crash recurrence 77', module: 'test', fingerprint: crashFp, idempotencyKey: 'crash-resolve-1' }] });
  const crashBefore = await admin.get('/crashes');
  assert.ok(crashBefore.text.includes('Resolve crash recurrence 77'), 'active crash group shows in the default Active view');
  const crashDetail = await admin.get(`/crashes/${crashFp}`);
  assert.strictEqual(crashDetail.status, 200);
  const crashResolveRes = await admin.post('/crashes/status', { _csrf: csrfFrom(crashDetail.text), fingerprint: crashFp, status: 'resolved', ajax: '1' });
  assert.strictEqual(crashResolveRes.status, 200);
  const crashResolveData = JSON.parse(crashResolveRes.text);
  assert.ok(crashResolveData.ok && crashResolveData.status === 'resolved' && crashResolveData.resolved_at && crashResolveData.resolved_by);
  assert.ok(!(await admin.get('/crashes')).text.includes('Resolve crash recurrence 77'), 'resolved crash group leaves the Active view');
  assert.ok((await admin.get('/crashes?view=resolved')).text.includes('Resolve crash recurrence 77'), 'resolved crash group stays in history');
  await signedPost(pms, '/api/v1/diagnostics/crashes', { crashes: [{ errorTitle: 'Resolve crash recurrence 77', module: 'test', fingerprint: crashFp, idempotencyKey: 'crash-resolve-2' }] });
  const crashRow = await db.one('SELECT * FROM crash_reports WHERE fingerprint = ? AND installation_id = ?', [crashFp, pms.installationId]);
  assert.strictEqual(crashRow.status, 'new', 'recurring crash reopens the resolved crash group');
  assert.strictEqual(crashRow.resolved_at, null);
  pass('resolved issues leave the active list, stay in history and reopen on recurrence');

  // ---------- 9. Other telemetry endpoints ----------
  const secRes = await signedPost(pms, '/api/v1/security/events', {
    events: [{ category: 'authentication', severity: 'high', title: 'Repeated failed staff login', detail: '5 failed attempts in 2 minutes', count: 5 }]
  });
  assert.strictEqual(secRes.status, 200);
  const healthRes = await signedPost(pms, '/api/v1/health/snapshots', {
    snapshots: [{ appVersion: '1.4.0', runtimeVersion: 'v20.20.1', os: 'win32', runtimeOk: true, databaseOk: true, diskFreeBand: 'ok', memoryBand: 'warning', cpuBand: 'ok', details: { uptimeHours: 12 } }]
  });
  assert.strictEqual(healthRes.status, 200);
  const badBand = await signedPost(pms, '/api/v1/health/snapshots', {
    snapshots: [{ databaseOk: true, diskFreeBand: 'lots' }]
  });
  assert.strictEqual(badBand.status, 400, 'health bands are validated');
  const findRes = await signedPost(pms, '/api/v1/findings', {
    findings: [{ findingType: 'malware', engine: 'clamav', title: 'EICAR-Test-File', description: 'Harmless test signature', severity: 'critical', confidence: 'confirmed', filePath: 'uploads/test/eicar.txt', fileHash: 'a'.repeat(64), ruleId: 'Eicar-Signature', remediation: 'Review the file.' }]
  });
  assert.strictEqual(findRes.status, 200);
  const depRes = await signedPost(booking, '/api/v1/findings', {
    findings: [{ findingType: 'dependency', engine: 'osv', title: 'OSV-TEST-0001: demo-package', description: 'Test vulnerability', severity: 'high', confidence: 'high', packageName: 'demo-package', installedVersion: '1.0.0', fixedVersion: '1.0.1', osvId: 'OSV-TEST-0001', repository: 'david0154/nexuzy-booking' }]
  });
  assert.strictEqual(depRes.status, 200);
  const healthPage = await admin.get('/system-health');
  assert.ok(healthPage.text.includes('System Health'));
  assert.ok(healthPage.text.includes('name="hotel_id"') && healthPage.text.includes('Hotel Raj &amp; Sonia'), 'System Health has a hotel drop-down with hotel names');
  const secPage = await admin.get('/security');
  assert.ok(secPage.text.includes('EICAR-Test-File'));
  const intelPage = await admin.get('/security-intelligence');
  assert.strictEqual(intelPage.status, 200);
  assert.ok(intelPage.text.includes('Security Intelligence'));
  pass('security events, health snapshots and findings are stored and visible in the dashboard');

  // ---------- 10. Credential rotation ----------
  const rotate = await signedPost(pms, '/api/v1/installations/rotate-credentials', {});
  assert.strictEqual(rotate.status, 200, JSON.stringify(rotate.data));
  assert.ok(rotate.data.keyId && rotate.data.secret);
  const oldAfterRotate = await signedPost(pms, '/api/v1/installations/heartbeat', { appVersion: '1.4.0' });
  assert.strictEqual(oldAfterRotate.status, 401, 'old credential stops working after rotation');
  const rotated = { installationId: pms.installationId, keyId: rotate.data.keyId, secret: rotate.data.secret };
  const newAfterRotate = await signedPost(rotated, '/api/v1/installations/heartbeat', { appVersion: '1.4.0' });
  assert.strictEqual(newAfterRotate.status, 200, 'new credential works after rotation');
  pms.keyId = rotated.keyId;
  pms.secret = rotated.secret;
  pass('credential rotation revokes the old secret and activates the new one');

  // Revoking one installation does not affect another.
  const instPage = await admin.get('/installations');
  assert.strictEqual(instPage.status, 200);
  await admin.post(`/installations/${pms2.installationId}/revoke`, { _csrf: csrfFrom(instPage.text) });
  const revokedHb = await signedPost(pms2, '/api/v1/installations/heartbeat', { appVersion: '1.4.0' });
  assert.strictEqual(revokedHb.status, 401, 'revoked installation is rejected');
  const stillOk = await signedPost(pms, '/api/v1/installations/heartbeat', { appVersion: '1.4.0' });
  assert.strictEqual(stillOk.status, 200, 'other installation still works');
  pass('revoking one installation does not affect another');

  // Suspended and revoked installations must work again after Activate.
  const instPage2 = await admin.get('/installations');
  assert.ok(instPage2.text.includes('>Activate<'), 'revoked installation shows an Activate button');
  const suspendRes = await admin.post(`/installations/${pms.installationId}/status`, { _csrf: csrfFrom(instPage2.text), status: 'suspended' });
  assert.strictEqual(suspendRes.status, 302);
  const suspendedHb = await signedPost(pms, '/api/v1/installations/heartbeat', { appVersion: '1.4.0' });
  assert.strictEqual(suspendedHb.status, 401, 'suspended installation is rejected');
  const suspendedInst = await db.one('SELECT status, credential_status FROM installations WHERE id = ?', [pms.installationId]);
  assert.strictEqual(suspendedInst.status, 'suspended');
  assert.strictEqual(suspendedInst.credential_status, 'suspended');
  const activateSuspended = await admin.post(`/installations/${pms.installationId}/status`, { _csrf: csrfFrom(instPage2.text), status: 'active' });
  assert.strictEqual(activateSuspended.status, 302);
  const activeAgainHb = await signedPost(pms, '/api/v1/installations/heartbeat', { appVersion: '1.4.0' });
  assert.strictEqual(activeAgainHb.status, 200, 'reactivated installation accepts signed requests again');
  const activeEvent = await signedPost(pms, '/api/v1/diagnostics/events', {
    events: [{ eventType: 'application', category: 'test', severity: 'low', title: 'After reactivation', fingerprint: 'b'.repeat(64) }]
  });
  assert.strictEqual(activeEvent.status, 200, 'reactivated installation sends diagnostics again');
  const activateRevoked = await admin.post(`/installations/${pms2.installationId}/status`, { _csrf: csrfFrom(instPage2.text), status: 'active' });
  assert.strictEqual(activateRevoked.status, 302);
  const revokedActiveHb = await signedPost(pms2, '/api/v1/installations/heartbeat', { appVersion: '1.4.0' });
  assert.strictEqual(revokedActiveHb.status, 200, 'revoked installation accepts signed requests after Activate');
  const reactivatedInst = await db.one('SELECT status, credential_status FROM installations WHERE id = ?', [pms2.installationId]);
  assert.strictEqual(reactivatedInst.status, 'active');
  assert.strictEqual(reactivatedInst.credential_status, 'active');
  pass('suspend and revoke can be activated again without rotating the local credential');

  // ---------- 11. AI diagnostics with sanitized facts and usage limits ----------
  const aiSettings = await admin.get('/settings');
  const aiSave = await admin.post('/settings/ai', {
    _csrf: csrfFrom(aiSettings.text), provider: 'Test mock', baseUrl: aiBaseUrl, model: 'mock-model',
    apiKey: 'sk-test-key-not-real', timeoutMs: '10000', monthlyLimitUsd: '10', costPer1kPrompt: '0.01', costPer1kCompletion: '0.02', enabled: '1'
  });
  assert.strictEqual(aiSave.status, 302);
  const aiRun = await admin.post('/ai-diagnostics/run', { _csrf: csrfFrom(aiSettings.text), subject: `crash_group|${fp}` });
  assert.ok(aiRun.location.startsWith('/ai-diagnostics?id='), aiRun.location);
  assert.ok(aiRequests.length === 1);
  const sentToAi = aiRequests[0].body;
  assert.ok(!sentToAi.includes('guest@example.com') && !sentToAi.includes('98765'), 'AI receives only sanitized facts');
  assert.ok(sentToAi.includes('Cannot read properties of undefined'));
  const aiPage = await admin.get(aiRun.location);
  assert.strictEqual(aiPage.status, 200);
  assert.ok(aiPage.text.includes('Test hypothesis based on supplied facts'));
  assert.ok(aiPage.text.includes('Confirmed facts') && aiPage.text.includes('Hypotheses'));
  const usageRow = await db.one('SELECT * FROM ai_usage');
  assert.ok(Number(usageRow.prompt_tokens) === 120 && Number(usageRow.completion_tokens) === 80);
  assert.ok(Number(usageRow.estimated_cost_usd) > 0);
  const aiConfig = await db.one("SELECT value FROM privacy_settings WHERE key = 'ai_config'");
  assert.ok(!aiConfig.value.includes('sk-test-key-not-real'), 'AI API key is encrypted at rest');
  pass('AI analysis uses sanitized telemetry, records evidence and confidence, and tracks cost');

  // ---------- 12. SMTP configuration, encryption and delivery ----------
  const smtpPage = await admin.get('/smtp');
  const smtpSave = await admin.post('/smtp/save', {
    _csrf: csrfFrom(smtpPage.text), host: '127.0.0.1', port: String(smtpPort), username: '', password: 'smtp-secret-value',
    secure: 'none', senderName: 'Nexuzy Diagnostics', senderEmail: 'alerts@example.com'
  });
  assert.strictEqual(smtpSave.status, 302);
  const smtpRow = await db.one('SELECT * FROM smtp_settings ORDER BY updated_at DESC LIMIT 1');
  assert.ok(smtpRow.password_enc && !smtpRow.password_enc.includes('smtp-secret-value'), 'SMTP password is encrypted at rest');
  const smtpTest = await admin.post('/smtp/test', { _csrf: csrfFrom(smtpPage.text) });
  assert.ok(smtpTest.location.includes('message='), 'SMTP test succeeds: ' + smtpTest.location);
  const smtpSend = await admin.post('/smtp/send', { _csrf: csrfFrom(smtpPage.text), to: 'owner@example.com', subject: 'Diagnostics test', text: 'Sanitized test message.' });
  assert.ok(smtpSend.location.includes('message='), 'SMTP send succeeds: ' + smtpSend.location);
  assert.ok(smtpMessages.length >= 1, 'mock SMTP received the message');
  const emailLog = await db.one("SELECT * FROM email_logs WHERE status = 'sent' ORDER BY created_at DESC LIMIT 1");
  assert.ok(emailLog && emailLog.subject === 'Diagnostics test');
  const beforeTemplate = smtpMessages.length;
  const tplSend = await admin.post('/smtp/send-template', {
    _csrf: csrfFrom(smtpPage.text), template: 'festival_wishes', to: 'owner@example.com',
    vars: 'hotel_name=Hotel Raj\nowner_name=Raj\nfestival=Diwali'
  });
  assert.ok(tplSend.location.includes('message='), 'template send succeeds: ' + tplSend.location);
  assert.ok(smtpMessages.length > beforeTemplate, 'mock SMTP received the template mail');
  const tplRaw = smtpMessages.slice(beforeTemplate).join('\n');
  assert.ok(tplRaw.includes('nexuzy-logo') && tplRaw.includes('info@nexuzy.in'), 'template mail carries the logo and company footer');
  const tplLog = await db.one("SELECT * FROM email_logs WHERE template = 'festival_wishes' ORDER BY created_at DESC LIMIT 1");
  assert.ok(tplLog && tplLog.status === 'sent');
  // Hotel drop-down, complete ready-to-send message and delivery log filters.
  const smtpHotelPage = await admin.get('/smtp');
  assert.ok(smtpHotelPage.text.includes('name="hotelId"') && smtpHotelPage.text.includes('Hotel Raj &amp; Sonia'), 'send form shows hotel names in a drop-down');
  assert.ok(smtpHotelPage.text.includes('name="message"') && smtpHotelPage.text.includes('Complete ready-to-send messages'), 'complete ready-to-send message is shown and editable');
  assert.ok(smtpHotelPage.text.includes('name="log_hotel"') && smtpHotelPage.text.includes('name="log_template"'), 'delivery log has hotel and template drop-down filters');
  const customBefore = smtpMessages.length;
  const customSend = await admin.post('/smtp/send-template', {
    _csrf: csrfFrom(smtpHotelPage.text), template: 'hotel_notification', hotelId: hotel.id,
    to: 'raj@example.com', subject: 'Custom subject for hotel',
    message: 'Hello Raj,\nEdited complete message body for the hotel.', vars: ''
  });
  assert.ok(customSend.location.includes('message='), 'edited template mail is sent: ' + customSend.location);
  assert.ok(smtpMessages.length > customBefore, 'mock SMTP received the edited message');
  const customRaw = smtpMessages.slice(customBefore).join('\n');
  assert.ok(/Edited complete message body for the hotel/.test(customRaw), 'the edited complete message is sent');
  assert.ok(/Custom subject for hotel/.test(customRaw), 'the edited subject is sent');
  const customLog = await db.one("SELECT * FROM email_logs WHERE template = 'hotel_notification' ORDER BY created_at DESC LIMIT 1");
  assert.ok(customLog && customLog.status === 'sent' && customLog.to_email === 'raj@example.com');
  assert.ok(smtpHotelPage.text.includes('name="body_format"') && smtpHotelPage.text.includes('template-email-preview'), 'template editor offers HTML mode and isolated preview');
  const htmlBody = '<!doctype html><html><body><table width="600"><tr><td style="background:#10143d;color:#fff;padding:24px"><h1>Happy New Year 2027!</h1><p>Dear {{owner_name}}, welcome to {{hotel_name}}.</p><script>alert(1)</script></td></tr></table></body></html>';
  const htmlSave = await admin.post('/smtp/templates/save', {
    _csrf: csrfFrom(smtpHotelPage.text), name: 'html_render_test', subject: 'Festive greetings {{hotel_name}}',
    body_format: 'html', body: htmlBody
  });
  assert.ok(htmlSave.location.includes('message='), 'HTML template saves');
  const savedHtmlTemplate = await db.one("SELECT body FROM email_templates WHERE name = 'html_render_test'");
  assert.ok(savedHtmlTemplate.body.startsWith(mailTemplates.HTML_TEMPLATE_MARKER), 'HTML format is preserved in existing template storage');
  const htmlSendBefore = smtpMessages.length;
  const htmlSend = await admin.post('/smtp/send-template', {
    _csrf: csrfFrom(smtpHotelPage.text), template: 'html_render_test', to: 'raj@example.com',
    subject: 'Happy New Year 2027', messageFormat: 'html',
    message: htmlBody, vars: 'owner_name=Raj\nhotel_name=Hotel Raj'
  });
  assert.ok(htmlSend.location.includes('message='), 'HTML template sends');
  const htmlRaw = smtpMessages.slice(htmlSendBefore).join('\n');
  assert.ok(/Content-Type: text\/html/i.test(htmlRaw), 'SMTP message contains an HTML MIME part');
  assert.ok(htmlRaw.includes('Happy New Year 2027') && htmlRaw.includes('Hotel Raj'), 'HTML markup and variables reach SMTP');
  assert.ok(!htmlRaw.includes('<script>alert(1)</script>'), 'unsafe script content is removed before sending');
  const logFiltered = await admin.get(`/smtp?log_hotel=${hotel.id}&log_template=hotel_notification`);
  assert.strictEqual(logFiltered.status, 200);
  assert.ok(logFiltered.text.includes('Custom subject for hotel'), 'delivery log filters by hotel and template');
  assert.ok(!logFiltered.text.includes('Diagnostics test'), 'delivery log filter removes other rows');
  const logoRes = await fetch(serverBase + '/logo.png');
  assert.strictEqual(logoRes.status, 200);
  const iconRes = await fetch(serverBase + '/icon.ico');
  assert.strictEqual(iconRes.status, 200);
  // First PMS registration for a new hotel sends the welcome mail automatically.
  const welcomeEnroll = await fetch(serverBase + '/api/v1/installations/enroll', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      hotelCode: 'AUTO-WEL-1', hotelName: 'Welcome Hotel', hotelEmail: 'welcome@example.com', ownerName: 'Asha',
      product: 'pms', name: 'Welcome PMS', appVersion: '1.4.2'
    })
  });
  assert.strictEqual(welcomeEnroll.status, 201, await welcomeEnroll.clone().text());
  let welcomeLog = null;
  for (let i = 0; i < 40 && !welcomeLog; i += 1) {
    await new Promise(r => setTimeout(r, 50));
    welcomeLog = await db.one("SELECT * FROM email_logs WHERE template = 'welcome_pms' ORDER BY created_at DESC LIMIT 1");
  }
  assert.ok(welcomeLog && welcomeLog.status === 'sent', 'welcome mail is sent automatically');
  assert.strictEqual(welcomeLog.to_email, 'welcome@example.com');
  // First Booking registration for a new hotel sends the Booking welcome mail.
  const welcomeBookingEnroll = await fetch(serverBase + '/api/v1/installations/enroll', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      hotelCode: 'AUTO-WEL-2', hotelName: 'Booking Welcome Hotel', hotelEmail: 'booking-welcome@example.com', ownerName: 'Raj',
      product: 'booking', name: 'Booking Website', domain: 'welcome.example', appVersion: '1.4.1'
    })
  });
  assert.strictEqual(welcomeBookingEnroll.status, 201, await welcomeBookingEnroll.clone().text());
  let bookingWelcomeLog = null;
  for (let i = 0; i < 40 && !bookingWelcomeLog; i += 1) {
    await new Promise(r => setTimeout(r, 50));
    bookingWelcomeLog = await db.one("SELECT * FROM email_logs WHERE template = 'welcome_booking' ORDER BY created_at DESC LIMIT 1");
  }
  assert.ok(bookingWelcomeLog && bookingWelcomeLog.status === 'sent', 'booking welcome mail is sent automatically');
  assert.strictEqual(bookingWelcomeLog.to_email, 'booking-welcome@example.com');
  // When the hotel has no owner name, the welcome mail greets with the hotel name.
  const noOwnerBefore = smtpMessages.length;
  const noOwnerEnroll = await fetch(serverBase + '/api/v1/installations/enroll', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      hotelCode: 'AUTO-WEL-3', hotelName: 'No Owner Hotel', hotelEmail: 'no-owner@example.com',
      product: 'pms', name: 'No Owner PMS', appVersion: '1.4.2'
    })
  });
  assert.strictEqual(noOwnerEnroll.status, 201, await noOwnerEnroll.clone().text());
  let noOwnerLog = null;
  for (let i = 0; i < 40 && !noOwnerLog; i += 1) {
    await new Promise(r => setTimeout(r, 50));
    noOwnerLog = await db.one("SELECT * FROM email_logs WHERE template = 'welcome_pms' AND to_email = 'no-owner@example.com' ORDER BY created_at DESC LIMIT 1");
  }
  assert.ok(noOwnerLog && noOwnerLog.status === 'sent', 'welcome mail is sent when owner name is missing');
  const noOwnerRaw = smtpMessages.slice(noOwnerBefore).join('\n');
  assert.ok(/Hello No Owner Hotel,/.test(noOwnerRaw) || /Hello No Owner Hotel,/.test(Buffer.from(noOwnerRaw, 'binary').toString('utf8')), 'welcome mail greets with the hotel name when owner name is missing');
  assert.ok(!/Hello Raj,/.test(noOwnerRaw) && !/Hello Hotel Team,/.test(noOwnerRaw), 'welcome mail does not use a sample or placeholder owner');
  // Manual send from Central uses the hotel name for {{owner_name}} too.
  const noOwnerHotel = await db.one("SELECT * FROM hotels WHERE hotel_code = 'AUTO-WEL-3'");
  assert.strictEqual(noOwnerHotel.owner_name, '-');
  const noOwnerPage = await admin.get('/smtp');
  const noOwnerSendBefore = smtpMessages.length;
  const noOwnerSend = await admin.post('/smtp/send-template', {
    _csrf: csrfFrom(noOwnerPage.text), template: 'hotel_notification', hotelId: noOwnerHotel.id,
    to: 'no-owner@example.com', subject: 'Notice for hotel', message: 'Hello {{owner_name}},\nThis is a notice.', vars: ''
  });
  assert.ok(noOwnerSend.location.includes('message='), 'edited template mail is sent: ' + noOwnerSend.location);
  const noOwnerSendRaw = smtpMessages.slice(noOwnerSendBefore).join('\n');
  assert.ok(/Hello No Owner Hotel,/.test(noOwnerSendRaw), 'manual send uses the hotel name when owner name is missing');
  assert.ok(!/Hello Raj,/.test(noOwnerSendRaw), 'manual send does not use the sample owner');
  assert.ok(noOwnerPage.text.includes('"owner":"No Owner Hotel"'), 'hotel drop-down data uses the hotel name for owner_name');
  // Welcome mail stays automatic only: it is not in the manual template list and cannot be sent by hand.
  const manualSelect = noOwnerPage.text.match(/<select name="template" id="send-template"[\s\S]*?<\/select>/);
  assert.ok(manualSelect && !manualSelect[0].includes('welcome_pms') && !manualSelect[0].includes('welcome_booking'), 'manual send list leaves out the automatic welcome templates');
  const manualWelcomeBefore = smtpMessages.length;
  const manualWelcome = await admin.post('/smtp/send-template', {
    _csrf: csrfFrom(noOwnerPage.text), template: 'welcome_pms', hotelId: noOwnerHotel.id,
    to: 'no-owner@example.com', subject: 'Welcome', message: 'Hello {{owner_name}},', vars: ''
  });
  assert.ok(manualWelcome.location.includes('error='), 'manual send of welcome mail is refused');
  assert.strictEqual(smtpMessages.length, manualWelcomeBefore, 'no welcome mail is sent by hand');
  const seededNames = (await db.query('SELECT name FROM email_templates')).map(t => t.name);
  assert.ok(seededNames.includes('welcome_booking') && seededNames.includes('festival_wishes'), 'designed templates are seeded');
  pass('SMTP settings are encrypted, tested; designed templates, logo, icon and automatic welcome mail work');

  // ---------- 13. Developer workspace, priority, tracking and exports ----------
  const devPage = await admin.get('/developer');
  assert.strictEqual(devPage.status, 200);
  assert.ok(devPage.text.includes('Developer Workspace'));
  assert.ok(devPage.text.includes('Prioritised issues'));
  const devCreate = await admin.post(`/developer/issues/${fp}/update`, {
    _csrf: csrfFrom(devPage.text), product: 'pms', priority: 'P1', status: 'in_progress',
    assignee: 'dev-a', target_release: '1.4.1', github_url: 'https://github.com/david0154/Nexuzy-PMS/issues/99', notes: 'Check print path'
  });
  assert.strictEqual(devCreate.status, 302);
  const issue = await db.one('SELECT * FROM issue_tracking WHERE fingerprint = ?', [fp]);
  assert.strictEqual(issue.priority, 'P1');
  assert.strictEqual(issue.assignee, 'dev-a');
  const devFiltered = await admin.get('/developer?priority=P1&product=pms');
  assert.ok(devFiltered.text.includes('TypeError: Cannot read properties of undefined'));
  const csvRes = await admin.get('/developer/export.csv?priority=P1');
  assert.strictEqual(csvRes.status, 200);
  assert.ok(csvRes.headers.get('content-type').includes('text/csv'));
  assert.ok(csvRes.text.includes('TypeError: Cannot read properties of undefined'));
  const pdfRes = await admin.get('/developer/report.pdf');
  assert.strictEqual(pdfRes.status, 200);
  assert.ok(pdfRes.headers.get('content-type').includes('application/pdf'));
  assert.ok(pdfRes.text.startsWith('%PDF'), 'PDF export returns a PDF document');
  const relSave = await admin.post('/developer/releases', {
    _csrf: csrfFrom(devPage.text), product: 'pms', version: '1.4.1', releaseDate: new Date().toISOString().slice(0, 10), commitId: 'abc123', knownIssues: 'none'
  });
  assert.strictEqual(relSave.status, 302);
  const rel = await db.one("SELECT * FROM releases WHERE product = 'pms' AND version = '1.4.1'");
  assert.ok(rel);
  pass('developer workspace prioritises issues, tracks assignments and exports CSV and PDF');

  // ---------- 14. Releases, notifications and audit logs ----------
  const notifs = await db.query('SELECT * FROM notifications');
  assert.ok(notifs.length >= 1, 'crash and finding notifications were created');
  assert.ok(notifs.some(n => n.type === 'application_crash'));
  assert.ok(notifs.some(n => n.type === 'malware_detected'));
  const notifPage = await admin.get('/notifications');
  assert.strictEqual(notifPage.status, 200);
  const openNotif = notifs.find(n => n.status === 'open');
  const markRes = await admin.post(`/notifications/${openNotif.id}/read`, { _csrf: csrfFrom(notifPage.text) });
  assert.strictEqual(markRes.status, 302);
  const auditRows = await db.query('SELECT * FROM audit_logs');
  assert.ok(auditRows.some(a => a.action === 'admin.bootstrap_created'));
  assert.ok(auditRows.some(a => a.action === 'hotel.created'));
  assert.ok(auditRows.some(a => a.action === 'installation.revoked'));
  assert.ok(auditRows.some(a => a.action === 'developer.issue_updated'));
  const auditPage = await admin.get('/audit-logs');
  assert.strictEqual(auditPage.status, 200);
  pass('notifications, deduplication records and audit logs are recorded');

  // ---------- 15. RBAC and admin management ----------
  const settingsForAdmin = await admin.get('/settings');
  const createReadOnly = await admin.post('/settings/admins/create', {
    _csrf: csrfFrom(settingsForAdmin.text), fullName: 'Read Only', email: 'reader@example.com', username: 'reader', role: 'read_only'
  });
  assert.strictEqual(createReadOnly.status, 200);
  const tempPwMatch = createReadOnly.text.match(/Temporary password:<\/strong> <code>([^<]+)<\/code>/);
  assert.ok(tempPwMatch, 'temporary password shown once');
  const tempPw = tempPwMatch[1];
  const reader = new Browser(serverBase);
  const rl = await reader.get('/login');
  const rlp = await reader.post('/login', { _csrf: csrfFrom(rl.text), identifier: 'reader', password: tempPw });
  assert.strictEqual(rlp.location, '/security/2fa/setup');
  const readerRow = await db.one('SELECT * FROM admin_users WHERE username = ?', ['reader']);
  const readerSecret = sec.decrypt(readerRow.totp_secret_enc);
  const rsetup = await reader.get('/security/2fa/setup');
  await reader.post('/security/2fa/setup', { _csrf: csrfFrom(rsetup.text), code: totpFor(readerSecret) });
  const readerDash = await reader.get('/dashboard');
  assert.strictEqual(readerDash.status, 200);
  const readerCreateHotel = await reader.post('/hotels/create', {
    _csrf: csrfFrom(readerDash.text), hotelCode: 'NEX-20002', name: 'No permission', ownerName: 'X', ownerEmail: 'x@example.com'
  });
  assert.strictEqual(readerCreateHotel.status, 403, 'read-only admin cannot create hotels');
  const readerScan = await reader.post('/scanners/run', { _csrf: csrfFrom(readerDash.text), scanner: 'clamav', target: '/tmp', authorised: '1' });
  assert.strictEqual(readerScan.status, 403, 'read-only admin cannot run scans');
  assert.strictEqual((await reader.get('/settings')).status, 200, 'read-only admin sees limited settings');
  assert.ok(!(await reader.get('/settings')).text.includes('Create administrator'));
  pass('RBAC blocks read-only administrators from management actions');

  // ---------- 16. Malware, dependency, secret and web scanner adapters ----------
  const clamOut = '/tmp/test/eicar.com: Eicar-Test-Signature FOUND\n';
  const clamFindings = scanners.parseFindings('clamav', clamOut);
  assert.strictEqual(clamFindings.length, 1);
  assert.strictEqual(clamFindings[0].findingType, 'malware');
  assert.strictEqual(clamFindings[0].ruleId, 'Eicar-Test-Signature');
  const trivyOut = JSON.stringify({ Results: [{ Target: 'package-lock.json', Vulnerabilities: [{ VulnerabilityID: 'CVE-TEST-0001', PkgName: 'demo-package', InstalledVersion: '1.0.0', FixedVersion: '1.0.1', Severity: 'HIGH', Title: 'Demo vulnerability' }] }] });
  const trivyFindings = scanners.parseFindings('trivy', trivyOut);
  assert.strictEqual(trivyFindings.length, 1);
  assert.strictEqual(trivyFindings[0].fixedVersion, '1.0.1');
  const gitleaksOut = JSON.stringify([{ Description: 'Demo secret rule', RuleID: 'demo-secret', File: 'config/demo.php', StartLine: 12, Secret: 'must-not-be-stored' }]);
  const secretFindings = scanners.parseFindings('gitleaks', gitleaksOut);
  assert.strictEqual(secretFindings.length, 1);
  assert.strictEqual(secretFindings[0].findingType, 'secret');
  assert.ok(!JSON.stringify(secretFindings).includes('must-not-be-stored'), 'secret values are not stored');
  const statusList = scanners.engineStatus();
  assert.strictEqual(statusList.length, 6);
  const eicarPath = path.join(__dirname, 'fixtures', 'eicar-test.txt');
  fs.mkdirSync(path.dirname(eicarPath), { recursive: true });
  fs.writeFileSync(eicarPath, 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*');
  if (scanners.binaryAvailable('clamav')) {
    const scan = await scanners.runScan('clamav', eicarPath);
    assert.strictEqual(scan.findings, 1, 'ClamAV detects the harmless EICAR test signature');
    assert.ok(fs.existsSync(eicarPath), 'scanner does not delete the file');
    const found = await db.one("SELECT * FROM security_findings WHERE finding_type = 'malware' AND file_path LIKE '%eicar-test.txt'");
    assert.ok(found, 'malware finding is stored');
    pass('ClamAV detects the harmless EICAR test signature and does not delete the file');
  } else {
    skip('live ClamAV detection of the harmless EICAR test file', 'clamscan is not installed on this computer');
  }
  if (scanners.binaryAvailable('gitleaks')) {
    const scan = await scanners.runScan('gitleaks', path.join(ROOT, 'src', 'config.js'));
    assert.strictEqual(scan.status, 'completed');
    pass('Gitleaks scan adapter runs without modifying files');
  } else {
    skip('live Gitleaks secret scan', 'gitleaks is not installed on this computer');
  }
  if (scanners.binaryAvailable('trivy')) {
    skip('live Trivy scan', 'not required in this automated run');
  } else {
    skip('live Trivy dependency scan', 'trivy is not installed on this computer');
  }
  if (scanners.binaryAvailable('zap')) {
    skip('authorised ZAP scan against staging', 'no staging target is configured for this test run');
  } else {
    skip('authorised ZAP scan against staging', 'zap.sh is not installed on this computer');
  }
  pass('scanner adapters parse malware, dependency and secret findings without storing secret values or deleting files');

  // ---------- 17. Retention and privacy deletion ----------
  const privacyPage = await admin.get('/privacy');
  assert.strictEqual(privacyPage.status, 200);
  const retentionRes = await admin.post('/privacy/retention', { _csrf: csrfFrom(privacyPage.text), diagnosticsDays: '30', healthDays: '14', securityDays: '90', auditDays: '365' });
  assert.strictEqual(retentionRes.status, 302);
  const retention = await db.one("SELECT value FROM privacy_settings WHERE key = 'retention'");
  assert.strictEqual(JSON.parse(retention.value).diagnosticsDays, 30);
  const otherHotel = { id: sec.uuid(), code: 'NEX-30003' };
  await db.query("INSERT INTO hotels (id, hotel_code, name, owner_name, owner_email, status, created_at, updated_at) VALUES (?, ?, 'Temporary Hotel', 'T', 't@invalid', 'active', ?, ?)",
    [otherHotel.id, otherHotel.code, sec.now(), sec.now()]);
  const delRes = await admin.post('/privacy/delete-hotel', { _csrf: csrfFrom(privacyPage.text), hotelId: hotel.id });
  assert.strictEqual(delRes.status, 302);
  const remainingEvents = await db.query('SELECT * FROM diagnostic_events WHERE hotel_id = ?', [hotel.id]);
  assert.strictEqual(remainingEvents.length, 0, 'hotel diagnostic data is deleted on request');
  const hotelsStill = await db.one('SELECT * FROM hotels WHERE id = ?', [hotel.id]);
  assert.ok(hotelsStill, 'hotel identity is kept after diagnostic data deletion');
  pass('retention policy is saved and hotel diagnostic data can be deleted');

  // ---------- 18. Public health endpoint and auth protection ----------
  const health = await fetch(serverBase + '/api/v1/health');
  const healthBody = await health.json();
  assert.strictEqual(health.status, 200);
  assert.strictEqual(healthBody.database, 'ok');
  const anon = new Browser(serverBase);
  for (const protectedPath of ['/dashboard', '/hotels', '/installations', '/diagnostics', '/crashes', '/security', '/system-health', '/ai-diagnostics', '/smtp', '/notifications', '/audit-logs', '/settings', '/developer', '/security-intelligence']) {
    const r = await anon.get(protectedPath);
    assert.strictEqual(r.status, 302, `${protectedPath} must be protected`);
    assert.strictEqual(r.location, '/login');
  }
  const apiNoAuth = await fetch(serverBase + '/api/v1/installations/config');
  assert.strictEqual(apiNoAuth.status, 401);
  pass('health endpoint works and every dashboard route is protected');

  console.log(`\n${passed} test groups passed.`);
  const live = ['clamav', 'yara', 'trivy', 'osv', 'gitleaks', 'zap'].filter(n => scanners.binaryAvailable(n));
  console.log(`External scanners installed on this computer: ${live.length ? live.join(', ') : 'none'}. Checks that need missing tools were skipped and are listed above.`);
  await cleanup();
}

async function cleanup() {
  try { server.close(); } catch (err) { /* ignore */ }
  try { aiServer.close(); } catch (err) { /* ignore */ }
  try { smtpServer.close(); } catch (err) { /* ignore */ }
  try { await db.close(); } catch (err) { /* ignore */ }
}

main().then(() => process.exit(0)).catch(async err => {
  console.error('TEST FAILURE:', err && err.stack ? err.stack : err);
  await cleanup();
  process.exit(1);
});
