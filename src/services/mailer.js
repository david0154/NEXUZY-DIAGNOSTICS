const fs = require('fs');
const nodemailer = require('nodemailer');
const config = require('../config');
const db = require('../db');
const sec = require('../security');
const templates = require('./mail-templates');

async function getSettings() {
  let row = null;
  try {
    row = await db.one('SELECT * FROM smtp_settings ORDER BY updated_at DESC LIMIT 1');
  } catch (err) { row = null; }
  if (row && row.host) {
    return {
      host: row.host,
      port: row.port || 587,
      username: row.username || '',
      password: row.password_enc ? sec.decrypt(row.password_enc) : '',
      secure: row.secure_mode || 'starttls',
      senderName: row.sender_name || 'Nexuzy Diagnostics',
      senderEmail: row.sender_email || row.username || ''
    };
  }
  return { ...config.smtp };
}

async function saveSettings(input) {
  const nowIso = sec.now();
  const existing = await db.one('SELECT * FROM smtp_settings ORDER BY updated_at DESC LIMIT 1');
  const host = String(input.host || '').trim();
  const port = Number(input.port || 587);
  const passwordEnc = input.password ? sec.encrypt(String(input.password)) : (existing ? existing.password_enc : null);
  const values = [host, port, String(input.username || ''), passwordEnc, String(input.secure || 'starttls'),
    String(input.senderName || 'Nexuzy Diagnostics'), String(input.senderEmail || ''), nowIso];
  if (existing) {
    await db.query('UPDATE smtp_settings SET host = ?, port = ?, username = ?, password_enc = ?, secure_mode = ?, sender_name = ?, sender_email = ?, updated_at = ? WHERE id = ?',
      [...values, existing.id]);
  } else {
    await db.query('INSERT INTO smtp_settings (id, host, port, username, password_enc, secure_mode, sender_name, sender_email, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
      [sec.uuid(), ...values]);
  }
}

function buildTransport(settings) {
  if (!settings.host) throw new Error('SMTP host is not configured.');
  const mode = String(settings.secure || 'starttls').toLowerCase();
  return nodemailer.createTransport({
    host: settings.host,
    port: Number(settings.port || 587),
    secure: mode === 'ssl' || mode === 'tls',
    requireTLS: mode === 'starttls',
    ignoreTLS: mode === 'none',
    auth: settings.username ? { user: settings.username, pass: settings.password || '' } : undefined,
    connectionTimeout: 15000,
    greetingTimeout: 10000,
    socketTimeout: 20000
  });
}

async function logEmail(to, template, subject, status, error) {
  try {
    await db.query('INSERT INTO email_logs (id, to_email, template, subject, status, error, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
      [sec.uuid(), to || null, template || null, subject || null, status, error ? String(error).slice(0, 500) : null, sec.now()]);
  } catch (err) { /* ignore */ }
}

function logoAttachment() {
  try {
    if (fs.existsSync(templates.LOGO_PATH)) {
      return [{ filename: 'logo.png', path: templates.LOGO_PATH, cid: templates.BRAND.logoCid }];
    }
  } catch (err) { /* ignore */ }
  return [];
}

async function sendMail({ to, subject, text, html, template }) {
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(String(to || ''))) {
    throw new Error('A valid recipient email is required.');
  }
  const settings = await getSettings();
  const transport = buildTransport(settings);
  const from = settings.senderName ? `"${settings.senderName.replace(/"/g, '')}" <${settings.senderEmail}>` : settings.senderEmail;
  const safeSubject = String(subject || '').replace(/[\r\n]+/g, ' ').slice(0, 200);
  const plain = String(text || '');
  // Every mail uses the designed Nexuzy layout. A template can pass ready HTML;
  // manual mail is wrapped in the same branded layout.
  const htmlBody = html || templates.renderEmail({ heading: safeSubject, text: plain });
  try {
    const attachments = htmlBody.includes(`cid:${templates.BRAND.logoCid}`) ? logoAttachment() : [];
    await transport.sendMail({
      from,
      to,
      subject: safeSubject,
      text: plain,
      html: htmlBody,
      attachments
    });
    await logEmail(to, template || 'manual', safeSubject, 'sent', null);
    return true;
  } catch (err) {
    await logEmail(to, template || 'manual', safeSubject, 'failed', err.message);
    throw err;
  }
}

async function sendTemplate(name, to, vars = {}, overrides = {}) {
  const template = await db.one('SELECT * FROM email_templates WHERE name = ?', [name]);
  if (!template) throw new Error(`Email template "${name}" was not found.`);
  const rendered = templates.renderTemplate(template, vars);
  const subject = overrides.subject
    ? String(overrides.subject).replace(/[\r\n]+/g, ' ').slice(0, 200)
    : rendered.subject;
  let text = rendered.text;
  let html = rendered.html;
  // An administrator may edit the message before sending. Preserve the
  // selected format so HTML source is never accidentally emailed as plain text.
  if (overrides.message) {
    const message = String(overrides.message).slice(0, 8000);
    const format = overrides.messageFormat === 'html' ? 'html' : 'text';
    const body = format === 'html' ? templates.HTML_TEMPLATE_MARKER + message : message;
    const edited = templates.renderTemplate({ subject, body }, vars);
    text = edited.text;
    html = edited.html;
  }
  await sendMail({ to, subject, text, html, template: template.name });
  return { subject, text };
}

async function seedTemplates() {
  await templates.seedTemplates();
}

async function testConnection() {
  const settings = await getSettings();
  const transport = buildTransport(settings);
  await transport.verify();
  return { ok: true };
}

async function sendCriticalNotification(item) {
  try {
    const settings = await getSettings();
    if (!settings.host || !settings.senderEmail) return;
    // Send to active super administrators only. No raw telemetry leaves in email.
    const admins = await db.query("SELECT email FROM admin_users WHERE role = 'super_admin' AND status = 'active'");
    const recipients = admins.map(a => a.email).filter(email => /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email));
    let hotel = null;
    if (item.hotelId) {
      hotel = await db.one('SELECT name, owner_email FROM hotels WHERE id = ?', [item.hotelId]);
      if (item.type === 'security_event' && hotel && /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(hotel.owner_email || '') && !/invalid$/.test(hotel.owner_email)) {
        recipients.push(hotel.owner_email);
      }
    }
    for (const to of [...new Set(recipients)]) {
      await sendMail({
        to,
        subject: `[Nexuzy Diagnostics] ${item.severity || 'notice'}: ${String(item.title || '').slice(0, 120)}`,
        text: `${item.title || ''}\n\n${item.body || ''}\n\nOpen ${config.baseUrl}/notifications for details.`,
        template: 'critical_alert'
      });
    }
  } catch (err) {
    await logEmail(null, 'critical_alert', item.title, 'failed', err.message);
  }
}

module.exports = { getSettings, saveSettings, sendMail, sendTemplate, seedTemplates, testConnection, sendCriticalNotification };
