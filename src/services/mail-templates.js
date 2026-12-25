// Branded email templates for Nexuzy Central Diagnostics.
// Every email uses the same designed layout: logo, content card and company footer.
const fs = require('fs');
const path = require('path');
const sec = require('../security');
const db = require('../db');

const BRAND = {
  name: 'Nexuzy Lab',
  product: 'Nexuzy Central',
  tagline: 'Diagnostics & Security Intelligence',
  email: 'info@nexuzy.in',
  website: 'nexuzy.in',
  url: 'https://nexuzy.in',
  address: 'Infinity Benchmark, 18th Floor, Infinity Benchmark Plot G-1, GP Block, EP Block, Sector V, Kolkata, West Bengal 700091',
  msme: 'MSME · Udyam Registered UDYAM-WB-18-0173336 · Govt. of India',
  dnb: 'D&B D-U-N-S® Registered 772046511 · Dun & Bradstreet',
  logoCid: 'nexuzy-logo',
  primary: '#0f4c81',
  dark: '#0b1220',
  accent: '#0ea5e9'
};

const LOGO_PATH = path.join(__dirname, '..', '..', 'logo.png');

const DEFAULTS = [
  {
    name: 'welcome_pms',
    description: 'Automatic welcome mail when a new PMS hotel is registered on Central.',
    subject: 'Welcome to Nexuzy PMS, {{hotel_name}}',
    body: [
      'Hello {{owner_name}},',
      '',
      'Welcome to Nexuzy PMS. Your hotel {{hotel_name}} ({{hotel_code}}) is now connected to Nexuzy Central, so your installation is registered for diagnostics, health checks and security updates.',
      '',
      'What you can do next:',
      '- Sign in to Nexuzy PMS on your hotel computer.',
      '- Check your hotel profile, rooms, rates and GST details in Settings.',
      '- Share the staff port and the guest Wi-Fi QR from the Network and Room QR pages.',
      '- Keep your computer on the hotel network so Central receives health updates.',
      '',
      'Your product: {{product}}',
      'Registered installation: {{installation_name}}',
      'Version: {{app_version}}',
      '',
      'Our team is here to help you set up. Reply to this mail or write to {{support_email}}.'
    ].join('\n')
  },
  {
    name: 'welcome_booking',
    description: 'Automatic welcome mail when a new Booking website is registered on Central.',
    subject: 'Welcome to Nexuzy Booking, {{hotel_name}}',
    body: [
      'Hello {{owner_name}},',
      '',
      'Welcome to Nexuzy Booking. Your hotel website {{hotel_name}} ({{hotel_code}}) is now connected to Nexuzy Central, so your site is registered for diagnostics, health checks and security updates.',
      '',
      'What you can do next:',
      '- Open your website admin panel and check your hotel profile, rooms, rates and photos.',
      '- Connect the website with Nexuzy PMS so rooms, rates and bookings stay in sync.',
      '- Check your booking, payment and email settings.',
      '- Keep the diagnostics cron active so Central receives health updates.',
      '',
      'Your product: {{product}}',
      'Registered website: {{installation_name}}',
      'Version: {{app_version}}',
      '',
      'Our team is here to help you set up. Reply to this mail or write to {{support_email}}.'
    ].join('\n')
  },
  {
    name: 'critical_alert',
    description: 'Sent to super administrators and the hotel owner for critical diagnostic events.',
    subject: '[Nexuzy Diagnostics] Critical alert for {{hotel_name}}',
    body: [
      'Hello,',
      '',
      'A critical diagnostic event was reported for {{hotel_name}}.',
      '',
      'Title: {{title}}',
      'Severity: {{severity}}',
      'Product: {{product}}',
      'Detail: {{body}}',
      '',
      'Open the Central dashboard to review the sanitized details and take action.'
    ].join('\n')
  },
  {
    name: 'security_advisory',
    description: 'Security advisory sent to hotels about affected products and actions.',
    subject: 'Nexuzy security advisory for {{hotel_name}}',
    body: [
      'Hello {{owner_name}},',
      '',
      'A new Nexuzy security advisory is available.',
      '',
      'Affected product: {{product}}',
      'Summary: {{summary}}',
      '',
      'Please review the Security Intelligence page in Nexuzy Central and follow the recommended actions. Contact {{support_email}} if you need help.'
    ].join('\n')
  },
  {
    name: 'hotel_notification',
    description: 'General diagnostic notice sent to a hotel.',
    subject: 'Nexuzy diagnostics notice for {{hotel_name}}',
    body: [
      'Hello {{owner_name}},',
      '',
      'There is a new notice for {{hotel_name}} in Nexuzy Central.',
      '',
      '{{message}}',
      '',
      'Sign in to the Central dashboard or contact {{support_email}} for help.'
    ].join('\n')
  },
  {
    name: 'festival_wishes',
    description: 'Ready festival greeting mail for hotels and partners.',
    subject: 'Festival greetings from Nexuzy Lab, {{hotel_name}}',
    body: [
      'Hello {{owner_name}},',
      '',
      'Warm wishes of {{festival}} from all of us at Nexuzy Lab.',
      '',
      'Thank you for trusting Nexuzy PMS and Nexuzy Booking for {{hotel_name}}. We wish you, your family and your team a joyful season and a bright year ahead.',
      '',
      'With gratitude,',
      'Team Nexuzy Lab'
    ].join('\n')
  },
  {
    name: 'maintenance_notice',
    description: 'Planned maintenance or update notice for hotels.',
    subject: 'Planned maintenance notice for {{hotel_name}}',
    body: [
      'Hello {{owner_name}},',
      '',
      'We plan to perform maintenance on {{service_name}}.',
      '',
      'Date and time: {{maintenance_time}}',
      'Expected impact: {{impact}}',
      '',
      'Please save your work before the window starts. We will inform you when the work is complete. Write to {{support_email}} for any question.'
    ].join('\n')
  },
  {
    name: 'subscription_reminder',
    description: 'Friendly reminder about licence, plan or renewal.',
    subject: 'Reminder for {{hotel_name}} subscription',
    body: [
      'Hello {{owner_name}},',
      '',
      'This is a friendly reminder about your Nexuzy service for {{hotel_name}}.',
      '',
      'Plan: {{plan_name}}',
      'Expiry date: {{expiry_date}}',
      '',
      'Please contact {{support_email}} to renew and keep all features active.'
    ].join('\n')
  },
  {
    name: 'password_reset',
    description: 'Password reset mail with a secure action link.',
    subject: 'Reset your Nexuzy Central password',
    body: [
      'Hello {{owner_name}},',
      '',
      'We received a request to reset your Nexuzy Central password.',
      '',
      'Use the button below to choose a new password. The link expires in {{expiry_minutes}} minutes. If you did not ask for this, ignore this mail.',
      '',
      'Link: {{action_url}}'
    ].join('\n')
  }
];

function escapeHtml(value) {
  return String(value === null || value === undefined ? '' : value)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function fillVars(text, vars) {
  const data = vars || {};
  return String(text || '').replace(/\{\{\s*([a-zA-Z0-9_]+)\s*\}\}/g, (match, key) => {
    if (data[key] === undefined || data[key] === null || data[key] === '') return match;
    return String(data[key]);
  });
}

function sampleVars() {
  return {
    hotel_name: 'Hotel Raj & Sonia',
    hotel_code: 'NEX-10001',
    owner_name: 'Raj',
    product: 'Nexuzy PMS',
    installation_name: 'Front desk PMS',
    app_version: '1.4.2',
    support_email: BRAND.email,
    title: 'Database disk space is low',
    severity: 'critical',
    body: 'Disk free space on the hotel host is below the safe limit.',
    summary: 'A new update fixes the reported security issue.',
    message: 'Your installation is healthy and reporting normally.',
    festival: 'Diwali',
    service_name: 'Central diagnostics and PMS sync',
    maintenance_time: 'Sunday, 02:00 to 03:00 IST',
    impact: 'No booking data is lost. Reports can be slow for a few minutes.',
    plan_name: 'Nexuzy PMS Annual',
    expiry_date: '31 January 2027',
    expiry_minutes: '30',
    action_url: `${BRAND.url}`
  };
}

// Convert a plain-text template body into simple, safe HTML paragraphs and lists.
function bodyToHtml(text) {
  const lines = String(text || '').replace(/\r\n/g, '\n').split('\n');
  const out = [];
  let list = null;
  const closeList = () => {
    if (list) { out.push(`<ul style="margin:10px 0 14px;padding-left:22px;color:#334155;font-size:14px;line-height:1.7">${list.join('')}</ul>`); list = null; }
  };
  for (const raw of lines) {
    const line = raw.trim();
    if (!line) { closeList(); continue; }
    const bullet = line.match(/^[-*]\s+(.+)$/);
    if (bullet) {
      if (!list) list = [];
      list.push(`<li style="margin-bottom:6px">${escapeHtml(bullet[1])}</li>`);
      continue;
    }
    closeList();
    const styled = escapeHtml(line).replace(/\{\{\s*([a-zA-Z0-9_]+)\s*\}\}/g, '{{$1}}');
    out.push(`<p style="margin:0 0 12px;color:#334155;font-size:14px;line-height:1.7">${styled}</p>`);
  }
  closeList();
  return out.join('');
}

function renderEmail({ heading, intro, text, htmlBody, actionUrl, actionLabel }) {
  const logo = fs.existsSync(LOGO_PATH)
    ? `<img src="cid:${BRAND.logoCid}" alt="${escapeHtml(BRAND.name)}" width="150" style="display:block;border:0;max-width:150px;height:auto;margin:0 auto 10px">`
    : '';
  const content = htmlBody || bodyToHtml(text || intro || '');
  const button = actionUrl && /^https?:\/\//i.test(String(actionUrl))
    ? `<table role="presentation" cellspacing="0" cellpadding="0" style="margin:18px 0 6px"><tr><td style="border-radius:8px;background:${BRAND.primary}">
        <a href="${escapeHtml(actionUrl)}" style="display:inline-block;padding:12px 24px;color:#ffffff;text-decoration:none;font-size:14px;font-weight:700;border-radius:8px">${escapeHtml(actionLabel || 'Open Nexuzy')}</a>
      </td></tr></table>`
    : '';
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(heading || BRAND.product)}</title></head>
<body style="margin:0;padding:0;background:#eef2f7;font-family:Arial,Helvetica,sans-serif;-webkit-text-size-adjust:100%">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:#eef2f7;padding:24px 10px">
    <tr><td align="center">
      <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:620px;background:#ffffff;border-radius:14px;overflow:hidden;border:1px solid #dbe3ee">
        <tr><td style="background:${BRAND.dark};padding:24px 24px 20px;text-align:center">
          ${logo}
          <div style="color:#ffffff;font-size:20px;font-weight:700;letter-spacing:.3px">Nexuzy Central</div>
          <div style="color:#9fb3c8;font-size:12px;margin-top:4px">${escapeHtml(BRAND.tagline)}</div>
        </td></tr>
        <tr><td style="height:4px;background:${BRAND.accent};font-size:0;line-height:0">&nbsp;</td></tr>
        <tr><td style="padding:28px 30px 18px">
          <h1 style="margin:0 0 16px;color:#0f172a;font-size:20px;line-height:1.35">${escapeHtml(heading || 'Hello')}</h1>
          ${content}
          ${button}
        </td></tr>
        <tr><td style="padding:0 30px 24px">
          <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px">
            <tr><td style="padding:16px 18px;color:#475569;font-size:12px;line-height:1.7">
              <strong style="color:#0f172a;font-size:13px">${escapeHtml(BRAND.name)}</strong><br>
              ${escapeHtml(BRAND.address)}<br>
              <a href="mailto:${BRAND.email}" style="color:${BRAND.primary};text-decoration:none">${BRAND.email}</a>
              &nbsp;·&nbsp;
              <a href="${BRAND.url}" style="color:${BRAND.primary};text-decoration:none">${BRAND.website}</a><br>
              ${escapeHtml(BRAND.msme)}<br>
              ${escapeHtml(BRAND.dnb)}
            </td></tr>
          </table>
        </td></tr>
        <tr><td style="background:#f1f5f9;padding:14px 24px;text-align:center;color:#64748b;font-size:11px;line-height:1.6">
          This mail was sent by ${escapeHtml(BRAND.name)} through Nexuzy Central Diagnostics.<br>
          For support write to <a href="mailto:${BRAND.email}" style="color:${BRAND.primary};text-decoration:none">${BRAND.email}</a>.
        </td></tr>
      </table>
    </td></tr>
  </table>
</body></html>`;
}

// Merge caller values over the sample values. When the hotel has no owner
// name, greet with the hotel name instead of the sample owner.
function mergeVars(vars) {
  const data = vars || {};
  const merged = { ...sampleVars(), ...data };
  const owner = String(data.owner_name === undefined || data.owner_name === null ? '' : data.owner_name).trim();
  if (!owner || owner === '-') {
    const hotel = String(data.hotel_name === undefined || data.hotel_name === null ? '' : data.hotel_name).trim();
    merged.owner_name = hotel || merged.hotel_name || 'Hotel Team';
  } else {
    merged.owner_name = owner;
  }
  return merged;
}

const HTML_TEMPLATE_MARKER = '<!--NEXUZY_TEMPLATE_HTML-->';

function parseTemplateBody(body) {
  const value = String(body || '');
  if (value.startsWith(HTML_TEMPLATE_MARKER)) return { format: 'html', body: value.slice(HTML_TEMPLATE_MARKER.length).replace(/^\r?\n/, '') };
  // Backward-compatible detection for HTML that was pasted before the format selector existed.
  if (/^\s*(?:<!doctype\s+html|<html\b|<(?:table|div|section|main|h[1-6]|p|style)\b)/i.test(value)) return { format: 'html', body: value };
  return { format: 'text', body: value };
}

function fillHtmlVars(html, vars) {
  return String(html || '').replace(/\{\{\s*([a-zA-Z0-9_]+)\s*\}\}/g, (match, key) => {
    if (!vars || vars[key] === undefined || vars[key] === null) return match;
    return escapeHtml(vars[key]);
  });
}

// Conservative allow-list sanitizer for administrator-authored email HTML.
// Scripts, active content, event handlers, remote CSS imports and unsafe URLs are removed.
function sanitizeEmailHtml(input) {
  let html = String(input || '').slice(0, 8000);
  html = html.replace(/<!--[\s\S]*?-->/g, (comment) => comment === HTML_TEMPLATE_MARKER ? '' : '');
  html = html.replace(/<(script|iframe|object|embed|form|svg|math|video|audio|canvas|template|noscript|noembed|noframes)[^>]*>[\s\S]*?<\/\1\s*>/gi, '');
  html = html.replace(/<(?:script|iframe|object|embed|form|svg|math|video|audio|canvas|template|noscript|noembed|noframes)\b[^>]*\/?>/gi, '');
  html = html.replace(/<!doctype[^>]*>/gi, '').replace(/<\/?(?:html|head|body|meta|title|link)\b[^>]*>/gi, '');
  const allowedTags = new Set(['a','abbr','b','blockquote','br','caption','center','code','div','em','font','h1','h2','h3','h4','hr','i','img','li','ol','p','pre','small','span','strong','sub','sup','table','tbody','td','th','thead','tr','u','ul']);
  const allowedAttrs = new Set(['align','alt','bgcolor','border','cellpadding','cellspacing','colspan','height','href','src','style','target','title','valign','width','colspan','rowspan']);
  html = html.replace(/<\/?([a-z][a-z0-9-]*)\b([^>]*)>/gi, (tag, rawName, rawAttrs) => {
    const name = rawName.toLowerCase();
    if (!allowedTags.has(name)) return '';
    const closing = /^<\//.test(tag);
    if (closing) return ['br','hr','img'].includes(name) ? '' : `</${name}>`;
    const attrs = [];
    String(rawAttrs || '').replace(/([a-zA-Z_:][a-zA-Z0-9_:.-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>\x60]+))/g, (whole, rawKey, dq, sq, bare) => {
      const key = rawKey.toLowerCase();
      let value = dq !== undefined ? dq : (sq !== undefined ? sq : (bare || ''));
      if (!allowedAttrs.has(key) || /^on/i.test(key) || key === 'srcdoc') return '';
      if (key === 'href' || key === 'src') {
        const trimmed = value.trim();
        if (!/^(https?:|mailto:|cid:)/i.test(trimmed) && !/^#[a-z0-9_-]+$/i.test(trimmed)) return '';
      }
      if (key === 'target' && value !== '_blank') return '';
      if (key === 'style') {
        const safe = [];
        for (const declaration of value.split(';')) {
          const idx = declaration.indexOf(':');
          if (idx < 1) continue;
          const prop = declaration.slice(0, idx).trim().toLowerCase();
          const val = declaration.slice(idx + 1).trim();
          if (!/^(color|background-color|background|font-family|font-size|font-weight|font-style|line-height|text-align|text-decoration|letter-spacing|margin|margin-top|margin-right|margin-bottom|margin-left|padding|padding-top|padding-right|padding-bottom|padding-left|border|border-color|border-width|border-style|border-radius|width|max-width|min-width|height|vertical-align|display)$/.test(prop)) continue;
          if (/(?:url\s*\(|expression\s*\(|@import|javascript:|vbscript:|behavior\s*:|\\)/i.test(val)) continue;
          safe.push(`${prop}:${val.replace(/[<>]/g, '')}`);
        }
        value = safe.join(';');
        if (!value) return '';
      }
      attrs.push(`${key}="${escapeHtml(value)}"`);
      return '';
    });
    return `<${name}${attrs.length ? ' ' + attrs.join(' ') : ''}${['br','hr','img'].includes(name) ? ' />' : '>'}`;
  });
  return html;
}

function htmlToText(html) {
  return String(html || '')
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<\s*br\s*\/?>/gi, '\n')
    .replace(/<\/(?:p|div|tr|h[1-6]|li|table)>/gi, '\n')
    .replace(/<[^>]*>/g, ' ')
    .replace(/&nbsp;/gi, ' ').replace(/&amp;/gi, '&').replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>').replace(/&quot;/gi, '"').replace(/&#39;/gi, "'")
    .replace(/[ \t]+/g, ' ').replace(/\n\s+/g, '\n').trim();
}

function renderTemplate(template, vars) {
  const merged = mergeVars(vars);
  const subject = fillVars(template.subject || '', merged);
  const parsed = parseTemplateBody(template.body || '');
  if (parsed.format === 'html') {
    const htmlSource = sanitizeEmailHtml(fillHtmlVars(parsed.body, merged));
    const isDocument = /<\s*!doctype|<\s*html\b/i.test(parsed.body);
    const html = isDocument
      ? `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escapeHtml(subject)}</title></head><body style="margin:0;padding:0;font-family:Arial,Helvetica,sans-serif">${htmlSource}</body></html>`
      : renderEmail({
        heading: template.heading || subject,
        htmlBody: htmlSource,
        actionUrl: merged.action_url && merged.action_url !== sampleVars().action_url ? merged.action_url : '',
        actionLabel: merged.action_label || 'Open Nexuzy'
      });
    return { subject, text: htmlToText(htmlSource), html, format: 'html' };
  }
  const text = fillVars(parsed.body, merged);
  const html = renderEmail({
    heading: template.heading || subject,
    text,
    actionUrl: merged.action_url && merged.action_url !== sampleVars().action_url ? merged.action_url : '',
    actionLabel: merged.action_label || 'Open Nexuzy'
  });
  return { subject, text, html, format: 'text' };
}

async function seedTemplates() {
  for (const item of DEFAULTS) {
    const existing = await db.one('SELECT id FROM email_templates WHERE name = ?', [item.name]);
    if (!existing) {
      await db.query('INSERT INTO email_templates (id, name, subject, body, updated_at) VALUES (?, ?, ?, ?, ?)',
        [sec.uuid(), item.name, item.subject, item.body, sec.now()]);
    }
  }
}

function templateInfo() {
  return DEFAULTS.map(item => ({ name: item.name, description: item.description, subject: item.subject }));
}

module.exports = { BRAND, DEFAULTS, LOGO_PATH, HTML_TEMPLATE_MARKER, escapeHtml, fillVars, fillHtmlVars, sampleVars, mergeVars, parseTemplateBody, sanitizeEmailHtml, htmlToText, bodyToHtml, renderEmail, renderTemplate, seedTemplates, templateInfo };
