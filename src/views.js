const auth = require('./auth');
const config = require('./config');

function e(value) {
  return String(value === null || value === undefined ? '' : value)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

const NAV = [
  ['/dashboard', 'Overview', 'dashboard.view'],
  ['/hotels', 'Hotels', 'hotels.view'],
  ['/installations', 'Installations', 'installations.view'],
  ['/diagnostics', 'Diagnostics', 'diagnostics.view'],
  ['/crashes', 'Crashes', 'crashes.view'],
  ['/security', 'Security Centre', 'security.view'],
  ['/security-intelligence', 'Security Intelligence', 'security.view'],
  ['/system-health', 'System Health', 'health.view'],
  ['/developer', 'Developer Workspace', 'developer.view'],
  ['/ai-diagnostics', 'AI Diagnostics', 'ai.run'],
  ['/notifications', 'Notifications', 'notifications.view'],
  ['/smtp', 'SMTP Manager', 'smtp.manage'],
  ['/privacy', 'Privacy', 'settings.manage'],
  ['/audit-logs', 'Audit Logs', 'audit.view'],
  ['/settings', 'Settings', 'dashboard.view']
];

const CSS = `
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0b1220;color:#e2e8f0;font-size:14px}
a{color:#7dd3fc;text-decoration:none}a:hover{text-decoration:underline}
.shell{display:flex;min-height:100vh}
.side{width:230px;background:#0f172a;border-right:1px solid #1e293b;padding:16px 12px;flex-shrink:0}
.brand{font-weight:700;font-size:15px;letter-spacing:.3px;margin-bottom:16px;color:#f8fafc}
.brand-logo{display:block;width:44px;height:44px;object-fit:contain;margin-bottom:8px;border-radius:8px;background:#fff;padding:3px}
.auth .brand-logo{margin:0 auto 8px;width:64px;height:64px}.auth .brand{text-align:center}
.brand span{display:block;font-weight:400;font-size:11px;color:#94a3b8;margin-top:3px}
.side a{display:block;padding:8px 10px;border-radius:6px;color:#cbd5e1;margin-bottom:2px;font-size:13px}
.side a.active,.side a:hover{background:#1e293b;color:#fff;text-decoration:none}
.user{margin-top:18px;padding-top:12px;border-top:1px solid #1e293b;font-size:12px;color:#94a3b8}
.main{flex:1;padding:22px 28px;min-width:0}
h1{font-size:20px;margin:0 0 14px;color:#f8fafc}h2{font-size:15px;margin:22px 0 8px;color:#f1f5f9}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-bottom:18px}
.card{background:#111c33;border:1px solid #1e293b;border-radius:8px;padding:12px}
.card .n{font-size:22px;font-weight:700;color:#f8fafc}.card .l{font-size:11px;color:#94a3b8;margin-top:3px;text-transform:uppercase;letter-spacing:.4px}
table{width:100%;border-collapse:collapse;background:#111c33;border:1px solid #1e293b;border-radius:8px;overflow:hidden;margin-bottom:16px}
th,td{padding:8px 10px;text-align:left;border-bottom:1px solid #1e293b;vertical-align:top;font-size:12.5px}
th{background:#0f1a2e;color:#94a3b8;font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.4px}
tr:last-child td{border-bottom:none}
.muted{color:#94a3b8}.small{font-size:11.5px}
.badge{display:inline-block;padding:2px 7px;border-radius:999px;font-size:10.5px;font-weight:600;background:#1e293b;color:#cbd5e1;text-transform:uppercase}
.badge.critical{background:#7f1d1d;color:#fecaca}.badge.high{background:#7c2d12;color:#fed7aa}
.badge.medium{background:#713f12;color:#fde68a}.badge.low{background:#164e63;color:#a5f3fc}
.badge.ok,.badge.active,.badge.online,.badge.resolved,.badge.sent{background:#14532d;color:#bbf7d0}
.badge.offline,.badge.revoked,.badge.failed,.badge.suspended{background:#450a0a;color:#fca5a5}
.badge.info,.badge.new{background:#1e3a8a;color:#bfdbfe}
form.inline{display:inline}label{display:block;font-size:12px;color:#94a3b8;margin:8px 0 3px}
input,select,textarea{width:100%;max-width:420px;padding:8px 10px;border-radius:6px;border:1px solid #334155;background:#0b1220;color:#e2e8f0;font-family:inherit;font-size:13px}
textarea{min-height:80px}input[type=checkbox]{width:auto}
button,.btn{display:inline-block;padding:8px 14px;border-radius:6px;border:none;background:#2563eb;color:#fff;font-weight:600;font-size:13px;cursor:pointer;margin-top:8px}
button:hover{background:#1d4ed8}button.secondary{background:#334155}button.danger{background:#b91c1c}
.filters{display:flex;flex-wrap:wrap;gap:8px;align-items:flex-end;margin-bottom:12px}
.filters label{margin:0 0 3px}.filters input,.filters select{max-width:190px}
.messages .flash{padding:9px 12px;border-radius:6px;background:#1e3a8a;color:#dbeafe;margin-bottom:12px}
.messages .error{padding:9px 12px;border-radius:6px;background:#7f1d1d;color:#fecaca;margin-bottom:12px}
pre{background:#0b1220;border:1px solid #1e293b;border-radius:6px;padding:10px;overflow:auto;font-size:11.5px;max-height:340px;white-space:pre-wrap;word-break:break-word}
.auth{max-width:420px;margin:8vh auto;background:#111c33;border:1px solid #1e293b;border-radius:10px;padding:24px}
.auth h1{font-size:18px}.auth input{max-width:none;width:100%}.auth button{width:100%}
.tabs{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px}
.tabs a{padding:6px 10px;border-radius:6px;background:#111c33;border:1px solid #1e293b;font-size:12px}
.tabs a.active{background:#2563eb;color:#fff;border-color:#2563eb}
.panel{background:#111c33;border:1px solid #1e293b;border-radius:8px;padding:14px;margin-bottom:14px}
.two{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:14px}
code{background:#0b1220;padding:1px 5px;border-radius:4px;font-size:12px}
`;

function badge(value) {
  const v = String(value || 'unknown').toLowerCase();
  return `<span class="badge ${e(v)}">${e(v)}</span>`;
}

function csrf(authObj, req, res) {
  const token = authObj && authObj.session ? authObj.session.csrf_token : auth.formTokenValue;
  return `<input type="hidden" name="_csrf" value="${e(token || '')}">`;
}

function flash(query) {
  if (!query) return '';
  const parts = [];
  if (query.saved) parts.push(`<div class="flash">${e(query.saved === '1' ? 'Saved.' : query.saved)}</div>`);
  if (query.error) parts.push(`<div class="error">${e(query.error)}</div>`);
  if (query.message) parts.push(`<div class="flash">${e(query.message)}</div>`);
  return parts.join('');
}

function layout({ title, auth: authObj, active, body, formTokenValue }) {
  const user = authObj ? authObj.user : null;
  const nav = user ? NAV.filter(([, , perm]) => auth.can(user.role, perm)).map(([href, label]) =>
    `<a href="${href}" class="${active === href ? 'active' : ''}">${e(label)}</a>`).join('') : '';
  const side = user ? `<aside class="side">
    <div class="brand"><img src="/logo.png" alt="Nexuzy logo" class="brand-logo">Nexuzy Central<span>Diagnostics & Security</span></div>
    ${nav}
    <div class="user">${e(user.full_name)}<br>${e(user.role.replace(/_/g, ' '))}<br>
    <form method="post" action="/logout" style="margin-top:6px">${csrf({ session: authObj.session })}<button class="secondary" style="padding:4px 8px;font-size:11px;margin-top:2px">Log out</button></form></div>
  </aside>` : '';
  const keyWarning = config.nodeEnv === 'production' && config.appKeySource === 'ephemeral'
    ? '<div class="error">APP_KEY is not set and the data folder is not writable. Set APP_KEY in the service environment variables (for example in Vercel → Settings → Environment Variables). Without it, saved installation credentials cannot be read after a restart, so installations and hotel contact stay empty.</div>'
    : '';
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
  <title>${e(title)} - Nexuzy Central Diagnostics</title><link rel="icon" type="image/x-icon" href="/icon.ico"><style>${CSS}</style></head><body>
  <div class="shell">${side}<main class="main">${keyWarning}${body}</main></div></body></html>`;
}

function authLayout({ title, body }) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
  <title>${e(title)} - Nexuzy Central Diagnostics</title><link rel="icon" type="image/x-icon" href="/icon.ico"><style>${CSS}</style></head><body>
  <div class="auth"><div class="brand" style="margin-bottom:14px"><img src="/logo.png" alt="Nexuzy logo" class="brand-logo">Nexuzy Central<span>Diagnostics & Security Intelligence</span></div>${body}</div></body></html>`;
}

module.exports = { e, layout, authLayout, badge, csrf, flash, NAV };
