const express = require('express');
const db = require('./db');
const sec = require('./security');
const au = require('./auth');
const V = require('./views');
const { wrap } = require('./web-auth');
const { render, csrfOk, can } = require('./web-app');
const { e, badge, csrf } = V;
const ai = require('./services/ai');
const mailer = require('./services/mailer');
const scanners = require('./services/scanners');
const jobs = require('./services/jobs');

const router = express.Router();
router.use(express.urlencoded({ extended: false, limit: '100kb' }));

const FINDING_STATUSES = ['new', 'investigating', 'confirmed', 'resolved', 'false_positive', 'accepted_risk'];

// ---------- Security Centre ----------
router.get('/security', au.requireAuth('security.view'), wrap(async (req, res) => {
  const where = [];
  const params = [];
  for (const key of ['finding_type', 'severity', 'status', 'hotel_id']) {
    if (req.query[key] && typeof req.query[key] === 'string') { where.push(`${key} = ?`); params.push(req.query[key]); }
  }
  const clause = where.length ? `WHERE ${where.join(' AND ')}` : '';
  const findings = await db.query(`SELECT f.*, h.name AS hotel_name FROM security_findings f LEFT JOIN hotels h ON h.id = f.hotel_id ${clause.replace(/finding_type|severity|status|hotel_id/g, 'f.$&')} ORDER BY f.last_seen_at DESC LIMIT 300`, params);
  const sevCounts = await db.query("SELECT severity, COUNT(*) AS n FROM security_findings WHERE status NOT IN ('resolved','false_positive','accepted_risk') GROUP BY severity");
  const sevMap = Object.fromEntries(sevCounts.map(r => [r.severity, Number(r.n || 0)]));
  const events = await db.query('SELECT se.*, h.name AS hotel_name FROM security_events se LEFT JOIN hotels h ON h.id = se.hotel_id ORDER BY se.created_at DESC LIMIT 100');
  const hotels = await db.query('SELECT id, name, hotel_code FROM hotels ORDER BY name LIMIT 1000');
  const manage = au.can(req.auth.user.role, 'security.manage');
  const q = req.query;
  const body = `
    <h1>Security Centre</h1>
    <div class="cards">
      <div class="card"><div class="n">${sevMap.critical || 0}</div><div class="l">Critical findings</div></div>
      <div class="card"><div class="n">${sevMap.high || 0}</div><div class="l">High findings</div></div>
      <div class="card"><div class="n">${sevMap.medium || 0}</div><div class="l">Medium findings</div></div>
      <div class="card"><div class="n">${sevMap.low || 0}</div><div class="l">Low findings</div></div>
    </div>
    <form method="get" action="/security" class="filters">
      <div><label>Hotel</label><select name="hotel_id"><option value="">All hotels</option>${hotels.map(h => `<option value="${e(h.id)}" ${q.hotel_id === h.id ? 'selected' : ''}>${e(h.name)} (${e(h.hotel_code)})</option>`).join('')}</select></div>
      <div><label>Type</label><select name="finding_type"><option value="">All</option>${['malware', 'vulnerability', 'dependency', 'website', 'secret', 'config'].map(t => `<option ${q.finding_type === t ? 'selected' : ''}>${t}</option>`).join('')}</select></div>
      <div><label>Severity</label><select name="severity"><option value="">All</option>${['critical', 'high', 'medium', 'low', 'info'].map(s => `<option ${q.severity === s ? 'selected' : ''}>${s}</option>`).join('')}</select></div>
      <div><label>Status</label><select name="status"><option value="">All</option>${FINDING_STATUSES.map(s => `<option ${q.status === s ? 'selected' : ''}>${s}</option>`).join('')}</select></div>
      <button type="submit">Filter</button>
    </form>
    <h2>Security findings</h2>
    <table><tr><th>Finding</th><th>Type</th><th>Engine</th><th>Hotel</th><th>Severity</th><th>Confidence</th><th>Status</th><th>Last seen</th></tr>
    ${findings.map(f => `<tr>
      <td><details><summary>${e(f.title)}</summary><div class="small">${e(f.description || '')}</div>
        ${f.remediation ? `<div class="small">Remediation: ${e(f.remediation)}</div>` : ''}
        ${f.file_path || f.file ? `<div class="small muted">File: ${e(f.file_path || f.file)}</div>` : ''}
        ${f.file_hash ? `<div class="small muted">Hash: ${e(f.file_hash)}</div>` : ''}
        ${f.cve ? `<div class="small muted">CVE: ${e(f.cve)}</div>` : ''}
        ${f.package_name ? `<div class="small muted">Package: ${e(f.package_name)} ${e(f.installed_version || '')} → ${e(f.fixed_version || 'unknown fix')}</div>` : ''}
      </details></td>
      <td>${e(f.finding_type)}</td><td>${e(f.engine || '')}</td><td class="small">${e(f.hotel_name || f.hotel_id || '')}</td>
      <td>${badge(f.severity)}</td><td>${e(f.confidence || '')}</td>
      <td>${manage ? `<form method="post" action="/security/findings/${e(f.id)}/status">${csrf(req.auth)}<select name="status" style="max-width:130px;padding:4px">${FINDING_STATUSES.map(s => `<option ${f.status === s ? 'selected' : ''}>${s}</option>`).join('')}</select><button class="secondary" style="margin:4px 0 0;padding:3px 8px;font-size:11px">Save</button></form>` : badge(f.status)}</td>
      <td class="small muted">${e(f.last_seen_at)}</td>
    </tr>`).join('') || '<tr><td colspan="8" class="muted">No security findings match.</td></tr>'}
    </table>
    <h2>Security events</h2>
    <table><tr><th>Time</th><th>Hotel</th><th>Product</th><th>Category</th><th>Severity</th><th>Event</th></tr>
    ${events.map(ev => `<tr><td class="small muted">${e(ev.created_at)}</td><td class="small">${e(ev.hotel_name || '')}</td>
      <td>${e(String(ev.product).toUpperCase())}</td><td class="small">${e(ev.category || '')}</td><td>${badge(ev.severity)}</td>
      <td>${e(ev.title)}<div class="small muted">${e(ev.detail || '')}</div></td></tr>`).join('') || '<tr><td colspan="6" class="muted">No security events yet.</td></tr>'}
    </table>`;
  render(req, res, 'Security Centre', '/security', body);
}));

router.post('/security/findings/:id/status', au.requireAuth('security.manage'), wrap(async (req, res) => {
  if (!csrfOk(req, res, '/security')) return;
  const status = FINDING_STATUSES.includes(req.body.status) ? req.body.status : null;
  if (!status) return res.redirect('/security?error=' + encodeURIComponent('Invalid finding status.'));
  await db.query('UPDATE security_findings SET status = ? WHERE id = ?', [status, req.params.id]);
  await au.writeAudit(req.auth.user, 'security_finding.status_changed', 'security_finding', req.params.id, { status }, req.ip);
  const back = req.body.back === 'intel' ? '/security-intelligence' : '/security';
  res.redirect(back + '?message=' + encodeURIComponent('Finding status updated.'));
}));

// ---------- Security Intelligence ----------
router.get('/security-intelligence', au.requireAuth('security.view'), wrap(async (req, res) => {
  const tab = ['all', 'malware', 'vulnerability', 'dependency', 'website', 'secret', 'config', 'events', 'history', 'remediation'].includes(req.query.tab) ? req.query.tab : 'all';
  const where = [];
  const params = [];
  if (['malware', 'vulnerability', 'dependency', 'website', 'secret', 'config'].includes(tab)) { where.push('f.finding_type = ?'); params.push(tab); }
  if (tab === 'remediation') { where.push("f.status NOT IN ('resolved','false_positive','accepted_risk')"); }
  if (req.query.severity && typeof req.query.severity === 'string') { where.push('f.severity = ?'); params.push(req.query.severity); }
  if (req.query.hotel_id && typeof req.query.hotel_id === 'string') { where.push('f.hotel_id = ?'); params.push(req.query.hotel_id); }
  if (req.query.engine && typeof req.query.engine === 'string') { where.push('f.engine = ?'); params.push(req.query.engine); }
  if (req.query.product && typeof req.query.product === 'string') { where.push('f.product = ?'); params.push(req.query.product); }
  const clause = where.length ? `WHERE ${where.join(' AND ')}` : '';
  const findings = await db.query(`SELECT f.*, h.name AS hotel_name FROM security_findings f LEFT JOIN hotels h ON h.id = f.hotel_id ${clause} ORDER BY f.last_seen_at DESC LIMIT 300`, params);
  const stats = await db.one(
    `SELECT COUNT(*) AS total,
            SUM(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END) AS critical,
            SUM(CASE WHEN severity = 'high' THEN 1 ELSE 0 END) AS high,
            SUM(CASE WHEN severity = 'medium' THEN 1 ELSE 0 END) AS medium,
            SUM(CASE WHEN severity = 'low' THEN 1 ELSE 0 END) AS low,
            SUM(CASE WHEN finding_type = 'malware' THEN 1 ELSE 0 END) AS malware,
            SUM(CASE WHEN finding_type = 'dependency' THEN 1 ELSE 0 END) AS dependency,
            SUM(CASE WHEN finding_type = 'website' THEN 1 ELSE 0 END) AS website,
            SUM(CASE WHEN finding_type = 'secret' THEN 1 ELSE 0 END) AS secret,
            SUM(CASE WHEN status NOT IN ('resolved','false_positive','accepted_risk') THEN 1 ELSE 0 END) AS unresolved,
            SUM(CASE WHEN status = 'resolved' THEN 1 ELSE 0 END) AS resolved
     FROM security_findings`
  );
  const lastScan = await db.one("SELECT * FROM scanner_runs WHERE status = 'completed' ORDER BY finished_at DESC LIMIT 1");
  const runs = await db.query('SELECT * FROM scanner_runs ORDER BY started_at DESC LIMIT 20');
  const events = await db.query('SELECT se.*, h.name AS hotel_name FROM security_events se LEFT JOIN hotels h ON h.id = se.hotel_id ORDER BY se.created_at DESC LIMIT 50');
  const engines = scanners.engineStatus();
  const hotels = await db.query('SELECT id, name, hotel_code FROM hotels ORDER BY name LIMIT 1000');
  const manage = au.can(req.auth.user.role, 'security.manage');
  const canScan = au.can(req.auth.user.role, 'settings.manage');
  const s = stats;
  const tabLink = (name, label) => `<a href="/security-intelligence?tab=${name}" class="${tab === name ? 'active' : ''}">${label}</a>`;
  let content = '';
  if (tab === 'events') {
    content = `<table><tr><th>Time</th><th>Hotel</th><th>Product</th><th>Category</th><th>Severity</th><th>Event</th></tr>
      ${events.map(ev => `<tr><td class="small muted">${e(ev.created_at)}</td><td class="small">${e(ev.hotel_name || '')}</td><td>${e(String(ev.product).toUpperCase())}</td>
        <td>${e(ev.category || '')}</td><td>${badge(ev.severity)}</td><td>${e(ev.title)}<div class="small muted">${e(ev.detail || '')}</div></td></tr>`).join('') || '<tr><td colspan="6" class="muted">No security events.</td></tr>'}
      </table>`;
  } else if (tab === 'history') {
    content = `<table><tr><th>Scanner</th><th>Target</th><th>Status</th><th>Findings</th><th>Started</th><th>Finished</th><th>Error</th></tr>
      ${runs.map(r => {
        let sum = {};
        try { sum = JSON.parse(r.summary || '{}'); } catch (err) { sum = {}; }
        return `<tr><td>${e(r.scanner)}</td><td class="small">${e(r.target_id || '')}</td><td>${badge(r.status)}</td><td>${e(sum.findings || 0)}</td>
          <td class="small muted">${e(r.started_at)}</td><td class="small muted">${e(r.finished_at || '')}</td><td class="small">${e(r.error || '')}</td></tr>`;
      }).join('') || '<tr><td colspan="7" class="muted">No scans yet.</td></tr>'}
      </table>`;
  } else {
    content = `<table><tr><th>Finding</th><th>Type</th><th>Hotel / Installation</th><th>Engine</th><th>Severity</th><th>Status</th><th>Last seen</th></tr>
      ${findings.map(f => `<tr>
        <td><details><summary>${e(f.title)}</summary><div class="small">${e(f.description || '')}</div>
          ${f.remediation ? `<div class="small">Recommended action: ${e(f.remediation)}</div>` : ''}
          ${f.file_path || f.file ? `<div class="small muted">File: ${e(f.file_path || f.file)}</div>` : ''}
          ${f.file_hash ? `<div class="small muted">File hash: ${e(f.file_hash)}</div>` : ''}
          ${f.rule_id ? `<div class="small muted">Rule: ${e(f.rule_id)}</div>` : ''}
          ${f.package_name ? `<div class="small muted">Package: ${e(f.package_name)} ${e(f.installed_version || '')} → ${e(f.fixed_version || 'unknown fix')}</div>` : ''}
          ${f.cve || f.cve === '' ? '' : ''}${f.cve ? `<div class="small muted">CVE/OSV: ${e(f.cve)}</div>` : ''}
        </details></td>
        <td>${e(f.finding_type)}</td><td class="small">${e(f.hotel_name || f.hotel_id || '')}<div class="muted">${e(f.installation_id || '')}</div></td>
        <td>${e(f.engine || '')}</td><td>${badge(f.severity)}</td>
        <td>${manage ? `<form method="post" action="/security/findings/${e(f.id)}/status">${csrf(req.auth)}<input type="hidden" name="back" value="intel"><select name="status" style="max-width:130px;padding:4px">${FINDING_STATUSES.map(x => `<option ${f.status === x ? 'selected' : ''}>${x}</option>`).join('')}</select><button class="secondary" style="margin:4px 0 0;padding:3px 8px;font-size:11px">Save</button></form>` : badge(f.status)}</td>
        <td class="small muted">${e(f.last_seen_at)}</td></tr>`).join('') || '<tr><td colspan="7" class="muted">No findings in this view.</td></tr>'}
      </table>`;
  }
  const body = `
    <h1>Security Intelligence</h1>
    <div class="cards">
      <div class="card"><div class="n">${s.total || 0}</div><div class="l">Total findings</div></div>
      <div class="card"><div class="n">${s.critical || 0}</div><div class="l">Critical</div></div>
      <div class="card"><div class="n">${s.high || 0}</div><div class="l">High</div></div>
      <div class="card"><div class="n">${s.medium || 0}</div><div class="l">Medium</div></div>
      <div class="card"><div class="n">${s.low || 0}</div><div class="l">Low</div></div>
      <div class="card"><div class="n">${s.malware || 0}</div><div class="l">Malware detections</div></div>
      <div class="card"><div class="n">${s.dependency || 0}</div><div class="l">Dependency vulnerabilities</div></div>
      <div class="card"><div class="n">${s.website || 0}</div><div class="l">Website findings</div></div>
      <div class="card"><div class="n">${s.secret || 0}</div><div class="l">Secret exposures</div></div>
      <div class="card"><div class="n">${s.unresolved || 0}</div><div class="l">Unresolved</div></div>
      <div class="card"><div class="n">${s.resolved || 0}</div><div class="l">Resolved</div></div>
      <div class="card"><div class="n">${e(lastScan ? lastScan.finished_at : 'never')}</div><div class="l">Last completed scan</div></div>
    </div>
    <div class="tabs">
      ${tabLink('all', 'All findings')}${tabLink('malware', 'Malware Detection')}${tabLink('vulnerability', 'Vulnerability Management')}
      ${tabLink('website', 'Website Security')}${tabLink('dependency', 'Dependency Security')}${tabLink('secret', 'Secret Detection')}
      ${tabLink('config', 'Configuration')}${tabLink('events', 'Security Events')}${tabLink('history', 'Scan History')}${tabLink('remediation', 'Remediation Tracking')}
    </div>
    <form method="get" action="/security-intelligence" class="filters">
      <input type="hidden" name="tab" value="${e(tab)}">
      <div><label>Hotel</label><select name="hotel_id"><option value="">All hotels</option>${hotels.map(h => `<option value="${e(h.id)}" ${req.query.hotel_id === h.id ? 'selected' : ''}>${e(h.name)} (${e(h.hotel_code)})</option>`).join('')}</select></div>
      <div><label>Severity</label><select name="severity"><option value="">All</option>${['critical', 'high', 'medium', 'low', 'info'].map(x => `<option ${req.query.severity === x ? 'selected' : ''}>${x}</option>`).join('')}</select></div>
      <div><label>Engine</label><input name="engine" value="${e(req.query.engine || '')}" placeholder="clamav, yara, trivy..."></div>
      <div><label>Product</label><select name="product"><option value="">All</option><option value="pms" ${req.query.product === 'pms' ? 'selected' : ''}>PMS</option><option value="booking" ${req.query.product === 'booking' ? 'selected' : ''}>Booking</option></select></div>
      <button type="submit">Filter</button>
    </form>
    ${content}
    <div class="panel"><h2 style="margin-top:0">Scanner engines</h2>
      <table><tr><th>Engine</th><th>Purpose</th><th>Licence</th><th>Platforms</th><th>Installed here</th></tr>
      ${engines.map(x => `<tr><td>${e(x.name)}</td><td class="small">${e({ clamav: 'Antivirus and malware signatures', yara: 'Suspicious file pattern rules', trivy: 'Vulnerability, configuration and secret scanning', osv: 'Dependency vulnerability detection', gitleaks: 'Accidental secret detection', zap: 'Authorised web application testing (passive baseline)' }[x.name])}</td>
        <td>${e(x.license)}</td><td class="small">${e(x.platforms.join(', '))}</td><td>${badge(x.available ? 'ok' : 'unknown')}</td></tr>`).join('')}
      </table>
      <p class="small muted">Trivy, Gitleaks and OSV-Scanner are installed automatically on the Linux central server with verified downloads. ClamAV, YARA and ZAP are optional system packages; install them on the server to use them here, or run that scan on the hotel computer. Scanner database updates are handled by each tool (for example freshclam). The central server never deletes, quarantines or modifies hotel files. Local scans run on the hotel computer and send only sanitised findings and file hashes.</p>
      ${canScan ? `<h2>Run a central scan</h2>
      <form method="post" action="/scanners/run">${csrf(req.auth)}
        <div class="filters">
          <div><label>Scanner</label><select name="scanner">${engines.map(x => `<option value="${e(x.name)}">${e(x.name)}</option>`).join('')}</select></div>
          <div><label>Local path or authorised URL</label><input name="target" required placeholder="/path/to/app or https://staging.example"></div>
          <div><label>Repository (optional)</label><input name="repository"></div>
          <div><label>Branch (optional)</label><input name="branch"></div>
          <div><label>Commit (optional)</label><input name="commit"></div>
          <div><label>Trivy kind</label><select name="kind"><option value="fs">fs</option><option value="config">config</option></select></div>
          <div><label>YARA rules path</label><input name="rules"></div>
        </div>
        <label style="display:inline"><input type="checkbox" name="authorised" value="1" required> I confirm this target is authorised for scanning.</label>
        <button type="submit">Run scan</button>
      </form>
      <p class="small muted">ZAP runs a quick passive baseline. Use staging targets. Never scan unrelated domains or third-party systems.</p>` : ''}
    </div>`;
  render(req, res, 'Security Intelligence', '/security-intelligence', body);
}));

router.post('/scanners/run', au.requireAuth('settings.manage'), wrap(async (req, res) => {
  if (!csrfOk(req, res, '/security-intelligence')) return;
  if (req.body.authorised !== '1') return res.redirect('/security-intelligence?error=' + encodeURIComponent('Confirm that the target is authorised.'));
  try {
    const result = await scanners.runScan(String(req.body.scanner || ''), String(req.body.target || ''), {
      repository: req.body.repository || undefined, branch: req.body.branch || undefined,
      commit: req.body.commit || undefined, kind: req.body.kind || undefined, rules: req.body.rules || undefined,
      targetType: /^https?:\/\//.test(String(req.body.target || '')) ? 'url' : 'path'
    });
    await au.writeAudit(req.auth.user, 'scanner.run', 'scanner', result.id, { scanner: result.scanner, findings: result.findings, status: result.status }, req.ip);
    if (result.error) return res.redirect('/security-intelligence?tab=history&error=' + encodeURIComponent(result.error));
    return res.redirect(`/security-intelligence?tab=history&message=${encodeURIComponent(`Scan completed. Findings: ${result.findings}. No files were changed.`)}`);
  } catch (err) {
    return res.redirect('/security-intelligence?error=' + encodeURIComponent(err.message));
  }
}));

// ---------- AI Diagnostics ----------
router.get('/ai-diagnostics', au.requireAuth('ai.run'), wrap(async (req, res) => {
  const cfg = await ai.getConfig();
  const usage = await ai.usage();
  // GROUP BY instead of SELECT DISTINCT: PostgreSQL requires ORDER BY columns
  // to be in the SELECT list when DISTINCT is used.
  const crashes = await db.query(
    `SELECT fingerprint, MAX(error_title) AS error_title, MAX(product) AS product, MAX(last_seen_at) AS last_seen
     FROM crash_reports GROUP BY fingerprint ORDER BY last_seen DESC LIMIT 50`
  );
  const findings = await db.query('SELECT id, title, finding_type FROM security_findings ORDER BY last_seen_at DESC LIMIT 50');
  const events = await db.query('SELECT id, title, product FROM diagnostic_events ORDER BY created_at DESC LIMIT 50');
  const analyses = await db.query('SELECT * FROM ai_analysis ORDER BY created_at DESC LIMIT 15');
  let detail = '';
  if (req.query.id) {
    const row = await db.one('SELECT * FROM ai_analysis WHERE id = ?', [String(req.query.id)]);
    if (row) {
      let r = {};
      try { r = JSON.parse(row.result); } catch (err) { r = {}; }
      detail = `<div class="panel"><h2 style="margin-top:0">AI analysis</h2>
        <div class="small muted">${e(row.subject_type)} · ${e(row.subject_id)} · model ${e(row.model || '')} · confidence ${e(row.confidence === null ? 'not stated' : row.confidence)} · ${e(row.created_at)}</div>
        <h2>Likely root cause</h2><p>${e(r.likely_root_cause || 'Not stated')}</p>
        <h2>Explanation</h2><p>${e(r.explanation || '')}</p>
        <h2>Confirmed facts supplied</h2><ul>${(r.facts || []).map(x => `<li>${e(typeof x === 'string' ? x : JSON.stringify(x))}</li>`).join('') || '<li class="muted">None listed.</li>'}</ul>
        <h2>Hypotheses</h2><ul>${(r.hypotheses || []).map(x => `<li>${e(typeof x === 'string' ? x : JSON.stringify(x))}</li>`).join('') || '<li class="muted">None listed.</li>'}</ul>
        <h2>Suggested fix approach</h2><p>${e(r.suggested_fix || 'Not stated')}</p>
        <h2>Code areas to inspect</h2><ul>${(r.code_areas_to_inspect || []).map(x => `<li>${e(x)}</li>`).join('') || '<li class="muted">None listed.</li>'}</ul>
        <h2>Regression tests</h2><ul>${(r.regression_tests || []).map(x => `<li>${e(x)}</li>`).join('') || '<li class="muted">None listed.</li>'}</ul>
        <div class="small muted">AI output can be wrong. Verify each statement against the evidence. AI cannot run commands or change systems.</div>
      </div>`;
    }
  }
  const body = `
    <h1>AI Diagnostics</h1>
    <div class="cards">
      <div class="card"><div class="n">${cfg.enabled && cfg.apiKey ? 'Ready' : 'Off'}</div><div class="l">AI status</div></div>
      <div class="card"><div class="n">${e(cfg.model || '')}</div><div class="l">Model</div></div>
      <div class="card"><div class="n">$${e(usage.estimatedCostUsd)}</div><div class="l">Estimated cost this month</div></div>
      <div class="card"><div class="n">${e(usage.calls)}</div><div class="l">Analyses this month</div></div>
    </div>
    <p class="small muted">Only sanitised technical facts are sent to the AI provider. Guest data, payment records and secrets are never included. Configure the provider in <a href="/settings">Settings</a>.</p>
    <div class="panel"><h2 style="margin-top:0">Analyse an issue</h2>
      <form method="post" action="/ai-diagnostics/run">${csrf(req.auth)}
        <label>Choose a subject</label>
        <select name="subject" required>
          <optgroup label="Crash groups">${crashes.map(c => `<option value="crash_group|${e(c.fingerprint)}">${e(String(c.product).toUpperCase())}: ${e(c.error_title)}</option>`).join('')}</optgroup>
          <optgroup label="Security findings">${findings.map(f => `<option value="security_finding|${e(f.id)}">${e(f.finding_type)}: ${e(f.title)}</option>`).join('')}</optgroup>
          <optgroup label="Diagnostic events">${events.map(ev => `<option value="diagnostic_event|${e(ev.id)}">${e(String(ev.product).toUpperCase())}: ${e(ev.title)}</option>`).join('')}</optgroup>
        </select>
        <button type="submit">Run analysis</button>
      </form>
    </div>
    ${detail}
    <h2>Recent analyses</h2>
    <table><tr><th>Time</th><th>Subject</th><th>Model</th><th>Confidence</th><th>Result</th></tr>
    ${analyses.map(a => `<tr><td class="small muted">${e(a.created_at)}</td><td class="small">${e(a.subject_type)}<div class="muted">${e(a.subject_id)}</div></td>
      <td>${e(a.model || '')}</td><td>${e(a.confidence === null ? '' : a.confidence)}</td><td><a href="/ai-diagnostics?id=${e(a.id)}">Open analysis</a></td></tr>`).join('') || '<tr><td colspan="5" class="muted">No analyses yet.</td></tr>'}
    </table>`;
  render(req, res, 'AI Diagnostics', '/ai-diagnostics', body);
}));

router.post('/ai-diagnostics/run', au.requireAuth('ai.run'), wrap(async (req, res) => {
  if (!csrfOk(req, res, '/ai-diagnostics')) return;
  let subjectType = req.body.subjectType;
  let subjectId = req.body.subjectId;
  if (req.body.subject) {
    const idx = String(req.body.subject).indexOf('|');
    subjectType = String(req.body.subject).slice(0, idx);
    subjectId = String(req.body.subject).slice(idx + 1);
  }
  try {
    const result = await ai.analyse(subjectType, subjectId, req.auth.user.id);
    await au.writeAudit(req.auth.user, 'ai.analysis_run', subjectType, subjectId, { analysisId: result.id, model: (await ai.getConfig()).model }, req.ip);
    return res.redirect(`/ai-diagnostics?id=${result.id}`);
  } catch (err) {
    const back = subjectType === 'crash_group' ? `/crashes/${subjectId}` : '/ai-diagnostics';
    return res.redirect(`${back}?error=${encodeURIComponent(err.message)}`);
  }
}));

// ---------- SMTP Manager ----------
router.get('/smtp', au.requireAuth('smtp.manage'), wrap(async (req, res) => {
  const settings = await mailer.getSettings();
  const templates = await db.query('SELECT * FROM email_templates ORDER BY name');
  const templateInfo = {};
  for (const item of require('./services/mail-templates').templateInfo()) templateInfo[item.name] = item;
  const emailTemplateTools = require('./services/mail-templates');
  // Welcome mails send automatically on first registration. They are not in
  // the manual send list.
  const AUTO_TEMPLATES = new Set(['welcome_pms', 'welcome_booking']);
  const manualTemplates = templates.filter(t => !AUTO_TEMPLATES.has(t.name));
  const hotels = await db.query('SELECT id, name, hotel_code, owner_name, owner_email FROM hotels ORDER BY name LIMIT 1000');
  const emailTemplateTools = require('./services/mail-templates');
  const templateData = {};
  for (const t of templates) {
    const parsed = emailTemplateTools.parseTemplateBody(t.body || '');
    templateData[t.name] = { subject: t.subject || '', body: parsed.body, format: parsed.format };
  }
  const hotelData = {};
  const emailToHotel = {};
  for (const h of hotels) {
    const mail = h.owner_email && h.owner_email !== 'unknown@invalid' ? String(h.owner_email).trim() : '';
    hotelData[h.id] = {
      name: h.name || '',
      code: h.hotel_code || '',
      owner: h.owner_name && h.owner_name !== '-' ? h.owner_name : (h.name || ''),
      email: /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(mail) ? mail : ''
    };
    if (hotelData[h.id].email) emailToHotel[hotelData[h.id].email.toLowerCase()] = `${h.name} (${h.hotel_code})`;
  }
  // Safe JSON for the inline script: no tag can close the script element.
  const jsonSafe = (value) => JSON.stringify(value).replace(/</g, '\\u003c').replace(/>/g, '\\u003e').replace(/&/g, '\\u0026');
  // Delivery log filters: select a hotel, a template or a status.
  const logHotelId = typeof req.query.log_hotel === 'string' ? req.query.log_hotel : '';
  const logTemplate = typeof req.query.log_template === 'string' ? req.query.log_template : '';
  const logStatus = typeof req.query.log_status === 'string' ? req.query.log_status : '';
  const logWhere = [];
  const logParams = [];
  if (logHotelId) {
    const mail = (hotelData[logHotelId] || {}).email || '';
    if (mail) { logWhere.push('to_email = ?'); logParams.push(mail); }
    else logWhere.push('1 = 0');
  }
  if (logTemplate) { logWhere.push('template = ?'); logParams.push(logTemplate); }
  if (logStatus === 'sent' || logStatus === 'failed') { logWhere.push('status = ?'); logParams.push(logStatus); }
  const logClause = logWhere.length ? `WHERE ${logWhere.join(' AND ')}` : '';
  const logs = await db.query(`SELECT * FROM email_logs ${logClause} ORDER BY created_at DESC LIMIT 100`, logParams);
  const body = `
    <h1>SMTP Manager</h1>
    <div class="panel"><h2 style="margin-top:0">SMTP settings</h2>
      <form method="post" action="/smtp/save">${csrf(req.auth)}
        <div class="filters">
          <div><label>Hostname</label><input name="host" value="${e(settings.host || '')}" required></div>
          <div><label>Port</label><input type="number" name="port" value="${e(settings.port || 587)}" min="1" max="65535"></div>
          <div><label>Username</label><input name="username" value="${e(settings.username || '')}" autocomplete="off"></div>
          <div><label>Password (leave blank to keep)</label><input type="password" name="password" autocomplete="new-password"></div>
          <div><label>TLS mode</label><select name="secure">${['starttls', 'ssl', 'none'].map(m => `<option value="${m}" ${settings.secure === m ? 'selected' : ''}>${m}</option>`).join('')}</select></div>
          <div><label>Sender name</label><input name="senderName" value="${e(settings.senderName || '')}"></div>
          <div><label>Sender email</label><input type="email" name="senderEmail" value="${e(settings.senderEmail || '')}"></div>
        </div>
        <button type="submit">Save SMTP settings</button>
      </form>
      <p class="small muted">Credentials are encrypted at rest and never shown again or sent to installations. SMTP settings exist only on this central server.</p>
      <form class="inline" method="post" action="/smtp/test">${csrf(req.auth)}<button class="secondary" type="submit">Test SMTP connection</button></form>
    </div>
    <div class="two">
      <div class="panel"><h2 style="margin-top:0">Send a designed email</h2>
        <form method="post" action="/smtp/send-template" id="template-send-form">${csrf(req.auth)}
          <label>Hotel (drop and select)</label>
          <select name="hotelId" id="send-hotel">
            <option value="">— Choose a hotel —</option>
            ${hotels.map(h => {
              const mail = hotelData[h.id] ? hotelData[h.id].email : '';
              return `<option value="${e(h.id)}">${e(h.name)} (${e(h.hotel_code)})${mail ? ` — ${e(mail)}` : ' — no email on file'}</option>`;
            }).join('')}
          </select>
          <label>Template</label>
          <select name="template" id="send-template" required>
            ${manualTemplates.map(t => `<option value="${e(t.name)}">${e(t.name)} — ${e(t.subject)}</option>`).join('')}
          </select>
          <p class="small muted">Welcome mails (welcome_pms, welcome_booking) send automatically when a hotel registers its first installation.</p>
          <label>To</label><input type="email" name="to" id="send-to" required>
          <label>Subject (ready to send, edit if needed)</label>
          <input name="subject" id="send-subject" maxlength="200" placeholder="Choose a template">
          <label>Message format</label>
          <select name="messageFormat" id="send-message-format"><option value="text">Plain text</option><option value="html">HTML email</option></select>
          <label>Complete message (HTML source when HTML is selected)</label>
          <textarea name="message" id="send-message" rows="16" placeholder="Choose a template to load the complete message."></textarea>
          <iframe id="send-email-preview" title="Email preview" sandbox="" style="width:100%;height:420px;border:1px solid #cbd5e1;border-radius:8px;background:#fff"></iframe>
          <label>Extra variables (one key=value per line, optional)</label>
          <textarea name="vars" id="send-vars" placeholder="hotel_name=Hotel Raj&#10;owner_name=Raj&#10;festival=Diwali"></textarea>
          <button type="submit">Send this message</button>
        </form>
        <p class="small muted">Choose a hotel and a template. The To address, subject and complete message fill in automatically and you can edit them. When a hotel has no owner name, the hotel name is used for {{owner_name}}. Any variable still left uses sample data. Every mail uses the Nexuzy logo, layout and company footer.</p>
        <h2>Send manual email</h2>
        <form method="post" action="/smtp/send">${csrf(req.auth)}
          <label>To</label><input type="email" name="to" required>
          <label>Subject</label><input name="subject" required maxlength="200">
          <label>Message</label><textarea name="text" required></textarea>
          <button type="submit">Send email</button>
        </form>
      </div>
      <div class="panel"><h2 style="margin-top:0">Email templates</h2>
        <table><tr><th>Name</th><th>Subject</th><th>Use</th></tr>
        ${templates.map(t => `<tr><td>${e(t.name)}</td><td>${e(t.subject)}</td><td class="small muted">${e((templateInfo[t.name] || {}).description || '')}</td></tr>`).join('') || '<tr><td colspan="3" class="muted">No templates yet.</td></tr>'}
        </table>
        <h2>Complete ready-to-send messages</h2>
        ${templates.map(t => `<details style="margin-bottom:8px"><summary>${e(t.name)} — ${e(t.subject)}</summary><pre>${e(t.body)}</pre></details>`).join('') || '<p class="small muted">No templates yet.</p>'}
        <h2>Save or change a template</h2>
        <form method="post" action="/smtp/templates/save">${csrf(req.auth)}
          <label>Template name</label><input name="name" required pattern="[a-z0-9_]{2,40}" placeholder="security_advisory">
          <label>Subject</label><input name="subject" required maxlength="200">
          <label>Body format</label><select name="body_format" id="template-body-format"><option value="text">Plain text</option><option value="html">HTML email</option></select>
          <label>Body (use {{variables}} for personalization)</label><textarea name="body" id="template-body" rows="18" required></textarea>
          <p class="small muted">HTML mode supports email-safe HTML and inline CSS. Scripts, forms, iframes, SVG and unsafe links are removed before sending.</p>
          <iframe id="template-email-preview" title="Template preview" sandbox="" style="width:100%;height:420px;border:1px solid #cbd5e1;border-radius:8px;background:#fff"></iframe>
          <button type="submit">Save template</button>
        </form>
      </div>
    </div>
    <script>
    (function () {
      var TEMPLATES = ${jsonSafe(templateData)};
      var HOTELS = ${jsonSafe(hotelData)};
      var hotelSel = document.getElementById('send-hotel');
      var tplSel = document.getElementById('send-template');
      var toInput = document.getElementById('send-to');
      var subjectInput = document.getElementById('send-subject');
      var messageInput = document.getElementById('send-message');
      var messageFormat = document.getElementById('send-message-format');
      var sendPreview = document.getElementById('send-email-preview');
      var bodyFormat = document.getElementById('template-body-format');
      var templateBody = document.getElementById('template-body');
      var templatePreview = document.getElementById('template-email-preview');
      if (!hotelSel || !tplSel || !toInput || !subjectInput || !messageInput) return;
      function fill(text, vars) {
        return String(text || '').replace(/\{\{\s*([a-zA-Z0-9_]+)\s*\}\}/g, function (match, key) {
          return vars[key] !== undefined && vars[key] !== null && vars[key] !== '' ? String(vars[key]) : match;
        });
      }
      function hotelVars() {
        var h = HOTELS[hotelSel.value];
        return h ? { hotel_name: h.name, hotel_code: h.code, owner_name: h.owner } : {};
      }
      function loadTemplate() {
        var t = TEMPLATES[tplSel.value];
        if (!t) return;
        var vars = hotelVars();
        subjectInput.value = fill(t.subject, vars);
        messageFormat.value = t.format || 'text';
        messageInput.value = t.body || '';
        updateSendPreview();
      }
      function updateSendPreview() {
        if (!sendPreview) return;
        var content = messageInput.value || '';
        if (messageFormat.value === 'html') sendPreview.srcdoc = content;
        else sendPreview.srcdoc = '<!doctype html><meta charset="utf-8"><body style="font:14px Arial;padding:20px;white-space:pre-wrap">' +
          content.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;') + '</body>';
      }
      function updateTemplatePreview() {
        if (!templatePreview || !templateBody || !bodyFormat) return;
        var content = templateBody.value || '';
        if (bodyFormat.value === 'html') templatePreview.srcdoc = content;
        else templatePreview.srcdoc = '<!doctype html><meta charset="utf-8"><body style="font:14px Arial;padding:20px;white-space:pre-wrap">' +
          content.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;') + '</body>';
      }
      messageInput.addEventListener('input', updateSendPreview);
      messageFormat.addEventListener('change', updateSendPreview);
      if (templateBody) templateBody.addEventListener('input', updateTemplatePreview);
      if (bodyFormat) bodyFormat.addEventListener('change', updateTemplatePreview);
      updateTemplatePreview();
      hotelSel.addEventListener('change', function () {
        var h = HOTELS[hotelSel.value];
        if (h && h.email) toInput.value = h.email;
        if (tplSel.value) loadTemplate();
      });
      tplSel.addEventListener('change', loadTemplate);
      if (tplSel.value) loadTemplate();
    })();
    </script>
    <h2>Delivery log</h2>
    <form method="get" action="/smtp" class="filters">
      <div><label>Hotel</label><select name="log_hotel"><option value="">All hotels</option>${hotels.map(h => `<option value="${e(h.id)}" ${logHotelId === h.id ? 'selected' : ''}>${e(h.name)} (${e(h.hotel_code)})</option>`).join('')}</select></div>
      <div><label>Template</label><select name="log_template"><option value="">All templates</option>${templates.map(t => `<option value="${e(t.name)}" ${logTemplate === t.name ? 'selected' : ''}>${e(t.name)}</option>`).join('')}</select></div>
      <div><label>Status</label><select name="log_status"><option value="">All</option>${['sent', 'failed'].map(s => `<option ${logStatus === s ? 'selected' : ''}>${s}</option>`).join('')}</select></div>
      <button type="submit">Filter log</button> <a class="btn secondary" href="/smtp">Reset</a>
    </form>
    <table><tr><th>Time</th><th>To</th><th>Template</th><th>Subject</th><th>Status</th><th>Error</th></tr>
    ${logs.map(l => `<tr><td class="small muted">${e(l.created_at)}</td><td>${e(l.to_email || '')}${emailToHotel[String(l.to_email || '').toLowerCase()] ? `<div class="small muted">${e(emailToHotel[String(l.to_email || '').toLowerCase()])}</div>` : ''}</td><td>${e(l.template || '')}</td>
      <td>${e(l.subject || '')}</td><td>${badge(l.status)}</td><td class="small">${e(l.error || '')}</td></tr>`).join('') || '<tr><td colspan="6" class="muted">No email attempts match.</td></tr>'}
    </table>`;
  render(req, res, 'SMTP Manager', '/smtp', body);
}));

router.post('/smtp/save', au.requireAuth('smtp.manage'), wrap(async (req, res) => {
  if (!csrfOk(req, res, '/smtp')) return;
  try {
    await mailer.saveSettings(req.body);
    await au.writeAudit(req.auth.user, 'smtp.settings_saved', 'smtp', null, { host: req.body.host, port: req.body.port, secure: req.body.secure }, req.ip);
    res.redirect('/smtp?message=' + encodeURIComponent('SMTP settings saved.'));
  } catch (err) {
    res.redirect('/smtp?error=' + encodeURIComponent(err.message));
  }
}));

router.post('/smtp/test', au.requireAuth('smtp.manage'), wrap(async (req, res) => {
  if (!csrfOk(req, res, '/smtp')) return;
  try {
    await mailer.testConnection();
    await au.writeAudit(req.auth.user, 'smtp.tested', 'smtp', null, { ok: true }, req.ip);
    res.redirect('/smtp?message=' + encodeURIComponent('SMTP connection works.'));
  } catch (err) {
    res.redirect('/smtp?error=' + encodeURIComponent(`SMTP test failed: ${err.message}`));
  }
}));

router.post('/smtp/send', au.requireAuth('smtp.manage'), wrap(async (req, res) => {
  if (!csrfOk(req, res, '/smtp')) return;
  try {
    await mailer.sendMail({ to: req.body.to, subject: req.body.subject, text: req.body.text, template: 'manual' });
    await au.writeAudit(req.auth.user, 'smtp.manual_email_sent', 'email', null, { to: String(req.body.to || '').slice(0, 190) }, req.ip);
    res.redirect('/smtp?message=' + encodeURIComponent('Email sent.'));
  } catch (err) {
    res.redirect('/smtp?error=' + encodeURIComponent(`Email was not sent: ${err.message}`));
  }
}));

router.post('/smtp/send-template', au.requireAuth('smtp.manage'), wrap(async (req, res) => {
  if (!csrfOk(req, res, '/smtp')) return;
  try {
    const vars = {};
    for (const line of String(req.body.vars || '').split(/\r?\n/)) {
      const idx = line.indexOf('=');
      if (idx < 1) continue;
      const key = line.slice(0, idx).trim();
      if (/^[a-zA-Z0-9_]+$/.test(key)) vars[key] = line.slice(idx + 1).trim();
    }
    // A hotel picked in the list fills its variables even if the text box is empty.
    const picked = req.body.hotelId
      ? await db.one('SELECT name, hotel_code, owner_name, owner_email FROM hotels WHERE id = ?', [String(req.body.hotelId)])
      : null;
    if (picked) {
      if (!vars.hotel_name) vars.hotel_name = picked.name || '';
      if (!vars.hotel_code) vars.hotel_code = picked.hotel_code || '';
      if (!vars.owner_name || vars.owner_name === '-') vars.owner_name = (picked.owner_name && picked.owner_name !== '-' ? picked.owner_name : '') || picked.name || '';
    }
    const to = req.body.to || (picked && picked.owner_email) || '';
    const name = String(req.body.template || '').trim();
    if (name === 'welcome_pms' || name === 'welcome_booking') {
      return res.redirect('/smtp?error=' + encodeURIComponent('Welcome mail sends automatically on first registration. Manual send is not allowed.'));
    }
    const overrides = {
      subject: String(req.body.subject || '').trim().slice(0, 200),
      message: String(req.body.message || '').slice(0, 8000),
      messageFormat: req.body.messageFormat === 'html' ? 'html' : 'text'
    };
    await mailer.sendTemplate(name, to, vars, overrides);
    await au.writeAudit(req.auth.user, 'smtp.template_email_sent', 'email_template', name, { to: String(to || '').slice(0, 190), edited: Boolean(overrides.message) }, req.ip);
    res.redirect('/smtp?message=' + encodeURIComponent('Template email sent.'));
  } catch (err) {
    res.redirect('/smtp?error=' + encodeURIComponent(`Email was not sent: ${err.message}`));
  }
}));

router.post('/smtp/templates/save', au.requireAuth('smtp.manage'), wrap(async (req, res) => {
  if (!csrfOk(req, res, '/smtp')) return;
  const name = String(req.body.name || '').trim().toLowerCase();
  if (!/^[a-z0-9_]{2,40}$/.test(name)) return res.redirect('/smtp?error=' + encodeURIComponent('Template name must use lowercase letters, numbers and underscore.'));
  const nowIso = sec.now();
  const bodyFormat = req.body.body_format === 'html' ? 'html' : 'text';
  const rawBody = String(req.body.body || '').slice(0, 8000);
  const storedBody = bodyFormat === 'html'
    ? require('./services/mail-templates').HTML_TEMPLATE_MARKER + rawBody
    : rawBody;
  const existing = await db.one('SELECT id FROM email_templates WHERE name = ?', [name]);
  if (existing) {
    await db.query('UPDATE email_templates SET subject = ?, body = ?, updated_at = ? WHERE id = ?',
      [String(req.body.subject || '').slice(0, 200), storedBody, nowIso, existing.id]);
  } else {
    await db.query('INSERT INTO email_templates (id, name, subject, body, updated_at) VALUES (?, ?, ?, ?, ?)',
      [sec.uuid(), name, String(req.body.subject || '').slice(0, 200), storedBody, nowIso]);
  }
  await au.writeAudit(req.auth.user, 'smtp.template_saved', 'email_template', name, {}, req.ip);
  res.redirect('/smtp?message=' + encodeURIComponent('Email template saved.'));
}));

// ---------- Notifications ----------
router.get('/notifications', au.requireAuth('notifications.view'), wrap(async (req, res) => {
  const items = await db.query('SELECT n.*, h.name AS hotel_name FROM notifications n LEFT JOIN hotels h ON h.id = n.hotel_id ORDER BY n.created_at DESC LIMIT 150');
  const body = `
    <h1>Notifications</h1>
    <table><tr><th>Time</th><th>Severity</th><th>Type</th><th>Notification</th><th>Hotel</th><th>Status</th><th></th></tr>
    ${items.map(n => `<tr><td class="small muted">${e(n.created_at)}</td><td>${badge(n.severity)}</td><td class="small">${e(n.type)}</td>
      <td>${e(n.title)}<div class="small muted">${e(n.body || '')}</div></td><td class="small">${e(n.hotel_name || '')}</td><td>${badge(n.status)}</td>
      <td>${n.status === 'open' ? `<form method="post" action="/notifications/${e(n.id)}/read">${csrf(req.auth)}<button class="secondary" style="margin:0;padding:3px 8px;font-size:11px">Mark read</button></form>` : ''}</td></tr>`).join('') || '<tr><td colspan="7" class="muted">No notifications.</td></tr>'}
    </table>`;
  render(req, res, 'Notifications', '/notifications', body);
}));

router.post('/notifications/:id/read', au.requireAuth('notifications.view'), wrap(async (req, res) => {
  if (!csrfOk(req, res, '/notifications')) return;
  await db.query("UPDATE notifications SET status = 'read', read_at = ? WHERE id = ?", [sec.now(), req.params.id]);
  res.redirect('/notifications?message=' + encodeURIComponent('Notification marked as read.'));
}));

// ---------- Audit logs ----------
router.get('/audit-logs', au.requireAuth('audit.view'), wrap(async (req, res) => {
  const where = [];
  const params = [];
  if (req.query.action && typeof req.query.action === 'string') { where.push('action LIKE ?'); params.push(`%${req.query.action.trim()}%`); }
  if (req.query.actor && typeof req.query.actor === 'string') { where.push('actor_email LIKE ?'); params.push(`%${req.query.actor.trim()}%`); }
  const clause = where.length ? `WHERE ${where.join(' AND ')}` : '';
  const logs = await db.query(`SELECT * FROM audit_logs ${clause} ORDER BY created_at DESC LIMIT 300`, params);
  const body = `
    <h1>Audit Logs</h1>
    <form method="get" action="/audit-logs" class="filters">
      <div><label>Action contains</label><input name="action" value="${e(req.query.action || '')}"></div>
      <div><label>Actor contains</label><input name="actor" value="${e(req.query.actor || '')}"></div>
      <button type="submit">Filter</button> <a class="btn secondary" href="/audit-logs">Reset</a>
    </form>
    <table><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Details</th><th>IP</th></tr>
    ${logs.map(l => `<tr><td class="small muted">${e(l.created_at)}</td><td class="small">${e(l.actor_email || 'system')}</td>
      <td>${e(l.action)}</td><td class="small">${e(l.target_type || '')} ${e(l.target_id || '')}</td>
      <td class="small"><code style="font-size:10.5px">${e(String(l.details || '').slice(0, 300))}</code></td><td class="small muted">${e(l.ip || '')}</td></tr>`).join('') || '<tr><td colspan="6" class="muted">No audit logs.</td></tr>'}
    </table>`;
  render(req, res, 'Audit Logs', '/audit-logs', body);
}));

// ---------- Privacy ----------
router.get('/privacy', au.requireAuth('settings.manage'), wrap(async (req, res) => {
  const retention = await jobs.getRetentionDays();
  const hotels = await db.query('SELECT id, name, hotel_code FROM hotels ORDER BY name LIMIT 500');
  const policy = await db.one("SELECT value FROM privacy_settings WHERE key = 'policy'");
  const policyText = policy ? JSON.parse(policy.value).text : 'Only technical diagnostics are collected. Guest names, contact details, identity documents, reservations, room numbers linked to guests, check-in and checkout data, invoices, payments, GST records, folios, passwords, tokens, cookies, session credentials, API secrets, database records, uploaded documents, request bodies and customer query parameters are never accepted or transmitted.';
  const body = `
    <h1>Privacy Management</h1>
    <div class="panel"><h2 style="margin-top:0">Privacy policy summary</h2>
      <p class="small">${e(policyText)}</p>
      <p class="small muted">Sanitisation runs before data leaves each installation and again on the central API. Forbidden field names and guest or financial values are rejected or redacted. Automated privacy tests run in the test suite.</p>
    </div>
    <div class="panel"><h2 style="margin-top:0">Data retention</h2>
      <form method="post" action="/privacy/retention">${csrf(req.auth)}
        <div class="filters">
          <div><label>Diagnostic events and crashes (days)</label><input type="number" name="diagnosticsDays" min="7" max="3650" value="${e(retention.diagnosticsDays)}"></div>
          <div><label>Health snapshots (days)</label><input type="number" name="healthDays" min="7" max="3650" value="${e(retention.healthDays)}"></div>
          <div><label>Security events (days)</label><input type="number" name="securityDays" min="7" max="3650" value="${e(retention.securityDays)}"></div>
          <div><label>Audit logs (days)</label><input type="number" name="auditDays" min="7" max="3650" value="${e(retention.auditDays)}"></div>
        </div>
        <button type="submit">Save retention policy</button>
      </form>
    </div>
    <div class="panel"><h2 style="margin-top:0">Delete diagnostic data for a hotel</h2>
      <p class="small muted">This removes diagnostic events, crashes, health snapshots, security events and findings for the selected hotel. Hotel and installation identities stay, so you can keep or revoke them.</p>
      <form method="post" action="/privacy/delete-hotel" onsubmit="return confirm('Delete all diagnostic data for this hotel? This cannot be undone.')">${csrf(req.auth)}
        <select name="hotelId" required style="max-width:360px">${hotels.map(h => `<option value="${e(h.id)}">${e(h.name)} (${e(h.hotel_code)})</option>`).join('')}</select>
        <button class="danger" type="submit">Delete hotel diagnostic data</button>
      </form>
    </div>`;
  render(req, res, 'Privacy', '/privacy', body);
}));

router.post('/privacy/retention', au.requireAuth('settings.manage'), wrap(async (req, res) => {
  if (!csrfOk(req, res, '/privacy')) return;
  const saved = await jobs.saveRetention(req.body);
  await au.writeAudit(req.auth.user, 'privacy.retention_saved', 'privacy', null, saved, req.ip);
  res.redirect('/privacy?message=' + encodeURIComponent('Retention policy saved.'));
}));

router.post('/privacy/delete-hotel', au.requireAuth('settings.manage'), wrap(async (req, res) => {
  if (!csrfOk(req, res, '/privacy')) return;
  const hotelId = String(req.body.hotelId || '');
  const hotel = await db.one('SELECT * FROM hotels WHERE id = ?', [hotelId]);
  if (!hotel) return res.redirect('/privacy?error=' + encodeURIComponent('Hotel not found.'));
  for (const table of ['diagnostic_events', 'crash_reports', 'health_snapshots', 'security_events', 'security_findings', 'dependency_findings']) {
    await db.query(`DELETE FROM ${table} WHERE hotel_id = ?`, [hotelId]);
  }
  await au.writeAudit(req.auth.user, 'privacy.hotel_data_deleted', 'hotel', hotelId, { hotelCode: hotel.hotel_code }, req.ip);
  res.redirect('/privacy?message=' + encodeURIComponent('Diagnostic data deleted for this hotel.'));
}));

// ---------- Settings ----------
async function settingsPage(req, res, extra = '') {
  const user = req.auth.user;
  const isSuper = user.role === 'super_admin';
  const retention = await jobs.getRetentionDays();
  let adminSection = '';
  let enrollmentSection = '';
  let aiSection = '';
  if (isSuper) {
    const admins = await db.query('SELECT id, full_name, email, username, role, status, totp_enabled, last_login_at, created_at FROM admin_users ORDER BY created_at');
    adminSection = `<div class="panel"><h2 style="margin-top:0">Administrators</h2>
      <table><tr><th>Name</th><th>Email / Username</th><th>Role</th><th>Status</th><th>2FA</th><th>Last login</th><th>Actions</th></tr>
      ${admins.map(a => `<tr><td>${e(a.full_name)}</td><td class="small">${e(a.email)}<div class="muted">${e(a.username)}</div></td>
        <td><form method="post" action="/settings/admins/${e(a.id)}/role" class="inline">${csrf(req.auth)}<select name="role" style="max-width:150px;padding:4px">${au.ROLES.map(r => `<option value="${r}" ${a.role === r ? 'selected' : ''}>${r}</option>`).join('')}</select><button class="secondary" style="margin:0;padding:3px 8px;font-size:11px">Save</button></form></td>
        <td>${badge(a.status)}</td><td>${a.totp_enabled ? badge('ok') : badge('new')}</td><td class="small muted">${e(a.last_login_at || 'never')}</td>
        <td>${a.id === user.id ? '<span class="small muted">current account</span>' : `<form method="post" action="/settings/admins/${e(a.id)}/status" class="inline">${csrf(req.auth)}<select name="status" style="max-width:120px;padding:4px">${['active', 'suspended', 'revoked'].map(s => `<option ${a.status === s ? 'selected' : ''}>${s}</option>`).join('')}</select><button class="secondary" style="margin:0;padding:3px 8px;font-size:11px">Save</button></form>`}</td></tr>`).join('')}
      </table>
      <h2>Create administrator</h2>
      <form method="post" action="/settings/admins/create">${csrf(req.auth)}
        <div class="filters">
          <div><label>Full name</label><input name="fullName" required></div>
          <div><label>Email</label><input type="email" name="email" required></div>
          <div><label>Username</label><input name="username" required pattern="[A-Za-z0-9_.-]{3,32}"></div>
          <div><label>Role</label><select name="role">${au.ROLES.map(r => `<option value="${r}">${r}</option>`).join('')}</select></div>
        </div>
        <button type="submit">Create administrator</button>
      </form>
      <p class="small muted">The temporary password is shown once on screen. The new administrator must set up two-factor authentication at first sign-in. Passwords are never emailed.</p>
    </div>`;

    const tokens = await db.query('SELECT t.*, h.name AS hotel_name, h.hotel_code FROM enrollment_tokens t LEFT JOIN hotels h ON h.id = t.hotel_id ORDER BY t.created_at DESC LIMIT 50');
    const hotels = await db.query('SELECT id, name, hotel_code FROM hotels ORDER BY name LIMIT 500');
    enrollmentSection = `<div class="panel"><h2 style="margin-top:0">Installation enrollment tokens</h2>
      <p class="small muted">An enrollment token connects one installation to one authorised hotel. Tokens are single-use, expire quickly, and are stored only as a hash. The token is shown once.</p>
      <form method="post" action="/settings/enrollment">${csrf(req.auth)}
        <div class="filters">
          <div><label>Hotel</label><select name="hotelId" required>${hotels.map(h => `<option value="${e(h.id)}">${e(h.name)} (${e(h.hotel_code)})</option>`).join('')}</select></div>
          <div><label>Product</label><select name="product"><option value="">Any</option><option value="pms">PMS</option><option value="booking">Booking</option></select></div>
          <div><label>Valid for (hours)</label><input type="number" name="expiresHours" min="1" max="720" value="24"></div>
          <div><label>Note</label><input name="note" maxlength="160"></div>
        </div>
        <button type="submit">Create enrollment token</button>
      </form>
      <table><tr><th>Created</th><th>Hotel</th><th>Product</th><th>Expires</th><th>Used</th><th>Note</th></tr>
      ${tokens.map(t => `<tr><td class="small muted">${e(t.created_at)}</td><td class="small">${e(t.hotel_name || 'new hotel')} ${e(t.hotel_code || '')}</td>
        <td>${e(t.product || 'any')}</td><td class="small">${e(t.expires_at)}</td><td>${t.used_at ? 'Yes' : 'No'}</td><td class="small">${e(t.note || '')}</td></tr>`).join('') || '<tr><td colspan="6" class="muted">No enrollment tokens yet.</td></tr>'}
      </table>
    </div>`;

    const cfg = await ai.getConfig();
    aiSection = `<div class="panel"><h2 style="margin-top:0">AI provider (OpenAI-compatible)</h2>
      <form method="post" action="/settings/ai">${csrf(req.auth)}
        <div class="filters">
          <div><label>Provider label</label><input name="provider" value="${e(cfg.provider)}"></div>
          <div><label>API base URL</label><input name="baseUrl" value="${e(cfg.baseUrl)}" required></div>
          <div><label>Model</label><input name="model" value="${e(cfg.model)}" required></div>
          <div><label>API key (leave blank to keep)</label><input type="password" name="apiKey" autocomplete="new-password"></div>
          <div><label>Timeout (ms)</label><input type="number" name="timeoutMs" value="${e(cfg.timeoutMs)}" min="5000" max="120000"></div>
          <div><label>Monthly usage limit (USD)</label><input type="number" step="0.01" name="monthlyLimitUsd" value="${e(cfg.monthlyLimitUsd)}" min="0"></div>
          <div><label>Cost per 1k prompt tokens</label><input type="number" step="0.00001" name="costPer1kPrompt" value="${e(cfg.costPer1kPrompt)}"></div>
          <div><label>Cost per 1k completion tokens</label><input type="number" step="0.00001" name="costPer1kCompletion" value="${e(cfg.costPer1kCompletion)}"></div>
        </div>
        <label style="display:inline"><input type="checkbox" name="enabled" value="1" ${cfg.enabled ? 'checked' : ''}> AI diagnostics enabled</label>
        <button type="submit">Save AI settings</button>
      </form>
    </div>`;
  }
  const engines = scanners.engineStatus();
  const body = `
    <h1>Settings</h1>
    ${extra}
    <div class="panel"><h2 style="margin-top:0">Your account</h2>
      <p class="small">${e(user.full_name)} · ${e(user.email)} · ${e(user.role.replace(/_/g, ' '))}</p>
      <form method="post" action="/settings/password">${csrf(req.auth)}
        <div class="filters">
          <div><label>Current password</label><input type="password" name="currentPassword" required autocomplete="current-password"></div>
          <div><label>New password (at least 12 characters)</label><input type="password" name="newPassword" minlength="12" required autocomplete="new-password"></div>
          <div><label>Confirm new password</label><input type="password" name="newPasswordConfirm" minlength="12" required autocomplete="new-password"></div>
        </div>
        <button type="submit">Change password</button>
      </form>
      <form method="post" action="/logout-all" style="margin-top:10px">${csrf(req.auth)}<button class="secondary" type="submit">Log out from all sessions</button></form>
    </div>
    ${adminSection}
    ${enrollmentSection}
    ${aiSection}
    <div class="panel"><h2 style="margin-top:0">Scanner availability</h2>
      <p class="small">${engines.map(x => `${e(x.name)}: ${x.available ? 'installed' : 'not installed'}`).join(' · ')}</p>
      <p class="small muted">Retention: ${e(retention.diagnosticsDays)} days for diagnostics, ${e(retention.healthDays)} days for health snapshots. <a href="/privacy">Change privacy settings</a>.</p>
    </div>`;
  render(req, res, 'Settings', '/settings', body);
}

router.get('/settings', au.requireAuth('dashboard.view'), wrap(async (req, res) => {
  await settingsPage(req, res);
}));

router.post('/settings/password', au.requireAuth('dashboard.view'), wrap(async (req, res) => {
  if (!csrfOk(req, res, '/settings')) return;
  const user = req.auth.user;
  if (!sec.verifyPassword(String(req.body.currentPassword || ''), user.password_hash)) {
    return res.redirect('/settings?error=' + encodeURIComponent('The current password is not correct.'));
  }
  const next = String(req.body.newPassword || '');
  if (next.length < 12) return res.redirect('/settings?error=' + encodeURIComponent('The new password must have at least 12 characters.'));
  if (next !== String(req.body.newPasswordConfirm || '')) return res.redirect('/settings?error=' + encodeURIComponent('The new passwords do not match.'));
  await db.query('UPDATE admin_users SET password_hash = ?, updated_at = ? WHERE id = ?', [sec.hashPassword(next), sec.now(), user.id]);
  await au.revokeAllSessions(user.id, req.auth.session.id);
  await au.writeAudit(user, 'admin.password_changed', 'admin_user', user.id, {}, req.ip);
  res.redirect('/settings?message=' + encodeURIComponent('Password changed. Other sessions were signed out.'));
}));

router.post('/settings/admins/create', au.requireAuth('settings.manage'), wrap(async (req, res) => {
  if (!csrfOk(req, res, '/settings')) return;
  const fullName = String(req.body.fullName || '').trim();
  const email = String(req.body.email || '').trim().toLowerCase();
  const username = String(req.body.username || '').trim().toLowerCase();
  const role = au.ROLES.includes(req.body.role) ? req.body.role : null;
  if (!fullName || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || !/^[a-z0-9_.-]{3,32}$/.test(username) || !role) {
    return res.redirect('/settings?error=' + encodeURIComponent('Enter a valid name, email, username and role.'));
  }
  const existing = await db.one('SELECT id FROM admin_users WHERE email = ? OR username = ?', [email, username]);
  if (existing) return res.redirect('/settings?error=' + encodeURIComponent('An administrator with that email or username already exists.'));
  const tempPassword = `Nx-${sec.randomToken(6)}-${sec.randomToken(3)}`;
  const nowIso = sec.now();
  const id = sec.uuid();
  await db.query(
    `INSERT INTO admin_users (id, full_name, email, username, password_hash, role, status, recovery_codes, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, 'active', '[]', ?, ?)`,
    [id, fullName.slice(0, 120), email, username, sec.hashPassword(tempPassword), role, nowIso, nowIso]
  );
  await au.writeAudit(req.auth.user, 'admin.created', 'admin_user', id, { email, username, role }, req.ip);
  await settingsPage(req, res, `<div class="panel"><h2 style="margin-top:0">Administrator created</h2>
    <p class="small">Give these one-time details to the administrator in person or by a secure channel.</p>
    <p><strong>Username:</strong> <code>${e(username)}</code><br><strong>Temporary password:</strong> <code>${e(tempPassword)}</code></p>
    <p class="small muted">This password is shown only once. Two-factor setup is required at first sign-in.</p></div>`);
}));

router.post('/settings/admins/:id/role', au.requireAuth('settings.manage'), wrap(async (req, res) => {
  if (!csrfOk(req, res, '/settings')) return;
  const role = au.ROLES.includes(req.body.role) ? req.body.role : null;
  if (!role) return res.redirect('/settings?error=' + encodeURIComponent('Invalid role.'));
  const target = await db.one('SELECT * FROM admin_users WHERE id = ?', [req.params.id]);
  if (!target) return res.redirect('/settings?error=' + encodeURIComponent('Administrator not found.'));
  if (target.role === 'super_admin' && role !== 'super_admin') {
    const supers = await db.one("SELECT COUNT(*) AS n FROM admin_users WHERE role = 'super_admin' AND status = 'active'");
    if (Number(supers.n || 0) <= 1) return res.redirect('/settings?error=' + encodeURIComponent('At least one active super administrator must remain.'));
  }
  await db.query('UPDATE admin_users SET role = ?, updated_at = ? WHERE id = ?', [role, sec.now(), target.id]);
  await au.writeAudit(req.auth.user, 'admin.role_changed', 'admin_user', target.id, { from: target.role, to: role }, req.ip);
  res.redirect('/settings?message=' + encodeURIComponent('Administrator role updated.'));
}));

router.post('/settings/admins/:id/status', au.requireAuth('settings.manage'), wrap(async (req, res) => {
  if (!csrfOk(req, res, '/settings')) return;
  const status = ['active', 'suspended', 'revoked'].includes(req.body.status) ? req.body.status : null;
  const target = await db.one('SELECT * FROM admin_users WHERE id = ?', [req.params.id]);
  if (!target || !status) return res.redirect('/settings?error=' + encodeURIComponent('Administrator or status is not valid.'));
  if (target.id === req.auth.user.id) return res.redirect('/settings?error=' + encodeURIComponent('You cannot change the status of your own account.'));
  if (target.role === 'super_admin' && status !== 'active') {
    const supers = await db.one("SELECT COUNT(*) AS n FROM admin_users WHERE role = 'super_admin' AND status = 'active'");
    if (Number(supers.n || 0) <= 1) return res.redirect('/settings?error=' + encodeURIComponent('At least one active super administrator must remain.'));
  }
  await db.query('UPDATE admin_users SET status = ?, updated_at = ? WHERE id = ?', [status, sec.now(), target.id]);
  if (status !== 'active') await au.revokeAllSessions(target.id);
  await au.writeAudit(req.auth.user, 'admin.status_changed', 'admin_user', target.id, { status }, req.ip);
  res.redirect('/settings?message=' + encodeURIComponent(`Administrator is now ${status}.`));
}));

router.post('/settings/enrollment', au.requireAuth('settings.manage'), wrap(async (req, res) => {
  if (!csrfOk(req, res, '/settings')) return;
  const hotel = await db.one('SELECT * FROM hotels WHERE id = ?', [String(req.body.hotelId || '')]);
  if (!hotel) return res.redirect('/settings?error=' + encodeURIComponent('Select a hotel first. Create the hotel master identity on the Hotels page.'));
  const product = ['pms', 'booking'].includes(req.body.product) ? req.body.product : null;
  const hours = Math.max(1, Math.min(720, Number(req.body.expiresHours) || 24));
  const token = `enr_${sec.randomToken(24)}`;
  const expires = new Date(Date.now() + hours * 3600 * 1000).toISOString();
  const id = sec.uuid();
  await db.query(
    'INSERT INTO enrollment_tokens (id, token_hash, hotel_id, product, note, created_by, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
    [id, sec.sha256Hex(token), hotel.id, product, String(req.body.note || '').slice(0, 160), req.auth.user.id, expires, sec.now()]
  );
  await au.writeAudit(req.auth.user, 'enrollment.token_created', 'enrollment_token', id, { hotelId: hotel.id, hotelCode: hotel.hotel_code, product, hours }, req.ip);
  const productCode = product || 'pms';
  await settingsPage(req, res, `<div class="panel"><h2 style="margin-top:0">Enrollment token created for ${e(hotel.name)} (${e(hotel.hotel_code)})</h2>
    <p class="small">Copy this token now. It is shown once and expires at ${e(expires)}.</p>
    <p><code style="word-break:break-all">${e(token)}</code></p>
    <p class="small">Set it on the installation as <code>NEXUZY_DIAGNOSTICS_ENROLLMENT_TOKEN</code>. The product registers itself during setup and stores its own unique credential. Product: ${e(productCode)}.</p>
    <p class="small muted">The token is single-use. If it is lost, create a new one. Never commit it to a public repository.</p></div>`);
}));

router.post('/settings/ai', au.requireAuth('settings.manage'), wrap(async (req, res) => {
  if (!csrfOk(req, res, '/settings')) return;
  try {
    if (!/^https?:\/\//.test(String(req.body.baseUrl || ''))) return res.redirect('/settings?error=' + encodeURIComponent('AI base URL must start with http:// or https://.'));
    req.body.enabled = req.body.enabled === '1';
    await ai.saveConfig(req.body);
    await au.writeAudit(req.auth.user, 'ai.settings_saved', 'ai_config', null, { model: req.body.model, baseUrl: req.body.baseUrl, enabled: req.body.enabled }, req.ip);
    res.redirect('/settings?message=' + encodeURIComponent('AI settings saved.'));
  } catch (err) {
    res.redirect('/settings?error=' + encodeURIComponent(err.message));
  }
}));

module.exports = { router, FINDING_STATUSES };
