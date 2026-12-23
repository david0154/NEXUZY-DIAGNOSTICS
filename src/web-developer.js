const express = require('express');
const PDFDocument = require('pdfkit');
const db = require('./db');
const sec = require('./security');
const au = require('./auth');
const V = require('./views');
const { wrap } = require('./web-auth');
const { render, csrfOk } = require('./web-app');
const { e, badge, csrf } = V;

const router = express.Router();
router.use(express.urlencoded({ extended: false, limit: '100kb' }));

const ISSUE_STATUSES = ['open', 'investigating', 'in_progress', 'fixed', 'verified', 'reopened', 'wont_fix'];

function computePriority(group) {
  const inst = group.installations;
  const hotels = group.hotels;
  const occ = group.occurrences;
  const text = `${group.title || ''} ${group.module || ''} ${group.error_code || ''}`.toLowerCase();
  if (/(migration|sqlite|database|eaddrinuse|authentication|login|security)/.test(text) && (inst >= 2 || occ >= 10)) return 'P1';
  if (inst >= 3 || hotels >= 2) return 'P1';
  if (inst >= 2 || occ >= 10) return 'P2';
  if (occ >= 2) return 'P3';
  return 'P3';
}

async function loadDeveloperData(query) {
  const rows = await db.query('SELECT * FROM crash_reports ORDER BY last_seen_at DESC LIMIT 5000');
  const map = new Map();
  for (const r of rows) {
    let g = map.get(r.fingerprint);
    if (!g) {
      g = {
        fingerprint: r.fingerprint, product: r.product || 'unknown', title: r.error_title,
        errorCode: r.error_code, module: r.module || 'unknown', stackTrace: r.stack_trace,
        occurrences: 0, hotelsSet: new Set(), installsSet: new Set(), versionsSet: new Set(), osSet: new Set(),
        firstSeen: r.first_seen_at, lastSeen: r.last_seen_at, crashStatus: r.status
      };
      map.set(r.fingerprint, g);
    }
    g.occurrences += Number(r.occurrence_count || 0);
    g.hotelsSet.add(r.hotel_id);
    g.installsSet.add(r.installation_id);
    if (r.app_version) g.versionsSet.add(r.app_version);
    if (r.os) g.osSet.add(r.os);
    if (r.first_seen_at < g.firstSeen) g.firstSeen = r.first_seen_at;
    if (r.last_seen_at > g.lastSeen) g.lastSeen = r.last_seen_at;
  }
  const issues = await db.query('SELECT * FROM issue_tracking LIMIT 2000');
  const issueMap = new Map();
  for (const i of issues) issueMap.set(`${i.product}|${i.fingerprint}`, i);
  const groups = [...map.values()].map(g => {
    const issue = issueMap.get(`${g.product}|${g.fingerprint}`) || null;
    const out = {
      fingerprint: g.fingerprint, product: g.product, title: g.title, errorCode: g.errorCode, module: g.module,
      stackTrace: g.stackTrace, occurrences: g.occurrences, hotels: g.hotelsSet.size, installations: g.installsSet.size,
      versions: [...g.versionsSet], operatingSystems: [...g.osSet], firstSeen: g.firstSeen, lastSeen: g.lastSeen,
      autoPriority: computePriority({ ...g, hotels: g.hotelsSet.size, installations: g.installsSet.size }),
      issue
    };
    out.priority = issue && issue.priority ? issue.priority : out.autoPriority;
    out.status = issue ? issue.status : (g.crashStatus || 'open');
    return out;
  });
  const findings = await db.query("SELECT * FROM security_findings WHERE status NOT IN ('resolved','false_positive','accepted_risk') ORDER BY last_seen_at DESC LIMIT 100");
  const deps = await db.query("SELECT * FROM dependency_findings WHERE status NOT IN ('resolved','false_positive','accepted_risk') ORDER BY created_at DESC LIMIT 100");
  const releases = await db.query('SELECT * FROM releases ORDER BY release_date DESC, created_at DESC LIMIT 50');
  // Apply search filters in memory.
  const q = query || {};
  const filtered = groups.filter(g => {
    if (q.priority && g.priority !== q.priority) return false;
    if (q.product && g.product !== q.product) return false;
    if (q.version && !g.versions.includes(q.version)) return false;
    if (q.module && !g.module.toLowerCase().includes(String(q.module).toLowerCase())) return false;
    if (q.os && !g.operatingSystems.some(o => o.toLowerCase().includes(String(q.os).toLowerCase()))) return false;
    if (q.status && g.status !== q.status) return false;
    if (q.assignment === 'assigned' && !(g.issue && g.issue.assignee)) return false;
    if (q.assignment === 'unassigned' && g.issue && g.issue.assignee) return false;
    if (q.assignee && !(g.issue && String(g.issue.assignee || '').toLowerCase().includes(String(q.assignee).toLowerCase()))) return false;
    if (q.minHotels && g.hotels < Number(q.minHotels)) return false;
    if (q.minInstallations && g.installations < Number(q.minInstallations)) return false;
    if (q.minCrashes && g.occurrences < Number(q.minCrashes)) return false;
    return true;
  }).sort((a, b) => {
    if (a.priority !== b.priority) return a.priority.localeCompare(b.priority);
    return b.occurrences - a.occurrences;
  });
  return { groups, filtered, findings, deps, releases, issues };
}

function widgets(data) {
  const { groups, findings, deps, issues } = data;
  const priorityCounts = { P0: 0, P1: 0, P2: 0, P3: 0, P4: 0 };
  for (const g of groups) priorityCounts[g.priority] = (priorityCounts[g.priority] || 0) + 1;
  const criticalFindings = findings.filter(f => f.severity === 'critical').length;
  priorityCounts.P0 += criticalFindings;
  const byModule = {};
  const byVersion = {};
  const byOs = {};
  for (const g of groups) {
    byModule[g.module] = (byModule[g.module] || 0) + g.occurrences;
    for (const v of g.versions) byVersion[`${g.product} ${v}`] = (byVersion[`${g.product} ${v}`] || 0) + g.occurrences;
    for (const o of g.operatingSystems) byOs[o] = (byOs[o] || 0) + g.occurrences;
  }
  const workload = {};
  for (const i of issues) {
    if (i.assignee && ['open', 'investigating', 'in_progress', 'reopened'].includes(i.status)) {
      workload[i.assignee] = (workload[i.assignee] || 0) + 1;
    }
  }
  const top = (obj, n = 5) => Object.entries(obj).sort((a, b) => b[1] - a[1]).slice(0, n);
  return {
    priorityCounts,
    topCrashes: [...groups].sort((a, b) => b.occurrences - a.occurrences).slice(0, 5),
    topModules: top(byModule, 6),
    byVersion: top(byVersion, 8),
    byOs: top(byOs, 6),
    workload: top(workload, 6),
    openFindings: findings.length,
    openDependencies: deps.length,
    unresolved: groups.filter(g => !['fixed', 'verified', 'wont_fix'].includes(g.status)).length,
    fixed: issues.filter(i => i.status === 'fixed' || i.status === 'verified').length,
    reopened: issues.filter(i => i.status === 'reopened').length,
    assigned: issues.filter(i => i.assignee && !['fixed', 'verified', 'wont_fix'].includes(i.status)).length
  };
}

function releaseAnalysis(releases, groups, issues) {
  const out = [];
  for (const product of ['pms', 'booking']) {
    const list = releases.filter(r => r.product === product && r.release_date).sort((a, b) => b.release_date.localeCompare(a.release_date));
    for (let idx = 0; idx < Math.min(list.length, 5); idx += 1) {
      const rel = list[idx];
      const newer = list.slice(0, idx).map(r => r.release_date);
      const nextDate = newer.length ? newer.reduce((min, d) => (d < min ? d : min)) : null;
      const relGroups = groups.filter(g => g.product === product);
      const newFingerprints = relGroups.filter(g => g.firstSeen >= rel.release_date && (!nextDate || g.firstSeen < nextDate));
      const disappeared = relGroups.filter(g => g.lastSeen < rel.release_date);
      const reopened = issues.filter(i => i.product === product && i.status === 'reopened' && i.updated_at >= rel.release_date);
      out.push({ release: rel, newFingerprints: newFingerprints.slice(0, 8), newCount: newFingerprints.length, disappearedCount: disappeared.length, reopened: reopened.slice(0, 5) });
    }
  }
  return out;
}

router.get('/developer', au.requireAuth('developer.view'), wrap(async (req, res) => {
  const data = await loadDeveloperData(req.query);
  const w = widgets(data);
  const analysis = releaseAnalysis(data.releases, data.groups, data.issues);
  const manage = au.can(req.auth.user.role, 'developer.manage');
  const q = req.query;
  const exportQuery = new URLSearchParams();
  for (const [k, v] of Object.entries(q)) if (v && typeof v === 'string') exportQuery.set(k, v);
  const filters = `
    <form method="get" action="/developer" class="filters">
      <div><label>Priority</label><select name="priority"><option value="">All</option>${['P0', 'P1', 'P2', 'P3', 'P4'].map(p => `<option ${q.priority === p ? 'selected' : ''}>${p}</option>`).join('')}</select></div>
      <div><label>Product</label><select name="product"><option value="">All</option><option value="pms" ${q.product === 'pms' ? 'selected' : ''}>PMS</option><option value="booking" ${q.product === 'booking' ? 'selected' : ''}>Booking</option></select></div>
      <div><label>Version</label><input name="version" value="${e(q.version || '')}"></div>
      <div><label>Module</label><input name="module" value="${e(q.module || '')}"></div>
      <div><label>OS</label><input name="os" value="${e(q.os || '')}"></div>
      <div><label>Min hotels</label><input type="number" name="minHotels" min="0" value="${e(q.minHotels || '')}"></div>
      <div><label>Min installations</label><input type="number" name="minInstallations" min="0" value="${e(q.minInstallations || '')}"></div>
      <div><label>Min crashes</label><input type="number" name="minCrashes" min="0" value="${e(q.minCrashes || '')}"></div>
      <div><label>Assignment</label><select name="assignment"><option value="">All</option><option value="assigned" ${q.assignment === 'assigned' ? 'selected' : ''}>Assigned</option><option value="unassigned" ${q.assignment === 'unassigned' ? 'selected' : ''}>Unassigned</option></select></div>
      <div><label>Status</label><select name="status"><option value="">All</option>${ISSUE_STATUSES.map(s => `<option ${q.status === s ? 'selected' : ''}>${s}</option>`).join('')}</select></div>
      <button type="submit">Filter</button>
      <a class="btn secondary" href="/developer">Reset</a>
      <a class="btn secondary" href="/developer/export.csv?${e(exportQuery.toString())}">Export CSV</a>
      <a class="btn secondary" href="/developer/report.pdf?${e(exportQuery.toString())}">Export PDF</a>
    </form>`;
  const issueRows = data.filtered.map(g => {
    const issue = g.issue || {};
    return `<tr>
      <td><span class="badge ${g.priority === 'P0' || g.priority === 'P1' ? 'critical' : g.priority === 'P2' ? 'high' : 'low'}">${e(g.priority)}</span></td>
      <td>${e(String(g.product).toUpperCase())}</td>
      <td><details><summary>${e(g.title)}</summary>
        <div class="small muted">Fingerprint: ${e(g.fingerprint)}</div>
        <div class="small">Module: ${e(g.module)} · Code: ${e(g.errorCode || 'none')}</div>
        <div class="small">Versions: ${e(g.versions.join(', ') || 'unknown')} · OS: ${e(g.operatingSystems.join(', ') || 'unknown')}</div>
        <div class="small">First: ${e(g.firstSeen)} · Last: ${e(g.lastSeen)}</div>
        ${g.stackTrace ? `<pre>${e(g.stackTrace)}</pre>` : ''}
        ${manage ? `<form method="post" action="/developer/issues/${e(g.fingerprint)}/update" style="margin-top:8px">${csrf(req.auth)}
          <input type="hidden" name="product" value="${e(g.product)}">
          <div class="filters">
            <div><label>Priority</label><select name="priority">${['P0', 'P1', 'P2', 'P3', 'P4'].map(p => `<option ${(issue.priority || g.autoPriority) === p ? 'selected' : ''}>${p}</option>`).join('')}</select></div>
            <div><label>Status</label><select name="status">${ISSUE_STATUSES.map(s => `<option ${(issue.status || 'open') === s ? 'selected' : ''}>${s}</option>`).join('')}</select></div>
            <div><label>Assignee</label><input name="assignee" value="${e(issue.assignee || '')}"></div>
            <div><label>Target release</label><input name="target_release" value="${e(issue.target_release || '')}"></div>
            <div><label>GitHub issue or PR URL</label><input name="github_url" value="${e(issue.github_url || '')}"></div>
          </div>
          <label>Investigation notes (no guest data)</label><textarea name="notes">${e(issue.notes || '')}</textarea>
          <button type="submit">Save issue tracking</button>
        </form>` : ''}
      </details></td>
      <td class="small">${e(g.module)}</td>
      <td class="small">${e(g.versions.join(', ') || 'unknown')}</td>
      <td class="small">${e(g.operatingSystems.join(', ') || 'unknown')}</td>
      <td>${g.hotels}</td><td>${g.installations}</td><td>${g.occurrences}</td>
      <td>${badge(g.status)}</td>
      <td class="small">${e(issue.assignee || '')}</td>
      <td class="small">${e(issue.target_release || '')}</td>
      <td class="small">${g.issue && g.issue.github_url ? `<a href="${e(g.issue.github_url)}" rel="noopener noreferrer" target="_blank">Link</a>` : ''}</td>
    </tr>`;
  }).join('');

  const list = (items) => items.map(([name, n]) => `<div class="small">${e(name)} <span class="muted">(${e(n)})</span></div>`).join('') || '<div class="small muted">No data.</div>';
  const body = `
    <h1>Developer Workspace</h1>
    <p class="muted small">What is broken, how many hotels and installations are affected, and what to fix first.</p>
    <div class="cards">
      <div class="card"><div class="n">${w.priorityCounts.P0}</div><div class="l">P0 Critical</div></div>
      <div class="card"><div class="n">${w.priorityCounts.P1}</div><div class="l">P1 Urgent</div></div>
      <div class="card"><div class="n">${w.priorityCounts.P2}</div><div class="l">P2 High</div></div>
      <div class="card"><div class="n">${w.priorityCounts.P3 + w.priorityCounts.P4}</div><div class="l">P3 / P4 Normal, Low</div></div>
      <div class="card"><div class="n">${w.unresolved}</div><div class="l">Unresolved crash groups</div></div>
      <div class="card"><div class="n">${w.openFindings}</div><div class="l">Open vulnerabilities</div></div>
      <div class="card"><div class="n">${w.openDependencies}</div><div class="l">Vulnerable dependencies</div></div>
      <div class="card"><div class="n">${w.reopened}</div><div class="l">Reopened issues</div></div>
      <div class="card"><div class="n">${w.fixed}</div><div class="l">Fixed / verified</div></div>
      <div class="card"><div class="n">${w.assigned}</div><div class="l">Assigned active issues</div></div>
    </div>
    <div class="two">
      <div class="panel"><h2 style="margin-top:0">Top recurring crashes</h2>${w.topCrashes.map(g => `<div class="small"><a href="/crashes/${e(g.fingerprint)}">${e(g.title)}</a> <span class="muted">${g.occurrences} crashes, ${g.installations} installations</span></div>`).join('') || '<div class="small muted">No crashes.</div>'}</div>
      <div class="panel"><h2 style="margin-top:0">Most affected modules</h2>${list(w.topModules)}</div>
      <div class="panel"><h2 style="margin-top:0">Problems by version</h2>${list(w.byVersion)}</div>
      <div class="panel"><h2 style="margin-top:0">Problems by operating system</h2>${list(w.byOs)}</div>
      <div class="panel"><h2 style="margin-top:0">Development workload</h2>${list(w.workload)}</div>
    </div>
    ${filters}
    <h2>Prioritised issues (${data.filtered.length})</h2>
    <table><tr><th>Priority</th><th>Product</th><th>Issue</th><th>Module</th><th>Versions</th><th>OS</th><th>Hotels</th><th>Installations</th><th>Crashes</th><th>Status</th><th>Assignee</th><th>Target</th><th>Link</th></tr>
    ${issueRows || '<tr><td colspan="13" class="muted">No issues match these filters.</td></tr>'}
    </table>
    <h2>Unresolved security findings</h2>
    <table><tr><th>Severity</th><th>Type</th><th>Title</th><th>Hotel</th><th>Suggested remediation</th><th>Status</th></tr>
    ${data.findings.slice(0, 30).map(f => `<tr><td>${badge(f.severity)}</td><td>${e(f.finding_type)}</td>
      <td><a href="/ai-diagnostics?subjectType=security_finding"></a>${e(f.title)}${f.package_name ? `<div class="small muted">${e(f.package_name)} ${e(f.installed_version || '')}</div>` : ''}</td>
      <td>${e(f.hotel_id)}</td><td class="small">${e(f.remediation || '')}</td><td>${badge(f.status)}</td></tr>`).join('') || '<tr><td colspan="6" class="muted">No open findings.</td></tr>'}
    </table>
    <div class="panel"><h2 style="margin-top:0">Release quality and regression analysis</h2>
      <p class="small muted">These relationships are correlations, not proof that a release caused an issue. Verify each one.</p>
      ${analysis.length ? analysis.map(a => `<div style="margin-bottom:12px">
        <strong>${e(String(a.release.product).toUpperCase())} ${e(a.release.version)}</strong> <span class="small muted">${e(a.release.release_date || '')} ${a.release.commit_id ? `commit ${e(a.release.commit_id)}` : ''}</span>
        <div class="small">Crash fingerprints first seen in this release window: ${a.newCount}${a.newFingerprints.length ? ' — ' + a.newFingerprints.map(g => e(g.title)).join('; ') : ''}</div>
        <div class="small">Fingerprints not seen after this release date: ${a.disappearedCount}</div>
        <div class="small">Reopened issues after release: ${a.reopened.map(i => e(i.title || i.fingerprint)).join('; ') || 'none'}</div>
      </div>`).join('') : '<div class="small muted">No releases recorded yet.</div>'}
      ${manage ? `<h2>Record a release</h2>
      <form method="post" action="/developer/releases">${csrf(req.auth)}
        <div class="filters">
          <div><label>Product</label><select name="product"><option value="pms">PMS</option><option value="booking">Booking</option></select></div>
          <div><label>Version</label><input name="version" required></div>
          <div><label>Release date</label><input type="date" name="releaseDate" required></div>
          <div><label>Commit</label><input name="commitId"></div>
          <div><label>Known issues</label><input name="knownIssues"></div>
          <div><label>Notes</label><input name="notes"></div>
        </div>
        <button type="submit">Save release</button>
      </form>` : ''}
    </div>`;
  render(req, res, 'Developer Workspace', '/developer', body);
}));

async function upsertIssue(product, fingerprint, fields) {
  const nowIso = sec.now();
  const existing = await db.one('SELECT * FROM issue_tracking WHERE product = ? AND fingerprint = ?', [product, fingerprint]);
  const title = fields.title || (await db.one('SELECT error_title FROM crash_reports WHERE fingerprint = ? LIMIT 1', [fingerprint]));
  if (existing) {
    await db.query(
      `UPDATE issue_tracking SET priority = ?, status = ?, assignee = ?, target_release = ?, github_url = ?, notes = ?, title = COALESCE(?, title), updated_at = ? WHERE id = ?`,
      [fields.priority || existing.priority, fields.status || existing.status, fields.assignee ?? existing.assignee,
        fields.target_release ?? existing.target_release, fields.github_url ?? existing.github_url, fields.notes ?? existing.notes,
        title && title.error_title ? title.error_title : (typeof title === 'string' ? title : null), nowIso, existing.id]
    );
    return existing.id;
  }
  const id = sec.uuid();
  await db.query(
    `INSERT INTO issue_tracking (id, product, fingerprint, title, priority, status, assignee, target_release, github_url, notes, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [id, product, fingerprint, title && title.error_title ? title.error_title : (typeof title === 'string' ? title : null),
      fields.priority || 'P3', fields.status || 'open', fields.assignee || null, fields.target_release || null,
      fields.github_url || null, fields.notes || null, nowIso, nowIso]
  );
  return id;
}

router.post('/developer/issues/:fingerprint/update', au.requireAuth('developer.manage'), wrap(async (req, res) => {
  if (!csrfOk(req, res, '/developer')) return;
  const fingerprint = String(req.params.fingerprint || '');
  const product = ['pms', 'booking'].includes(req.body.product) ? req.body.product : null;
  const priority = ['P0', 'P1', 'P2', 'P3', 'P4'].includes(req.body.priority) ? req.body.priority : null;
  const status = ISSUE_STATUSES.includes(req.body.status) ? req.body.status : null;
  if (!/^[a-f0-9]{32,64}$/i.test(fingerprint) || !product || !priority || !status) {
    return res.redirect('/developer?error=' + encodeURIComponent('Check the priority and status values.'));
  }
  if (req.body.github_url && !/^https:\/\/github\.com\//.test(String(req.body.github_url))) {
    return res.redirect('/developer?error=' + encodeURIComponent('GitHub link must start with https://github.com/.'));
  }
  const fields = {
    priority, status,
    assignee: String(req.body.assignee || '').trim().slice(0, 120) || null,
    target_release: String(req.body.target_release || '').trim().slice(0, 60) || null,
    github_url: String(req.body.github_url || '').trim().slice(0, 400) || null,
    notes: String(req.body.notes || '').trim().slice(0, 4000) || null
  };
  const id = await upsertIssue(product, fingerprint, fields);
  await au.writeAudit(req.auth.user, 'developer.issue_updated', 'issue_tracking', id, { fingerprint, product, priority, status }, req.ip);
  res.redirect('/developer?message=' + encodeURIComponent('Issue tracking saved. No code or repository was changed automatically.'));
}));

router.post('/developer/releases', au.requireAuth('releases.manage'), wrap(async (req, res) => {
  if (!csrfOk(req, res, '/developer')) return;
  const product = ['pms', 'booking'].includes(req.body.product) ? req.body.product : null;
  const version = String(req.body.version || '').trim().slice(0, 40);
  const releaseDate = /^\d{4}-\d{2}-\d{2}$/.test(String(req.body.releaseDate || '')) ? req.body.releaseDate : null;
  if (!product || !version || !releaseDate) return res.redirect('/developer?error=' + encodeURIComponent('Product, version and release date are required.'));
  const existing = await db.one('SELECT id FROM releases WHERE product = ? AND version = ?', [product, version]);
  if (existing) {
    await db.query('UPDATE releases SET release_date = ?, commit_id = ?, known_issues = ?, notes = ? WHERE id = ?',
      [releaseDate, String(req.body.commitId || '').slice(0, 80) || null, String(req.body.knownIssues || '').slice(0, 2000) || null,
        String(req.body.notes || '').slice(0, 4000) || null, existing.id]);
  } else {
    await db.query('INSERT INTO releases (id, product, version, release_date, commit_id, known_issues, notes, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      [sec.uuid(), product, version, releaseDate, String(req.body.commitId || '').slice(0, 80) || null,
        String(req.body.knownIssues || '').slice(0, 2000) || null, String(req.body.notes || '').slice(0, 4000) || null, sec.now()]);
  }
  await au.writeAudit(req.auth.user, 'release.recorded', 'release', `${product}@${version}`, { releaseDate }, req.ip);
  res.redirect('/developer?message=' + encodeURIComponent('Release stored for regression analysis.'));
}));

router.get('/developer/export.csv', au.requireAuth('developer.view'), wrap(async (req, res) => {
  const data = await loadDeveloperData(req.query);
  const header = ['priority', 'product', 'fingerprint', 'title', 'module', 'versions', 'operating_systems', 'occurrences', 'hotels', 'installations', 'status', 'assignee', 'target_release', 'github_url'];
  const csvCell = v => `"${String(v === null || v === undefined ? '' : v).replace(/"/g, '""').replace(/[\r\n]+/g, ' ')}"`;
  const lines = [header.join(',')];
  for (const g of data.filtered) {
    const i = g.issue || {};
    lines.push([g.priority, g.product, g.fingerprint, g.title, g.module, g.versions.join(' '), g.operatingSystems.join(' '),
      g.occurrences, g.hotels, g.installations, g.status, i.assignee || '', i.target_release || '', i.github_url || ''].map(csvCell).join(','));
  }
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="nexuzy-developer-issues.csv"');
  res.send('\uFEFF' + lines.join('\r\n'));
}));

router.get('/developer/report.pdf', au.requireAuth('developer.view'), wrap(async (req, res) => {
  const data = await loadDeveloperData(req.query);
  const w = widgets(data);
  res.setHeader('Content-Type', 'application/pdf');
  res.setHeader('Content-Disposition', 'attachment; filename="nexuzy-developer-report.pdf"');
  const doc = new PDFDocument({ margin: 36, size: 'A4', layout: 'landscape' });
  doc.pipe(res);
  doc.fontSize(16).text('Nexuzy Developer Diagnostics Report');
  doc.fontSize(9).fillColor('#555').text(`Generated ${new Date().toISOString()} · Filtered issues: ${data.filtered.length}`);
  doc.moveDown(0.5).fillColor('#000').fontSize(10)
    .text(`Priority summary: P0 ${w.priorityCounts.P0} · P1 ${w.priorityCounts.P1} · P2 ${w.priorityCounts.P2} · P3/P4 ${w.priorityCounts.P3 + w.priorityCounts.P4}`);
  doc.text(`Open vulnerabilities: ${w.openFindings} · Vulnerable dependencies: ${w.openDependencies} · Reopened: ${w.reopened}`);
  doc.moveDown(0.8);
  doc.fontSize(8);
  const top = data.filtered.slice(0, 60);
  for (const g of top) {
    const i = g.issue || {};
    doc.fillColor('#000').text(`${g.priority} | ${g.product.toUpperCase()} | ${String(g.title).slice(0, 95)}`, { continued: false });
    doc.fillColor('#555').fontSize(7.5).text(`   module ${String(g.module).slice(0, 40)} | versions ${g.versions.join(', ') || 'unknown'} | crashes ${g.occurrences} | hotels ${g.hotels} | installations ${g.installations} | status ${g.status} | assignee ${i.assignee || 'unassigned'}`);
    doc.fontSize(8);
    doc.moveDown(0.25);
    if (doc.y > 520) doc.addPage();
  }
  doc.end();
}));

module.exports = { router, computePriority };
