const { spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const os = require('os');
const db = require('../db');
const sec = require('../security');
const san = require('../sanitize');

// Scanner adapters. All tools are optional. Nothing here deletes, quarantines
// or modifies scanned files. Scans run locally where the tool is installed.
const BUNDLED_BIN_DIR = process.env.NEXUZY_SCANNER_DIR || path.join(__dirname, '..', '..', 'bin');

const ENGINES = {
  clamav: {
    binary: 'clamscan', envBin: 'CLAMSCAN_BIN',
    license: 'GPL-2.0',
    platforms: ['Windows', 'Linux', 'macOS'],
    args: target => ['--infected', '--no-summary', '--recursive', target]
  },
  yara: {
    binary: 'yara', envBin: 'YARA_BIN',
    license: 'BSD-3-Clause',
    platforms: ['Windows', 'Linux', 'macOS'],
    requiresRules: true,
    args: (target, rules) => ['-s', rules || process.env.YARA_RULES || '', target]
  },
  trivy: {
    binary: 'trivy', envBin: 'TRIVY_BIN',
    license: 'Apache-2.0',
    platforms: ['Windows', 'Linux', 'macOS'],
    args: (target, kind) => (kind === 'config' ? ['config', '--format', 'json', target] : ['fs', '--scanners', 'vuln,secret,misconfig', '--format', 'json', target])
  },
  osv: {
    binary: 'osv-scanner', envBin: 'OSV_SCANNER_BIN',
    license: 'Apache-2.0',
    platforms: ['Linux', 'macOS', 'Windows'],
    // OSV-Scanner v2 uses subcommands; v1 bare flags no longer work.
    args: target => ['scan', 'source', '-r', '--format', 'json', target]
  },
  gitleaks: {
    binary: 'gitleaks', envBin: 'GITLEAKS_BIN',
    license: 'MIT',
    platforms: ['Windows', 'Linux', 'macOS'],
    args: target => ['detect', '--no-git', '--source', target, '--report-format', 'json', '--report-path', '-', '--redact']
  },
  zap: {
    binary: 'zap.sh', envBin: 'ZAP_BIN',
    license: 'Apache-2.0',
    platforms: ['Linux', 'macOS', 'Docker', 'Windows'],
    args: target => ['-cmd', '-quickurl', target, '-quickprogress', '-quickout', path.join(os.tmpdir(), `zap-quick-${Date.now()}.json`)]
  }
};

// Find the scanner program: explicit env path, then the bundled copy that
// scripts/install-scanners.js puts in bin/, then the normal system command.
function binaryPath(name) {
  const info = ENGINES[name];
  if (!info) return null;
  const override = info.envBin ? String(process.env[info.envBin] || '').trim() : '';
  if (override) return override;
  const bundled = path.join(BUNDLED_BIN_DIR, info.binary);
  try {
    if (fs.existsSync(bundled)) return bundled;
  } catch (err) { /* ignore */ }
  return info.binary;
}

function binaryAvailable(name) {
  const bin = binaryPath(name);
  if (!bin) return false;
  try {
    if (path.isAbsolute(bin) || bin.includes(path.sep) || bin.includes('/')) {
      const stat = fs.statSync(bin);
      return stat.isFile() && stat.size > 1024;
    }
    const check = process.platform === 'win32' ? 'where' : 'which';
    const result = spawnSync(check, [bin], { encoding: 'utf8', timeout: 4000, windowsHide: true });
    return result.status === 0 && Boolean(String(result.stdout || '').trim());
  } catch (err) {
    return false;
  }
}

function engineStatus() {
  return Object.entries(ENGINES).map(([name, info]) => ({
    name,
    binary: binaryPath(name),
    license: info.license,
    platforms: info.platforms,
    requiresRules: Boolean(info.requiresRules),
    available: binaryAvailable(name)
  }));
}

function safeTarget(target) {
  if (!target || typeof target !== 'string') throw new Error('A target path or URL is required.');
  if (target.startsWith('http://') || target.startsWith('https://')) return target;
  if (target.includes('\0')) throw new Error('Invalid target.');
  return path.resolve(target);
}

function severityFromOsv(vuln) {
  const dbSpecific = vuln.database_specific || {};
  const sev = String(dbSpecific.severity || '').toLowerCase();
  return ['critical', 'high', 'medium', 'low'].includes(sev) ? sev : 'medium';
}

function parseFindings(scanner, stdout) {
  const findings = [];
  const text = String(stdout || '');
  try {
    if (scanner === 'trivy') {
      const data = JSON.parse(text);
      for (const result of data.Results || []) {
        for (const v of result.Vulnerabilities || []) {
          findings.push({
            findingType: 'dependency', engine: 'trivy', title: `${v.VulnerabilityID}: ${v.PkgName}`, description: v.Title || v.Description || '',
            severity: String(v.Severity || 'MEDIUM').toLowerCase(), confidence: 'high', packageName: v.PkgName,
            installedVersion: v.InstalledVersion, fixedVersion: v.FixedVersion, cve: v.VulnerabilityID,
            file: result.Target, remediation: 'Upgrade the affected package.', evidence: { target: result.Target }
          });
        }
        for (const s of result.Secrets || []) {
          findings.push({
            findingType: 'secret', engine: 'trivy', title: s.Title || 'Potential secret exposure', description: 'A potential secret was found. Value is not stored.',
            severity: String(s.Severity || 'HIGH').toLowerCase(), confidence: 'medium', ruleId: s.RuleID,
            file: result.Target, remediation: 'Remove the secret and rotate it. Never commit credentials.',
            evidence: { target: result.Target, line: s.StartLine }
          });
        }
        for (const m of result.Misconfigurations || []) {
          findings.push({
            findingType: 'config', engine: 'trivy', title: m.Title || m.ID, description: m.Description || '',
            severity: String(m.Severity || 'MEDIUM').toLowerCase(), confidence: 'medium', ruleId: m.ID,
            file: result.Target, remediation: m.Resolution || 'Fix the configuration weakness.', evidence: { target: result.Target }
          });
        }
      }
      return findings;
    }
    if (scanner === 'osv') {
      const data = JSON.parse(text);
      for (const result of data.results || []) {
        const source = result.source && result.source.path ? result.source.path : '';
        for (const pkg of result.packages || []) {
          for (const v of pkg.vulnerabilities || []) {
            findings.push({
              findingType: 'dependency', engine: 'osv', title: `${v.id}: ${pkg.package.name}`, description: v.summary || '',
              severity: severityFromOsv(v), confidence: 'high', packageName: pkg.package.name,
              installedVersion: pkg.package.version, osvId: v.id, cve: (v.aliases || [])[0] || null,
              file: source, remediation: 'Upgrade to a fixed version listed in the OSV record.', evidence: { id: v.id }
            });
          }
        }
      }
      return findings;
    }
    if (scanner === 'gitleaks') {
      let data = JSON.parse(text);
      if (!Array.isArray(data)) data = data.findings || [];
      for (const item of data) {
        findings.push({
          findingType: 'secret', engine: 'gitleaks', title: item.Description || `Secret detected by rule ${item.RuleID || 'unknown'}`,
          description: 'A potential secret was detected. The secret value is redacted and not stored.',
          severity: 'high', confidence: 'medium', ruleId: item.RuleID, file: item.File, line: item.StartLine,
          remediation: 'Remove the secret from history and rotate it.', evidence: { rule: item.RuleID }
        });
      }
      return findings;
    }
  } catch (err) {
    // Fall back to line parsing below.
  }
  if (scanner === 'clamav') {
    for (const line of text.split(/\r?\n/)) {
      const match = line.match(/^(.*?):\s+(.+?)\s+FOUND$/);
      if (match) {
        findings.push({
          findingType: 'malware', engine: 'clamav', title: match[2], description: 'Malware signature detected by ClamAV.',
          severity: 'critical', confidence: 'confirmed', ruleId: match[2], filePath: match[1],
          remediation: 'Review the file. Do not delete automatically. Quarantine only by authorised administrator action.'
        });
      }
    }
    return findings;
  }
  if (scanner === 'yara') {
    for (const line of text.split(/\r?\n/)) {
      const match = line.match(/^(\w+)\s+(.*)$/);
      if (match) {
        findings.push({
          findingType: 'malware', engine: 'yara', title: `YARA rule ${match[1]} matched`, description: 'A suspicious file pattern matched an authorised YARA rule.',
          severity: 'high', confidence: 'medium', ruleId: match[1], filePath: match[2],
          remediation: 'Review the file and rule. Do not delete automatically.'
        });
      }
    }
    return findings;
  }
  return findings;
}

async function runScan(scanner, target, options = {}) {
  const engine = ENGINES[scanner];
  if (!engine) throw new san.ValidationError('Unknown scanner.');
  if (!binaryAvailable(scanner)) throw new Error(`${scanner} is not installed on this server. Install it or run the scan on the local installation.`);
  const safe = safeTarget(target);
  if (scanner === 'zap' && !/^https?:\/\//.test(safe)) throw new Error('ZAP requires an authorised http(s) target URL.');
  if (scanner === 'yara' && !(options.rules || process.env.YARA_RULES)) throw new Error('YARA needs a rules path (YARA_RULES).');
  const args = scanner === 'yara' ? engine.args(safe, options.rules) : engine.args(safe, options.kind);
  const runId = sec.uuid();
  const started = sec.now();
  await db.query('INSERT INTO scanner_runs (id, scanner, target_type, target_id, status, summary, started_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
    [runId, scanner, options.targetType || 'path', safe.slice(0, 400), 'running', '{}', started]);
  let findings = [];
  let error = null;
  try {
    const bin = binaryPath(scanner);
    const env = { ...process.env };
    // Trivy keeps its vulnerability database in a cache folder. Use a temp
    // folder when the service home is read-only.
    if (scanner === 'trivy' && !env.TRIVY_CACHE_DIR) {
      env.TRIVY_CACHE_DIR = path.join(os.tmpdir(), 'nexuzy-trivy-cache');
    }
    const result = spawnSync(bin, args, { encoding: 'utf8', timeout: 10 * 60 * 1000, maxBuffer: 16 * 1024 * 1024, windowsHide: true, env });
    if (result.error) throw result.error;
    // Many scanners exit with code 1 when they find something. Parse stdout anyway.
    if (![0, 1].includes(result.status) && result.status !== null) {
      throw new Error(`${scanner} exited with code ${result.status}: ${san.redactText(result.stderr || '', 300)}`);
    }
    findings = parseFindings(scanner, result.stdout);
    const nowIso = sec.now();
    for (const raw of findings) {
      const f = san.sanitizeFinding(raw);
      const existing = await db.one('SELECT id FROM security_findings WHERE fingerprint = ? AND COALESCE(installation_id, ?) = ?',
        [f.fingerprint, 'central', 'central']);
      if (existing) {
        await db.query('UPDATE security_findings SET last_seen_at = ?, severity = ? WHERE id = ?', [nowIso, f.severity, existing.id]);
      } else {
        await db.query(
          `INSERT INTO security_findings (id, hotel_id, installation_id, product, finding_type, engine, title, description, severity, confidence, status, fingerprint, file_path, file_hash, rule_id, package_name, installed_version, fixed_version, cve, remediation, evidence, first_seen_at, last_seen_at, created_at)
           VALUES (?, 'central', ?, 'central', ?, ?, ?, ?, ?, ?, 'new', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [sec.uuid(), 'central', f.findingType, f.engine || scanner, f.title, f.description, f.severity, f.confidence,
            f.fingerprint, f.filePath, f.fileHash, f.ruleId, f.packageName, f.installedVersion, f.fixedVersion, f.cve,
            f.remediation, JSON.stringify(f.evidence), nowIso, nowIso, nowIso]
        );
      }
      if (f.findingType === 'dependency') {
        const depFp = san.computeFingerprint({ product: 'central', eventCode: f.osvId || f.packageName || '', category: 'dependency', module: f.file || '', title: f.title });
        const dep = await db.one('SELECT id FROM dependency_findings WHERE fingerprint = ?', [depFp]);
        const now2 = sec.now();
        if (dep) {
          await db.query('UPDATE dependency_findings SET status = ?, updated_at = ? WHERE id = ?', [f.status, now2, dep.id]);
        } else {
          await db.query(
            `INSERT INTO dependency_findings (id, hotel_id, installation_id, product, repository, branch, commit_id, file, line, package_name, installed_version, fixed_version, osv_id, severity, status, fingerprint, created_at, updated_at)
             VALUES (?, 'central', ?, 'central', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'new', ?, ?, ?)`,
            [sec.uuid(), 'central', options.repository || target, options.branch || null, options.commit || null,
              f.file, f.line, f.packageName, f.installedVersion, f.fixedVersion, f.osvId, f.severity, depFp, now2, now2]
          );
        }
      }
    }
  } catch (err) {
    error = err.message;
  }
  const summary = { findings: findings.length, modifiedFiles: false, autoQuarantine: false };
  await db.query('UPDATE scanner_runs SET status = ?, summary = ?, error = ?, finished_at = ? WHERE id = ?',
    [error ? 'failed' : 'completed', JSON.stringify(summary), error ? String(error).slice(0, 500) : null, sec.now(), runId]);
  return { id: runId, scanner, target: safe, status: error ? 'failed' : 'completed', error, findings: findings.length };
}

module.exports = { ENGINES, engineStatus, binaryAvailable, runScan, parseFindings };
