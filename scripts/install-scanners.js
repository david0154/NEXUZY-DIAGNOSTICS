#!/usr/bin/env node
// Downloads pinned, checksum-verified scanner tools for the central server.
//
// This runs on npm install (postinstall) on the Linux x64 server that runs
// Nexuzy Central. It is optional: a slow or missing network, another platform
// or an unwritable folder only prints a warning and never fails the install.
// Every download is checked against a fixed SHA-256 digest before it is used.
// Set NEXUZY_SKIP_SCANNER_INSTALL=1 to turn this off.

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { spawnSync } = require('child_process');

const BIN_DIR = process.env.NEXUZY_SCANNER_DIR || path.join(__dirname, '..', 'bin');

const TOOLS = [
  {
    name: 'trivy',
    kind: 'tar.gz',
    member: 'trivy',
    url: 'https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz',
    sha256: 'c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6'
  },
  {
    name: 'gitleaks',
    kind: 'tar.gz',
    member: 'gitleaks',
    url: 'https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz',
    sha256: '551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb'
  },
  {
    name: 'osv-scanner',
    kind: 'bin',
    member: null,
    url: 'https://github.com/google/osv-scanner/releases/download/v2.8.1/osv-scanner_linux_amd64',
    sha256: '57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f'
  }
];

function sha256File(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

async function download(url, destination) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 300000);
  try {
    const res = await fetch(url, { redirect: 'follow', signal: controller.signal });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const buffer = Buffer.from(await res.arrayBuffer());
    fs.writeFileSync(destination, buffer);
    return buffer.length;
  } finally {
    clearTimeout(timer);
  }
}

async function installTool(tool) {
  const target = path.join(BIN_DIR, tool.name);
  if (fs.existsSync(target) && fs.statSync(target).size > 1024 * 1024) {
    console.log(`[scanners] ${tool.name} already present`);
    return;
  }
  const tempDir = fs.mkdtempSync(path.join(BIN_DIR, `.tmp-${tool.name}-`));
  const tempFile = path.join(tempDir, tool.kind === 'tar.gz' ? 'archive.tar.gz' : tool.name);
  try {
    console.log(`[scanners] downloading ${tool.name}`);
    await download(tool.url, tempFile);
    const actual = sha256File(tempFile);
    if (actual !== tool.sha256) {
      throw new Error(`checksum mismatch for ${tool.name}`);
    }
    if (tool.kind === 'tar.gz') {
      const extractDir = path.join(tempDir, 'x');
      fs.mkdirSync(extractDir);
      const tar = spawnSync('tar', ['-xzf', tempFile, '-C', extractDir, tool.member], { encoding: 'utf8' });
      if (tar.error || tar.status !== 0) throw new Error(`could not extract ${tool.name}`);
      const source = path.join(extractDir, tool.member);
      if (!fs.existsSync(source)) throw new Error(`archive has no ${tool.member}`);
      fs.copyFileSync(source, target);
    } else {
      fs.copyFileSync(tempFile, target);
    }
    fs.chmodSync(target, 0o755);
    if (fs.statSync(target).size < 1024 * 1024) throw new Error(`${tool.name} is unexpectedly small`);
    console.log(`[scanners] ${tool.name} ready`);
  } catch (err) {
    try { fs.rmSync(target, { force: true }); } catch (e) { /* ignore */ }
    console.warn(`[scanners] ${tool.name} was not installed: ${err.message}`);
  } finally {
    try { fs.rmSync(tempDir, { recursive: true, force: true }); } catch (e) { /* ignore */ }
  }
}

async function main() {
  if (process.platform !== 'linux' || process.arch !== 'x64') return;
  if (process.env.NEXUZY_SKIP_SCANNER_INSTALL === '1') return;
  try {
    fs.mkdirSync(BIN_DIR, { recursive: true });
  } catch (err) {
    console.warn(`[scanners] cannot create ${BIN_DIR}: ${err.message}`);
    return;
  }
  for (const tool of TOOLS) {
    await installTool(tool);
  }
}

main().catch(err => {
  console.warn(`[scanners] skipped: ${err.message}`);
});
