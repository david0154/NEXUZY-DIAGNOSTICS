#!/usr/bin/env node
// Central server scanner CLI. Example:
//   node src/scan-cli.js clamav ./uploads
//   node src/scan-cli.js trivy ./uploads --repository owner/repo
const db = require('./db');
const scanners = require('./services/scanners');

async function main() {
  const args = process.argv.slice(2);
  const scanner = args[0];
  const target = args[1];
  if (!scanner || !target) {
    console.log('Usage: node src/scan-cli.js <clamav|yara|trivy|osv|gitleaks|zap> <target> [--repository name] [--branch name] [--commit id] [--kind config] [--rules path]');
    console.log(JSON.stringify(scanners.engineStatus(), null, 2));
    process.exit(1);
  }
  const options = {};
  for (let i = 2; i < args.length; i += 2) {
    if (args[i] === '--repository') options.repository = args[i + 1];
    if (args[i] === '--branch') options.branch = args[i + 1];
    if (args[i] === '--commit') options.commit = args[i + 1];
    if (args[i] === '--kind') options.kind = args[i + 1];
    if (args[i] === '--rules') options.rules = args[i + 1];
  }
  await db.init();
  const result = await scanners.runScan(scanner, target, options);
  console.log(JSON.stringify(result, null, 2));
  await db.close();
  process.exit(result.status === 'completed' ? 0 : 2);
}

main().catch(err => { console.error(err.message); process.exit(1); });
