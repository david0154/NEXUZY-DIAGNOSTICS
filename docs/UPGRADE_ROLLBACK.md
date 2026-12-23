# Upgrade, rollback and CI security checks

## Upgrade

1. Read the release notes.
2. Take a database backup before schema changes.
3. Deploy the new version from the private repository.
4. Run `npm run migrate` when needed. The server also creates missing tables at
   start; the schema uses `CREATE TABLE IF NOT EXISTS`.
5. Check `/api/v1/health`.
6. Sign in and check Dashboard, Diagnostics and System Health.
7. Confirm a test installation still sends a heartbeat.

Installations do not need a new enrollment for a server upgrade. Credentials
stay valid. If a credential leaks, revoke it in the dashboard, rotate it for
that installation, or suspend the installation.

## Rollback

1. Choose the previous release in the hosting dashboard (or redeploy the
   previous commit).
2. Do not delete database tables. New tables added by a later version stay
   unused by the older code.
3. If a migration changed a column that the older code needs, restore the
   pre-upgrade database backup instead.
4. Check `/api/v1/health` and sign in.

Roll back the PMS or Booking product agent the same way as any product
release. Agent failures never block hotel operations; the agent keeps data in a
bounded local queue (maximum 500 items or 2 MB) and retries with backoff.

## Optional scanners

Scanners stay optional. Run them from the central service or from CI.

CI example (GitHub Actions):

```yaml
name: security-scans
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - name: Secret scan (Gitleaks)
        uses: gitleaks/gitleaks-action@v2
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
      - name: Dependency scan (Trivy)
        uses: aquasecurity/trivy-action@0.28.0
        with:
          scan-type: fs
          severity: HIGH,CRITICAL
          exit-code: '0'
      - name: Vulnerable dependency check (OSV-Scanner)
        uses: google/osv-scanner-action/osv-scanner-action@v1
        continue-on-error: true
```

Use ZAP only against a staging URL that you own and are authorised to test.
Use ClamAV and YARA on downloaded or uploaded files.

The server stores scanner findings only as records. Scanners never delete,
quarantine or modify files automatically.

## Privacy requests

A hotel can ask for its diagnostic data to be deleted. A super administrator
uses **Privacy** in the dashboard to set retention days and to delete all
diagnostic data for a hotel while keeping the hotel record.
