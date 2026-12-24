# Nexuzy Central Diagnostics & Security Intelligence

Central server for technical diagnostics from Nexuzy PMS and Nexuzy Booking.
It receives sanitized diagnostic data from pre-integrated installations, shows
it in a protected dashboard, and supports AI analysis, security findings and
notifications.

Public host: `https://central.example.com` (Vercel serverless app plus Supabase
PostgreSQL; Voroa is also supported). See
[docs/CENTRAL_DIAGNOSTICS.md](../docs/CENTRAL_DIAGNOSTICS.md) for the full
deployment guide.

## What it collects

Only technical diagnostics:

- sanitized application events and crashes (grouped by fingerprint)
- health snapshots (runtime, database reachability, disk/memory/CPU bands)
- security events (brute force, invalid signatures, suspended access)
- scanner findings (malware, dependency, secret, config, website, vulnerability)

It never accepts guest names, contact details, identity data, reservations,
room numbers linked to guests, invoices, payments, GST records, folios,
passwords, tokens, cookies, session credentials, API secrets or raw request
bodies. The server rejects such fields and redacts personal data in text.
Clients sanitize before sending.

Scanners (ClamAV, YARA, Trivy, OSV-Scanner, Gitleaks, ZAP) are optional. The
server stores findings only. It never deletes, quarantines or edits files.

## Quick start (local)

```bash
cd central-diagnostics
npm install
cp .env.example .env   # set APP_KEY, DIAGNOSTICS_SETUP_TOKEN, DATABASE_URL or DB_DRIVER=memory
npm run migrate
npm start
```

Open `http://127.0.0.1:3000/setup`, enter the setup token, and create the first
super administrator. Setup is one-time and closes permanently after the first
administrator exists. Passwords are hashed. Two-factor authentication is
mandatory; recovery codes are shown once.

## Environment

| Name | Purpose |
| --- | --- |
| `NODE_ENV` | `production` on the server |
| `PORT` | HTTP port (default `3000`) |
| `BASE_URL` | Public URL, e.g. `https://central.example.com` |
| `DATABASE_URL` | PostgreSQL connection string. On Vercel, `NX_POSTGRES_URL` from the Supabase integration is used when `DATABASE_URL` is empty |
| `DB_DRIVER` | `pg` for PostgreSQL, `memory` for local tests |
| `APP_KEY` | 32+ random characters. Encrypts stored secrets. **Required on Vercel.** On a normal server with a writable disk, an empty value generates `data/app-key` |
| `AUTO_ENROLL` | Default `1`: every PMS and Booking installation enrolls without a token. Set `0` to require tokens |
| `DIAGNOSTICS_SETUP_TOKEN` | One-time token for `/setup`. Remove it after setup |
| `COOKIE_SECURE` | `1` on HTTPS |
| `AI_BASE_URL`, `AI_API_KEY`, `AI_MODEL` | Optional OpenAI-compatible provider |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM` | Optional email notices |

Node.js 20 or newer is required. Agents use built-in defaults (`https://central.example.com`, product
`pms` or `booking`). A deployment admin can override them with
`NEXUZY_DIAGNOSTICS_URL`, `NEXUZY_DIAGNOSTICS_PRODUCT`,
`NEXUZY_DIAGNOSTICS_ENROLLMENT_TOKEN`, `NEXUZY_DIAGNOSTICS_HOTEL_CODE` and
`NEXUZY_DIAGNOSTICS_DISABLE=1`.

## Enrollment

1. Automatic (default): every PMS and Booking installation enrolls on its own
   with a request to `/api/v1/installations/enroll`. No token is needed. The
   server creates an `AUTO-XXXXXX` hotel record for it and returns a credential
   for that installation. Set `NEXUZY_DIAGNOSTICS_HOTEL_CODE` to attach the
   installation to an existing hotel code instead.
2. Optional token mode: a super administrator creates a hotel and a single-use
   enrollment token for product `pms` or `booking`. The installation gets the
   token through `NEXUZY_DIAGNOSTICS_ENROLLMENT_TOKEN`. Set `AUTO_ENROLL=0` on
   the server to require this mode.
3. The installation stores its own credential (owner-only file under its data
   folder).
4. All later requests are signed with HMAC-SHA256, a timestamp and a nonce.
   Replays are rejected. Credentials can be rotated and revoked per
   installation.

The PMS and Booking agents are pre-integrated. Hotel staff do not configure
anything, and the products work fully offline. A failed diagnostic request
never interrupts hotel operations.

## Tests

```bash
node test/run-tests.js
```

The central suite runs in memory (pg-mem) with mock AI and SMTP servers. From
the repository root, `node test/diagnostics-agent-tests.js` runs the central
server and both product agents (Node and PHP) together.

## Documents

- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) - GetVoroa deployment, domain, backups
- [docs/API.md](docs/API.md) - signed API, headers, payload rules
- [docs/UPGRADE_ROLLBACK.md](docs/UPGRADE_ROLLBACK.md) - upgrade, rollback, CI scanning
