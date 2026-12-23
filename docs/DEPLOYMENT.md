# Deployment on Voroa (https://nx.onvoroa.com)

The public URL of the central service is `https://nx.onvoroa.com`.

The central service runs as a Node.js web service and uses a managed
PostgreSQL database. Keep this code in a separate private repository. Never
commit `.env`, keys, setup tokens or installation credentials.

See also `docs/CENTRAL_DIAGNOSTICS.md` in the main repository for the steps
that connect Nexuzy PMS and Nexuzy Booking.

## 1. Build and run

- Build: `npm ci --omit=dev`
- Start: `npm start`
- Health check path: `/api/v1/health` (returns `{"ok":true,"database":"ok"}`)
- Migrations: `npm run migrate` (safe to run again; the server also runs
  schema setup on start)
- Node version: 20 or newer

The repository contains a `Dockerfile` if the host runs containers.

## 2. Environment variables

Set these in the web service settings:

- `NODE_ENV=production`
- `PORT` (use the port the host provides)
- `BASE_URL=https://nx.onvoroa.com`
- `DATABASE_URL` (from the managed PostgreSQL service; copy as given)
- `APP_KEY` (32+ random characters; keep a backup in a password manager)
- `DIAGNOSTICS_SETUP_TOKEN` (one-time random token, 32+ characters)
- `COOKIE_SECURE=1`
- Optional: `AI_BASE_URL`, `AI_API_KEY`, `AI_MODEL`
- Optional: `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM`, `SMTP_SECURE`

If the deploy log shows `APP_KEY is required in production`, the service
environment variables are missing. Add all variables from section 2 in the
host panel, then deploy again. The server checks `APP_KEY`, `DATABASE_URL`
and `BASE_URL` at start and reports every missing name in one error message.

Room to run: `package.json` and `.nvmrc` request Node 20, because `nodemailer`
10 needs Node 20. If the build log shows `node: v18...`, set the Node version
of the service to 20 in the host panel and deploy again.

Voroa installs dependencies from `package.json` before it runs the build
command. To avoid a double install, leave the build command empty or use
`npm ci --omit=dev` as documented.

## 3. Custom domain

Add `nx.onvoroa.com` as the custom domain of the web service and create the
DNS record that the host shows. Wait for HTTPS to become active. The server
redirects HTTP to HTTPS when `BASE_URL` starts with `https://`.

The DNS record may already exist (Cloudflare shows a `503` page with the text
`no available server`). That page means the domain exists but no web service
is connected to it yet. Attach the domain to the running web service in the
host panel.

## 4. First administrator

1. Open `https://nx.onvoroa.com/setup`.
2. Enter `DIAGNOSTICS_SETUP_TOKEN`.
3. Create the super administrator account. The password is stored as a hash.
4. Enroll two-factor authentication with an authenticator app. Save the
   recovery codes now; they are shown once.
5. Confirm that `/setup` now returns "gone" (HTTP 410).
6. Remove `DIAGNOSTICS_SETUP_TOKEN` from the service settings, or set it to a
   new random value, and restart the service.

There are no default accounts and no embedded credentials.

## 5. Connect installations

1. In the dashboard, create the hotel record (`Hotel code`, e.g. `NEX-10001`).
2. Create an enrollment token for the hotel and product.
3. Give the token to the installation through its environment (for example the
   `NEXUZY_DIAGNOSTICS_ENROLLMENT_TOKEN` row in the PMS server `.env`, or the
   Booking `config/config.php` environment). The token works once. The
   installation stores its own credential and does not need the token again.

## 6. Backups and restore

Take backups of two things:

- the managed PostgreSQL database (use the host's automatic backups or `pg_dump`)
- `APP_KEY`

Without `APP_KEY`, encrypted fields (installation secrets, SMTP password, AI
key, TOTP secrets) cannot be read. Keep a copy of `APP_KEY` in a password
manager outside the server.

Restore into a new database service:

1. Create a new PostgreSQL database and set `DATABASE_URL` to it.
2. Restore the dump (`psql "$DATABASE_URL" < backup.sql`).
3. Set the same `APP_KEY`.
4. Start the service and open `/api/v1/health`.
5. Sign in and check that installations and recent diagnostics are visible.

Test a restore at least once before you rely on it.

## 7. Updates

1. Push to the private repository.
2. Let the host rebuild, or run the change from the dashboard.
3. Run `npm run migrate` if the release notes say so.
4. Check `/api/v1/health` and sign in.

Keep the previous release deployment available so you can roll back.
