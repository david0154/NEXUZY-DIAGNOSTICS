# Deployment (https://central.example.com)

The public URL of the central service is `https://central.example.com`.

The current production host is Vercel with Supabase PostgreSQL. Voroa with a
managed PostgreSQL database is also supported. The steps below apply to both;
for Vercel, use the environment variables in the project settings, set
`APP_KEY` (required because Vercel has no writable data folder), and use
Node.js 20 or newer. Vercel's Supabase integration provides `NX_POSTGRES_URL`;
the app uses it when `DATABASE_URL` is empty. Keep this code in a separate private repository. Never
commit `.env`, keys, setup tokens or installation credentials.

See also `docs/CENTRAL_DIAGNOSTICS.md` in the main repository for the steps
that connect Nexuzy PMS and Nexuzy Booking.

## 1. Build and run

- Build: `npm ci --omit=dev`
- Start: `npm start`
- Health check path: `/api/v1/health` (returns `{"ok":true,"database":"ok"}`)
- Migrations: `npm run migrate` (safe to run again; the server also runs
  schema setup on start)
- Node version: 20 or newer (required by nodemailer 11)

The repository contains a `Dockerfile` if the host runs containers.

## 2. Environment variables

Set these in the web service settings:

- `NODE_ENV=production`
- `PORT` (use the port the host provides)
- `BASE_URL=https://central.example.com`
- `DATABASE_URL` (from the managed PostgreSQL service; copy as given)
- `APP_KEY` (recommended: 32+ random characters; keep a backup in a password
  manager). If it is empty, the server generates one and saves it to
  `data/app-key`
- `DIAGNOSTICS_SETUP_TOKEN` (one-time random token, 32+ characters)
- `COOKIE_SECURE=1`
- `AUTO_ENROLL` (optional; default `1` = every PMS and Booking installation
  enrolls without a token. Set `0` to require enrollment tokens)
- Optional: `AI_BASE_URL`, `AI_API_KEY`, `AI_MODEL`
- Optional: `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM`, `SMTP_SECURE`

If the deploy log shows `Missing required environment variables: DATABASE_URL`,
the service has no managed PostgreSQL connection string yet. Add the
variables from section 2 in the host panel, then deploy again.

The app runs on Node 20 or newer. `nodemailer` is version 11 with the security
fixes for the published advisories.

Voroa installs dependencies from `package.json` before it runs the build
command. To avoid a double install, leave the build command empty or use
`npm ci --omit=dev` as documented.

## 3. Custom domain

Add `central.example.com` as the custom domain of the web service and create the
DNS record that the host shows. Wait for HTTPS to become active. The server
redirects HTTP to HTTPS when `BASE_URL` starts with `https://`.

The DNS record may already exist (Cloudflare shows a `503` page with the text
`no available server`). That page means the domain exists but no web service
is connected to it yet. Attach the domain to the running web service in the
host panel.

## 4. First administrator

1. Open `https://central.example.com/setup`.
2. Enter `DIAGNOSTICS_SETUP_TOKEN`.
3. Create the super administrator account. The password is stored as a hash.
4. Enroll two-factor authentication with an authenticator app. Save the
   recovery codes now; they are shown once.
5. Confirm that `/setup` now returns "gone" (HTTP 410).
6. Remove `DIAGNOSTICS_SETUP_TOKEN` from the service settings, or set it to a
   new random value, and restart the service.

There are no default accounts and no embedded credentials.

## 5. Connect installations

PMS and Booking installations enroll automatically. No token is needed: the
server creates an `AUTO-XXXXXX` hotel record for each new installation and
returns its own credential, which the app stores locally.

Optional: to attach an installation to a hotel record that you created (for
example `NEX-10001`), set `NEXUZY_DIAGNOSTICS_HOTEL_CODE=NEX-10001` in the app
environment. You can also create a one-time enrollment token in the dashboard;
the installation then uses it through `NEXUZY_DIAGNOSTICS_ENROLLMENT_TOKEN`.

Set `AUTO_ENROLL=0` on the server to turn automatic enrollment off.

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
