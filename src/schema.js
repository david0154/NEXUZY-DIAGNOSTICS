// Database schema. Timestamps are ISO-8601 TEXT, IDs are app-generated UUIDs.
// This keeps the same SQL valid on PostgreSQL and on the in-memory test engine.
const SCHEMA = `
CREATE TABLE IF NOT EXISTS admin_users (
  id TEXT PRIMARY KEY,
  full_name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active',
  totp_secret_enc TEXT,
  totp_enabled INTEGER NOT NULL DEFAULT 0,
  recovery_codes TEXT NOT NULL DEFAULT '[]',
  failed_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until TEXT,
  last_login_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS admin_sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  csrf_token TEXT NOT NULL,
  stage TEXT NOT NULL DEFAULT 'full',
  ip TEXT,
  user_agent TEXT,
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS login_history (
  id TEXT PRIMARY KEY,
  user_id TEXT,
  identifier TEXT,
  ip TEXT,
  user_agent TEXT,
  success INTEGER NOT NULL DEFAULT 0,
  reason TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hotels (
  id TEXT PRIMARY KEY,
  hotel_code TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  owner_name TEXT NOT NULL,
  owner_email TEXT NOT NULL,
  phone TEXT,
  city TEXT,
  country TEXT,
  status TEXT NOT NULL DEFAULT 'active',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hotel_contacts (
  id TEXT PRIMARY KEY,
  hotel_id TEXT NOT NULL,
  name TEXT NOT NULL,
  email TEXT,
  phone TEXT,
  role TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS installations (
  id TEXT PRIMARY KEY,
  hotel_id TEXT NOT NULL,
  product TEXT NOT NULL,
  name TEXT,
  environment TEXT,
  app_version TEXT,
  runtime_version TEXT,
  os TEXT,
  arch TEXT,
  domain TEXT,
  status TEXT NOT NULL DEFAULT 'active',
  credential_status TEXT NOT NULL DEFAULT 'active',
  last_heartbeat_at TEXT,
  last_ip_hash TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS installation_credentials (
  id TEXT PRIMARY KEY,
  installation_id TEXT NOT NULL,
  key_id TEXT NOT NULL UNIQUE,
  secret_enc TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active',
  created_at TEXT NOT NULL,
  rotated_at TEXT,
  revoked_at TEXT
);
CREATE TABLE IF NOT EXISTS enrollment_tokens (
  id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  hotel_id TEXT,
  product TEXT,
  note TEXT,
  created_by TEXT,
  expires_at TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS used_nonces (
  id TEXT PRIMARY KEY,
  installation_id TEXT NOT NULL,
  nonce TEXT NOT NULL,
  seen_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_nonces_unique ON used_nonces (installation_id, nonce);
CREATE TABLE IF NOT EXISTS diagnostic_events (
  id TEXT PRIMARY KEY,
  hotel_id TEXT NOT NULL,
  installation_id TEXT NOT NULL,
  product TEXT NOT NULL,
  app_version TEXT,
  category TEXT,
  severity TEXT NOT NULL,
  event_code TEXT,
  title TEXT NOT NULL,
  message TEXT,
  module TEXT,
  fingerprint TEXT,
  stack_trace TEXT,
  metadata TEXT NOT NULL DEFAULT '{}',
  occurrence_count INTEGER NOT NULL DEFAULT 1,
  first_seen_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'new',
  resolved_at TEXT,
  resolved_by TEXT,
  idempotency_key TEXT,
  created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_diag_idem ON diagnostic_events (installation_id, idempotency_key);
CREATE INDEX IF NOT EXISTS idx_diag_hotel ON diagnostic_events (hotel_id, created_at);
CREATE INDEX IF NOT EXISTS idx_diag_fp ON diagnostic_events (fingerprint);
CREATE TABLE IF NOT EXISTS crash_reports (
  id TEXT PRIMARY KEY,
  hotel_id TEXT NOT NULL,
  installation_id TEXT NOT NULL,
  product TEXT NOT NULL,
  app_version TEXT,
  runtime_version TEXT,
  os TEXT,
  module TEXT,
  error_title TEXT NOT NULL,
  error_code TEXT,
  fingerprint TEXT NOT NULL,
  stack_trace TEXT,
  metadata TEXT NOT NULL DEFAULT '{}',
  occurrence_count INTEGER NOT NULL DEFAULT 1,
  first_seen_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'new',
  resolved_at TEXT,
  resolved_by TEXT,
  idempotency_key TEXT,
  created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_crash_idem ON crash_reports (installation_id, idempotency_key);
CREATE TABLE IF NOT EXISTS telemetry_idempotency (
  installation_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (installation_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_crash_fp ON crash_reports (fingerprint);
CREATE TABLE IF NOT EXISTS security_events (
  id TEXT PRIMARY KEY,
  hotel_id TEXT NOT NULL,
  installation_id TEXT NOT NULL,
  product TEXT NOT NULL,
  category TEXT,
  severity TEXT NOT NULL,
  title TEXT NOT NULL,
  detail TEXT,
  metadata TEXT NOT NULL DEFAULT '{}',
  idempotency_key TEXT,
  created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_secevt_idem ON security_events (installation_id, idempotency_key);
CREATE TABLE IF NOT EXISTS health_snapshots (
  id TEXT PRIMARY KEY,
  hotel_id TEXT NOT NULL,
  installation_id TEXT NOT NULL,
  product TEXT NOT NULL,
  app_version TEXT,
  runtime_version TEXT,
  os TEXT,
  runtime_ok INTEGER,
  database_ok INTEGER,
  disk_band TEXT,
  memory_band TEXT,
  cpu_band TEXT,
  details TEXT NOT NULL DEFAULT '{}',
  captured_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_health_inst ON health_snapshots (installation_id, captured_at);
CREATE TABLE IF NOT EXISTS security_findings (
  id TEXT PRIMARY KEY,
  hotel_id TEXT NOT NULL,
  installation_id TEXT,
  product TEXT,
  finding_type TEXT NOT NULL,
  engine TEXT,
  title TEXT NOT NULL,
  description TEXT,
  severity TEXT NOT NULL,
  confidence TEXT,
  status TEXT NOT NULL DEFAULT 'new',
  fingerprint TEXT NOT NULL,
  file_path TEXT,
  file_hash TEXT,
  rule_id TEXT,
  package_name TEXT,
  installed_version TEXT,
  fixed_version TEXT,
  cve TEXT,
  remediation TEXT,
  evidence TEXT NOT NULL DEFAULT '{}',
  first_seen_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_find_fp ON security_findings (fingerprint);
CREATE INDEX IF NOT EXISTS idx_find_hotel ON security_findings (hotel_id);
CREATE TABLE IF NOT EXISTS dependency_findings (
  id TEXT PRIMARY KEY,
  hotel_id TEXT,
  installation_id TEXT,
  product TEXT,
  repository TEXT NOT NULL,
  branch TEXT,
  commit_id TEXT,
  file TEXT,
  line INTEGER,
  package_name TEXT,
  installed_version TEXT,
  fixed_version TEXT,
  osv_id TEXT,
  severity TEXT NOT NULL,
  exploitability TEXT,
  recommended_fix TEXT,
  status TEXT NOT NULL DEFAULT 'new',
  fingerprint TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_dep_fp ON dependency_findings (fingerprint);
CREATE TABLE IF NOT EXISTS ai_analysis (
  id TEXT PRIMARY KEY,
  subject_type TEXT NOT NULL,
  subject_id TEXT,
  hotel_id TEXT,
  model TEXT,
  result TEXT NOT NULL,
  evidence TEXT NOT NULL DEFAULT '[]',
  confidence TEXT,
  created_by TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS smtp_settings (
  id TEXT PRIMARY KEY,
  host TEXT,
  port INTEGER,
  username TEXT,
  password_enc TEXT,
  secure_mode TEXT,
  sender_name TEXT,
  sender_email TEXT,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS email_templates (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  subject TEXT NOT NULL,
  body TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS email_logs (
  id TEXT PRIMARY KEY,
  to_email TEXT,
  template TEXT,
  subject TEXT,
  status TEXT NOT NULL,
  error TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS notifications (
  id TEXT PRIMARY KEY,
  type TEXT NOT NULL,
  severity TEXT NOT NULL,
  title TEXT NOT NULL,
  body TEXT,
  hotel_id TEXT,
  installation_id TEXT,
  dedupe_key TEXT,
  status TEXT NOT NULL DEFAULT 'open',
  cooldown_until TEXT,
  created_at TEXT NOT NULL,
  read_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_notif_dedupe ON notifications (dedupe_key);
CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY,
  actor_id TEXT,
  actor_email TEXT,
  action TEXT NOT NULL,
  target_type TEXT,
  target_id TEXT,
  details TEXT NOT NULL DEFAULT '{}',
  ip TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS privacy_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scanner_runs (
  id TEXT PRIMARY KEY,
  scanner TEXT NOT NULL,
  target_type TEXT,
  target_id TEXT,
  status TEXT NOT NULL,
  summary TEXT NOT NULL DEFAULT '{}',
  error TEXT,
  started_at TEXT NOT NULL,
  finished_at TEXT
);
CREATE TABLE IF NOT EXISTS issue_tracking (
  id TEXT PRIMARY KEY,
  product TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  title TEXT,
  priority TEXT NOT NULL DEFAULT 'P3',
  status TEXT NOT NULL DEFAULT 'open',
  assignee TEXT,
  target_release TEXT,
  github_url TEXT,
  notes TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_issue_fp ON issue_tracking (product, fingerprint);
CREATE TABLE IF NOT EXISTS ai_usage (
  id TEXT PRIMARY KEY,
  model TEXT,
  prompt_tokens INTEGER NOT NULL DEFAULT 0,
  completion_tokens INTEGER NOT NULL DEFAULT 0,
  estimated_cost_usd REAL NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS releases (
  id TEXT PRIMARY KEY,
  product TEXT NOT NULL,
  version TEXT NOT NULL,
  release_date TEXT,
  commit_id TEXT,
  known_issues TEXT,
  notes TEXT,
  created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_release_ver ON releases (product, version);
`;
module.exports = { SCHEMA };
