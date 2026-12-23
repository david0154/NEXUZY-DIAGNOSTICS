const crypto = require('crypto');

class ValidationError extends Error {
  constructor(message, status = 400) {
    super(message);
    this.status = status;
  }
}

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const BANDS = ['ok', 'warning', 'critical', 'unknown'];
const PRODUCTS = ['pms', 'booking'];

// Keys that must never be accepted in telemetry. They point to guest,
// financial, credential or raw-request data.
const FORBIDDEN_KEY = /(guest|customer|reservation|booking_?ref|booking_?id|room_?number|room_?no|check_?in|check_?out|invoice|folio|payment|transaction|gst|card_?number|cvv|password|passwd|secret|token|cookie|jwt|authorization|session_?id|api_?key|request_?body|query_?param|phone|mobile|whatsapp|email|contact_?name|full_?name|passport|aadhaar|pan_?number)/i;
const STRICT_FORBIDDEN_KEY = /^(guest|customer|reservation|booking|invoice|folio|payment|phone|mobile|email|address|contact|name|body|request|query|headers|cookies?)$/i;

const ALLOWED_METADATA_KEY = /^[a-z][a-z0-9_.-]{0,60}$/i;

// Patterns for common secrets and identifiers found in text or stack traces.
const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const PHONE_RE = /(?<![A-Za-z0-9-])(?:\+?\d[\d\s().-]{7,}\d)/g;
const BEARER_RE = /(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+/gi;
const JWT_RE = /eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}/g;
const LONG_SECRET_RE = /\b(?:sk|pk|api|key|tok)[_-][A-Za-z0-9_-]{12,}\b/gi;
const WIN_USER_RE = /([A-Za-z]:\\Users\\)[^\\/\s]+/gi;
const NIX_HOME_RE = /(\/(?:home|Users)\/)[^/\s]+/g;

function redactText(value, maxLen = 4000) {
  if (value === null || value === undefined) return null;
  let text = String(value);
  text = text.replace(BEARER_RE, '$1 [redacted]');
  text = text.replace(JWT_RE, '[redacted-jwt]');
  text = text.replace(LONG_SECRET_RE, '[redacted-secret]');
  text = text.replace(EMAIL_RE, '[redacted-email]');
  text = text.replace(PHONE_RE, match => {
    const digits = match.replace(/\D/g, '');
    return digits.length >= 8 && digits.length <= 15 ? '[redacted-phone]' : match;
  });
  text = text.replace(WIN_USER_RE, '$1[user]');
  text = text.replace(NIX_HOME_RE, '$1[user]');
  if (text.length > maxLen) text = `${text.slice(0, maxLen)}…`;
  return text;
}

function sanitizeStackTrace(stack, maxLen = 12000) {
  if (!stack) return null;
  const lines = String(stack).split(/\r?\n/).slice(0, 60).map(line => {
    let clean = redactText(line, 400);
    // Keep only the useful part of file paths from app code.
    clean = clean.replace(/\(([^()]*?[\\/])?(app|server|src|public|scripts|components|controllers|services|modules)[\\/]([^():\s]+):(\d+):(\d+)\)/gi, '($2/$3:$4:$5)');
    return clean;
  });
  const text = lines.join('\n');
  return text.length > maxLen ? text.slice(0, maxLen) : text;
}

function normalizeFrame(line) {
  return String(line || '')
    .replace(/0x[0-9a-f]+/gi, '0xADDR')
    .replace(/(?:[A-Za-z]:[\\/]|\/)[^()\s]*[\\/](app|server|src|public|scripts|modules|routes|resources)[\\/]/gi, '$1/')
    .replace(/[A-Za-z]:\\Users\\[^\\/\s]+/gi, '[user]')
    .replace(/\/(?:home|Users)\/[^\/\s]+/g, '[user]')
    .replace(/:\d+:\d+/g, ':LINE:COL')
    .replace(/\(\d+\)/g, '(N)')
    .replace(/\s+/g, ' ')
    .trim();
}

function computeFingerprint(parts) {
  const stackLines = String(parts.stackTrace || '')
    .split(/\r?\n/)
    .map(s => s.trim())
    .filter(s => s && (/^\s*at\s/.test(s) || /\.(?:js|php|ts|tsx|jsx):\d+/.test(s)))
    .slice(0, 8)
    .map(normalizeFrame)
    .join('|');
  const base = [
    parts.product || '',
    String(parts.eventCode || parts.errorCode || '').toLowerCase(),
    String(parts.category || '').toLowerCase(),
    String(parts.module || '').toLowerCase(),
    String(parts.title || parts.errorTitle || '').toLowerCase().replace(/\d+/g, 'N').slice(0, 160),
    stackLines
  ].join('::');
  return crypto.createHash('sha256').update(base).digest('hex');
}

function assertNoForbiddenKeys(value, path = 'payload', depth = 0) {
  if (depth > 6) throw new ValidationError(`${path} is too deep`);
  if (Array.isArray(value)) {
    value.forEach((item, idx) => assertNoForbiddenKeys(item, `${path}[${idx}]`, depth + 1));
    return;
  }
  if (value && typeof value === 'object') {
    for (const [key, child] of Object.entries(value)) {
      if (STRICT_FORBIDDEN_KEY.test(key) && path !== 'payload' && path !== 'payload.metadata' && path !== 'payload.details' && path !== 'payload.evidence') {
        throw new ValidationError(`Field "${key}" is not allowed in diagnostics data.`);
      }
      if (FORBIDDEN_KEY.test(key) && !['errorTitle', 'title', 'name', 'runtimeVersion', 'appVersion', 'product', 'hotelName', 'domain', 'installationName'].includes(key)) {
        throw new ValidationError(`Field "${key}" looks like guest, financial or secret data. It was rejected.`);
      }
      assertNoForbiddenKeys(child, `${path}.${key}`, depth + 1);
    }
  }
}

function str(value, max, field, required = false) {
  if (value === null || value === undefined || value === '') {
    if (required) throw new ValidationError(`${field} is required.`);
    return null;
  }
  if (typeof value !== 'string' && typeof value !== 'number') throw new ValidationError(`${field} must be text.`);
  const text = redactText(value, max);
  if (required && !text) throw new ValidationError(`${field} is required.`);
  return text;
}

function severity(value, fallback = 'medium') {
  const s = String(value || fallback).toLowerCase();
  return SEVERITIES.includes(s) ? s : fallback;
}

function band(value, field) {
  if (value === undefined || value === null) return 'unknown';
  const s = String(value).toLowerCase();
  if (!BANDS.includes(s)) throw new ValidationError(`${field} must be one of ${BANDS.join(', ')}.`);
  return s;
}

function bool(value) {
  if (value === true || value === 1 || value === 'true' || value === '1') return 1;
  if (value === false || value === 0 || value === 'false' || value === '0') return 0;
  return null;
}

function isoDate(value, fallbackNow = true) {
  if (!value) return fallbackNow ? new Date().toISOString() : null;
  const t = Date.parse(String(value));
  if (Number.isNaN(t)) return fallbackNow ? new Date().toISOString() : null;
  // Do not accept dates far in the future.
  const max = Date.now() + 24 * 60 * 60 * 1000;
  return new Date(Math.min(t, max)).toISOString();
}

function positiveInt(value, fallback = 1, max = 1000000) {
  const n = Number(value);
  if (!Number.isFinite(n) || n < 1) return fallback;
  return Math.min(Math.floor(n), max);
}

function sanitizeMetadata(value, field = 'metadata') {
  if (value === undefined || value === null) return {};
  if (typeof value !== 'object' || Array.isArray(value)) throw new ValidationError(`${field} must be an object.`);
  assertNoForbiddenKeys(value, field);
  const out = {};
  const entries = Object.entries(value).slice(0, 40);
  for (const [key, raw] of entries) {
    if (!ALLOWED_METADATA_KEY.test(key) || FORBIDDEN_KEY.test(key)) {
      throw new ValidationError(`Metadata key "${key}" is not allowed.`);
    }
    if (raw === null || ['string', 'number', 'boolean'].includes(typeof raw)) {
      out[key] = typeof raw === 'string' ? redactText(raw, 500) : raw;
    } else if (Array.isArray(raw)) {
      out[key] = raw.slice(0, 20).map(item => (typeof item === 'object' ? '[object]' : typeof item === 'string' ? redactText(item, 200) : item));
    } else {
      throw new ValidationError(`Metadata value for "${key}" must be a simple value.`);
    }
  }
  return out;
}

function rejectUnknownKeys(object, allowed, label = 'payload') {
  if (!object || typeof object !== 'object' || Array.isArray(object)) throw new ValidationError(`${label} must be an object.`);
  for (const key of Object.keys(object)) {
    if (!allowed.includes(key)) throw new ValidationError(`Unknown field "${key}" in ${label}.`);
    if (FORBIDDEN_KEY.test(key) && !['errorTitle', 'title', 'name', 'runtimeVersion', 'appVersion', 'product', 'hotelName', 'hotelEmail', 'hotelPhone', 'ownerName', 'hotelCity', 'hotelCountry', 'domain', 'installationName', 'enrollmentToken'].includes(key)) {
      throw new ValidationError(`Field "${key}" is not allowed.`);
    }
  }
}

function sanitizeEvent(raw) {
  const allowed = ['eventType', 'category', 'severity', 'errorCode', 'eventCode', 'title', 'message', 'module', 'stackTrace', 'fingerprint', 'appVersion', 'runtimeVersion', 'os', 'arch', 'occurredAt', 'count', 'metadata', 'idempotencyKey'];
  rejectUnknownKeys(raw, allowed, 'event');
  return {
    eventType: str(raw.eventType, 80, 'eventType'),
    category: str(raw.category || raw.eventType || 'application', 80, 'category'),
    severity: severity(raw.severity),
    errorCode: str(raw.errorCode || raw.eventCode, 80, 'errorCode'),
    title: str(raw.title, 300, 'title', true),
    message: str(raw.message, 4000, 'message'),
    module: str(raw.module, 120, 'module'),
    stackTrace: sanitizeStackTrace(raw.stackTrace),
    fingerprint: /^[a-f0-9]{32,64}$/i.test(String(raw.fingerprint || '')) ? String(raw.fingerprint).toLowerCase() : null,
    appVersion: str(raw.appVersion, 40, 'appVersion'),
    runtimeVersion: str(raw.runtimeVersion, 60, 'runtimeVersion'),
    os: str(raw.os, 80, 'os'),
    arch: str(raw.arch, 40, 'arch'),
    occurredAt: isoDate(raw.occurredAt),
    count: positiveInt(raw.count, 1),
    metadata: sanitizeMetadata(raw.metadata),
    idempotencyKey: str(raw.idempotencyKey, 120, 'idempotencyKey')
  };
}

function sanitizeCrash(raw) {
  const allowed = ['errorTitle', 'errorCode', 'message', 'module', 'stackTrace', 'fingerprint', 'appVersion', 'runtimeVersion', 'os', 'arch', 'occurredAt', 'count', 'metadata', 'idempotencyKey', 'severity'];
  rejectUnknownKeys(raw, allowed, 'crash');
  const item = {
    errorTitle: str(raw.errorTitle || raw.message || 'Application crash', 300, 'errorTitle', true),
    errorCode: str(raw.errorCode, 80, 'errorCode'),
    message: str(raw.message, 4000, 'message'),
    module: str(raw.module, 120, 'module'),
    stackTrace: sanitizeStackTrace(raw.stackTrace),
    fingerprint: /^[a-f0-9]{32,64}$/i.test(String(raw.fingerprint || '')) ? String(raw.fingerprint).toLowerCase() : null,
    appVersion: str(raw.appVersion, 40, 'appVersion'),
    runtimeVersion: str(raw.runtimeVersion, 60, 'runtimeVersion'),
    os: str(raw.os, 80, 'os'),
    arch: str(raw.arch, 40, 'arch'),
    occurredAt: isoDate(raw.occurredAt),
    count: positiveInt(raw.count, 1),
    severity: severity(raw.severity, 'high'),
    metadata: sanitizeMetadata(raw.metadata),
    idempotencyKey: str(raw.idempotencyKey, 120, 'idempotencyKey')
  };
  if (!item.fingerprint) {
    item.fingerprint = computeFingerprint({
      product: '', errorCode: item.errorCode, category: 'crash', module: item.module,
      errorTitle: item.errorTitle, stackTrace: item.stackTrace
    });
  }
  return item;
}

function sanitizeSecurityEvent(raw) {
  const allowed = ['category', 'severity', 'title', 'detail', 'occurredAt', 'count', 'metadata', 'idempotencyKey'];
  rejectUnknownKeys(raw, allowed, 'security event');
  return {
    category: str(raw.category || 'security', 80, 'category'),
    severity: severity(raw.severity),
    title: str(raw.title, 300, 'title', true),
    detail: str(raw.detail, 3000, 'detail'),
    occurredAt: isoDate(raw.occurredAt),
    count: positiveInt(raw.count, 1),
    metadata: sanitizeMetadata(raw.metadata),
    idempotencyKey: str(raw.idempotencyKey, 120, 'idempotencyKey')
  };
}

function sanitizeHealth(raw) {
  const allowed = ['appVersion', 'runtimeVersion', 'os', 'arch', 'capturedAt', 'runtimeOk', 'databaseOk', 'diskFreeBand', 'memoryBand', 'cpuBand', 'details'];
  rejectUnknownKeys(raw, allowed, 'health snapshot');
  return {
    appVersion: str(raw.appVersion, 40, 'appVersion'),
    runtimeVersion: str(raw.runtimeVersion, 60, 'runtimeVersion'),
    os: str(raw.os, 80, 'os'),
    arch: str(raw.arch, 40, 'arch'),
    capturedAt: isoDate(raw.capturedAt),
    runtimeOk: raw.runtimeOk === false ? 0 : 1,
    databaseOk: raw.databaseOk === false ? 0 : 1,
    diskFreeBand: band(raw.diskFreeBand, 'diskFreeBand'),
    memoryBand: band(raw.memoryBand, 'memoryBand'),
    cpuBand: band(raw.cpuBand, 'cpuBand'),
    details: sanitizeMetadata(raw.details, 'details')
  };
}

const FINDING_TYPES = ['malware', 'dependency', 'secret', 'config', 'website', 'vulnerability'];

function sanitizeFinding(raw) {
  const allowed = ['findingType', 'engine', 'title', 'description', 'severity', 'confidence', 'filePath', 'fileHash', 'ruleId', 'packageName', 'installedVersion', 'fixedVersion', 'cve', 'remediation', 'evidence', 'repository', 'branch', 'commitId', 'file', 'line', 'osvId', 'exploitability', 'status'];
  rejectUnknownKeys(raw, allowed, 'finding');
  const findingType = String(raw.findingType || '').toLowerCase();
  if (!FINDING_TYPES.includes(findingType)) throw new ValidationError(`findingType must be one of ${FINDING_TYPES.join(', ')}.`);
  const fileHash = raw.fileHash ? String(raw.fileHash).toLowerCase() : null;
  if (fileHash && !/^[a-f0-9]{32,128}$/.test(fileHash)) throw new ValidationError('fileHash must be a hex hash.');
  const item = {
    findingType,
    engine: str(raw.engine, 60, 'engine'),
    title: str(raw.title, 300, 'title', true),
    description: str(raw.description, 4000, 'description'),
    severity: severity(raw.severity, 'medium'),
    confidence: ['low', 'medium', 'high', 'confirmed'].includes(String(raw.confidence || '').toLowerCase()) ? String(raw.confidence).toLowerCase() : 'medium',
    filePath: str(raw.filePath, 500, 'filePath'),
    fileHash,
    ruleId: str(raw.ruleId, 120, 'ruleId'),
    packageName: str(raw.packageName, 200, 'packageName'),
    installedVersion: str(raw.installedVersion, 80, 'installedVersion'),
    fixedVersion: str(raw.fixedVersion, 80, 'fixedVersion'),
    cve: str(raw.cve, 80, 'cve'),
    remediation: str(raw.remediation, 1000, 'remediation'),
    evidence: sanitizeMetadata(raw.evidence, 'evidence'),
    repository: str(raw.repository, 200, 'repository'),
    branch: str(raw.branch, 120, 'branch'),
    commitId: str(raw.commitId, 80, 'commitId'),
    file: str(raw.file, 300, 'file'),
    line: raw.line === undefined || raw.line === null ? null : positiveInt(raw.line, 1, 10000000),
    osvId: str(raw.osvId, 80, 'osvId'),
    exploitability: str(raw.exploitability, 300, 'exploitability'),
    status: ['new', 'investigating', 'confirmed', 'resolved', 'false_positive', 'accepted_risk'].includes(String(raw.status || '').toLowerCase()) ? String(raw.status).toLowerCase() : 'new'
  };
  item.fingerprint = computeFingerprint({
    product: findingType, eventCode: item.ruleId || item.cve || item.packageName || '',
    category: item.engine || '', module: item.fileHash || item.filePath || '',
    title: item.title
  });
  return item;
}

module.exports = {
  ValidationError, SEVERITIES, BANDS, PRODUCTS, FINDING_TYPES,
  redactText, sanitizeStackTrace, computeFingerprint, sanitizeMetadata,
  assertNoForbiddenKeys, rejectUnknownKeys,
  sanitizeEvent, sanitizeCrash, sanitizeSecurityEvent, sanitizeHealth, sanitizeFinding,
  str, severity, bool, isoDate, positiveInt
};
