const config = require('../config');
const db = require('../db');
const sec = require('../security');
const san = require('../sanitize');

const DEFAULT_CONFIG = () => ({
  enabled: Boolean(config.ai.apiKey),
  provider: 'OpenAI-compatible',
  baseUrl: config.ai.baseUrl,
  apiKey: config.ai.apiKey,
  model: config.ai.model,
  timeoutMs: config.ai.timeoutMs,
  monthlyLimitUsd: 10,
  costPer1kPrompt: 0.00015,
  costPer1kCompletion: 0.0006
});

async function getConfig() {
  const row = await db.one("SELECT value FROM privacy_settings WHERE key = 'ai_config'");
  let stored = {};
  if (row) {
    try { stored = JSON.parse(row.value); } catch (err) { stored = {}; }
  }
  const cfg = { ...DEFAULT_CONFIG(), ...stored };
  if (stored.apiKeyEnc) cfg.apiKey = sec.decrypt(stored.apiKeyEnc) || '';
  delete cfg.apiKeyEnc;
  return cfg;
}

async function saveConfig(input) {
  const merged = await getConfig();
  const next = {
    enabled: input.enabled === true || input.enabled === '1' || input.enabled === 'on' ? true : (input.enabled === undefined ? merged.enabled : false),
    provider: String(input.provider || merged.provider).slice(0, 80),
    baseUrl: String(input.baseUrl || merged.baseUrl).replace(/\/+$/, ''),
    model: String(input.model || merged.model).slice(0, 100),
    timeoutMs: Math.max(5000, Math.min(120000, Number(input.timeoutMs || merged.timeoutMs))),
    monthlyLimitUsd: Math.max(0, Number(input.monthlyLimitUsd ?? merged.monthlyLimitUsd)),
    costPer1kPrompt: Math.max(0, Number(input.costPer1kPrompt ?? merged.costPer1kPrompt)),
    costPer1kCompletion: Math.max(0, Number(input.costPer1kCompletion ?? merged.costPer1kCompletion)),
    apiKey: input.apiKey ? String(input.apiKey) : merged.apiKey
  };
  const toStore = { ...next, apiKeyEnc: sec.encrypt(next.apiKey) };
  delete toStore.apiKey;
  const nowIso = sec.now();
  const existing = await db.one("SELECT key FROM privacy_settings WHERE key = 'ai_config'");
  if (existing) {
    await db.query("UPDATE privacy_settings SET value = ?, updated_at = ? WHERE key = 'ai_config'", [JSON.stringify(toStore), nowIso]);
  } else {
    await db.query("INSERT INTO privacy_settings (key, value, updated_at) VALUES ('ai_config', ?, ?)", [JSON.stringify(toStore), nowIso]);
  }
}

function monthStart() {
  const d = new Date();
  return new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1)).toISOString();
}

async function usage() {
  const row = await db.one(
    'SELECT COALESCE(SUM(prompt_tokens),0) AS prompt_tokens, COALESCE(SUM(completion_tokens),0) AS completion_tokens, COALESCE(SUM(estimated_cost_usd),0) AS cost, COUNT(*) AS calls FROM ai_usage WHERE created_at >= ?',
    [monthStart()]
  );
  return {
    promptTokens: Number(row.prompt_tokens || 0),
    completionTokens: Number(row.completion_tokens || 0),
    estimatedCostUsd: Number(Number(row.cost || 0).toFixed(6)),
    calls: Number(row.calls || 0)
  };
}

async function buildEvidence(subjectType, subjectId) {
  // Only aggregated, sanitized technical facts go to the AI.
  if (subjectType === 'crash_group') {
    const group = await db.one('SELECT * FROM crash_reports WHERE fingerprint = ? ORDER BY last_seen_at DESC LIMIT 1', [subjectId]);
    if (!group) throw new Error('Crash group not found.');
    const stats = await db.one(
      `SELECT COUNT(DISTINCT hotel_id) AS hotels, COUNT(DISTINCT installation_id) AS installations,
              SUM(occurrence_count) AS occurrences, MIN(first_seen_at) AS first_seen, MAX(last_seen_at) AS last_seen
       FROM crash_reports WHERE fingerprint = ?`, [subjectId]);
    const products = await db.query('SELECT DISTINCT product FROM crash_reports WHERE fingerprint = ?', [subjectId]);
    const versions = await db.query('SELECT DISTINCT app_version FROM crash_reports WHERE fingerprint = ? AND app_version IS NOT NULL', [subjectId]);
    const systems = await db.query('SELECT DISTINCT os FROM crash_reports WHERE fingerprint = ? AND os IS NOT NULL', [subjectId]);
    return {
      subjectType, subjectId,
      facts: {
        errorTitle: san.redactText(group.error_title, 300),
        errorCode: group.error_code,
        module: group.module,
        sanitizedStackTrace: san.sanitizeStackTrace(group.stack_trace),
        product: products.map(p => p.product),
        affectedHotels: Number(stats.hotels || 0),
        affectedInstallations: Number(stats.installations || 0),
        totalOccurrences: Number(stats.occurrences || 0),
        firstSeen: stats.first_seen,
        lastSeen: stats.last_seen,
        appVersions: versions.map(v => v.app_version),
        operatingSystems: systems.map(o => o.os)
      }
    };
  }
  if (subjectType === 'diagnostic_event') {
    const ev = await db.one('SELECT * FROM diagnostic_events WHERE id = ?', [subjectId]);
    if (!ev) throw new Error('Diagnostic event not found.');
    return {
      subjectType, subjectId,
      facts: {
        title: san.redactText(ev.title, 300), category: ev.category, severity: ev.severity,
        module: ev.module, errorCode: ev.event_code, message: san.redactText(ev.message, 1500),
        sanitizedStackTrace: san.sanitizeStackTrace(ev.stack_trace),
        product: ev.product, occurrences: ev.occurrence_count, firstSeen: ev.first_seen_at, lastSeen: ev.last_seen_at
      }
    };
  }
  if (subjectType === 'security_finding') {
    const f = await db.one('SELECT * FROM security_findings WHERE id = ?', [subjectId]);
    if (!f) throw new Error('Finding not found.');
    return {
      subjectType, subjectId,
      facts: {
        title: san.redactText(f.title, 300), findingType: f.finding_type, engine: f.engine,
        severity: f.severity, ruleId: f.rule_id, packageName: f.package_name,
        installedVersion: f.installed_version, fixedVersion: f.fixed_version, cve: f.cve,
        description: san.redactText(f.description, 2000), remediation: san.redactText(f.remediation, 1000)
      }
    };
  }
  throw new Error('Unsupported subject type.');
}

async function analyse(subjectType, subjectId, actorId) {
  const cfg = await getConfig();
  if (!cfg.enabled || !cfg.apiKey || !cfg.baseUrl) throw new Error('AI is not configured or not enabled.');
  const used = await usage();
  if (cfg.monthlyLimitUsd > 0 && used.estimatedCostUsd >= cfg.monthlyLimitUsd) {
    throw new Error('Monthly AI usage limit is reached.');
  }
  const evidence = await buildEvidence(subjectType, subjectId);
  const systemPrompt = [
    'You are a technical diagnostics assistant for the Nexuzy PMS (Node.js/SQLite, Windows/macOS/Linux) and Nexuzy Booking (PHP/MySQL) products.',
    'Use ONLY the supplied sanitized technical facts. Never invent file paths, confirmed vulnerabilities or root causes.',
    'Clearly separate confirmed facts, likely causes and hypotheses. Give a confidence from 0 to 1.',
    'Return strict JSON with keys: likely_root_cause, explanation, affected_modules (array), affected_versions (array), increasing (true/false/unknown), compatibility_issues (array), code_areas_to_inspect (array), suggested_fix (string), regression_tests (array), priority (P0-P4), facts (array), hypotheses (array), confidence (number).',
    'Do not include guest data, personal data or secrets. You cannot run commands or change any system.'
  ].join(' ');
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), cfg.timeoutMs);
  let response;
  try {
    response = await fetch(`${cfg.baseUrl}/chat/completions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${cfg.apiKey}` },
      body: JSON.stringify({
        model: cfg.model,
        temperature: 0.1,
        messages: [
          { role: 'system', content: systemPrompt },
          { role: 'user', content: JSON.stringify(evidence) }
        ]
      }),
      signal: controller.signal
    });
  } finally {
    clearTimeout(timer);
  }
  if (!response.ok) {
    const text = await response.text().catch(() => '');
    throw new Error(`AI provider returned HTTP ${response.status}. ${san.redactText(text, 300)}`);
  }
  const data = await response.json();
  const content = data && data.choices && data.choices[0] && data.choices[0].message && data.choices[0].message.content;
  if (!content) throw new Error('AI provider returned an empty response.');
  let parsed = null;
  const text = String(content).trim();
  const jsonMatch = text.match(/\{[\s\S]*\}/);
  if (jsonMatch) {
    try { parsed = JSON.parse(jsonMatch[0]); } catch (err) { parsed = null; }
  }
  if (!parsed || typeof parsed !== 'object') {
    parsed = { explanation: text, likely_root_cause: null, confidence: null, facts: [], hypotheses: [] };
  }
  const result = {
    likely_root_cause: parsed.likely_root_cause || null,
    explanation: parsed.explanation || '',
    affected_modules: Array.isArray(parsed.affected_modules) ? parsed.affected_modules.slice(0, 20) : [],
    affected_versions: Array.isArray(parsed.affected_versions) ? parsed.affected_versions.slice(0, 20) : [],
    increasing: parsed.increasing ?? 'unknown',
    compatibility_issues: Array.isArray(parsed.compatibility_issues) ? parsed.compatibility_issues.slice(0, 20) : [],
    code_areas_to_inspect: Array.isArray(parsed.code_areas_to_inspect) ? parsed.code_areas_to_inspect.slice(0, 20) : [],
    suggested_fix: parsed.suggested_fix || null,
    regression_tests: Array.isArray(parsed.regression_tests) ? parsed.regression_tests.slice(0, 20) : [],
    priority: ['P0', 'P1', 'P2', 'P3', 'P4'].includes(parsed.priority) ? parsed.priority : null,
    facts: Array.isArray(parsed.facts) ? parsed.facts.slice(0, 30) : [],
    hypotheses: Array.isArray(parsed.hypotheses) ? parsed.hypotheses.slice(0, 30) : [],
    confidence: typeof parsed.confidence === 'number' && parsed.confidence >= 0 && parsed.confidence <= 1 ? parsed.confidence : null
  };
  const promptTokens = Number(data.usage && data.usage.prompt_tokens) || 0;
  const completionTokens = Number(data.usage && data.usage.completion_tokens) || 0;
  const cost = (promptTokens / 1000) * cfg.costPer1kPrompt + (completionTokens / 1000) * cfg.costPer1kCompletion;
  const nowIso = sec.now();
  await db.query('INSERT INTO ai_usage (id, model, prompt_tokens, completion_tokens, estimated_cost_usd, created_at) VALUES (?, ?, ?, ?, ?, ?)',
    [sec.uuid(), cfg.model, promptTokens, completionTokens, cost, nowIso]);
  const id = sec.uuid();
  await db.query(
    `INSERT INTO ai_analysis (id, subject_type, subject_id, hotel_id, model, result, evidence, confidence, created_by, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [id, subjectType, subjectId, null, cfg.model, JSON.stringify(result),
      JSON.stringify(evidence.facts), result.confidence === null ? null : String(result.confidence), actorId || null, nowIso]
  );
  return { id, result, evidence: evidence.facts, usage: { promptTokens, completionTokens, estimatedCostUsd: cost } };
}

module.exports = { getConfig, saveConfig, usage, analyse, buildEvidence };
