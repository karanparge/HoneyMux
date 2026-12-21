import crypto from 'node:crypto';
import type { EventFeatures, NormalizedEvent, QuarantinedRecord } from '../types/deception.ts';
import { pseudonymizeIp } from '../server/crypto.ts';

export { pseudonymizeIp };

const EXPLOIT_RULES: Array<{ name: string; regex: RegExp }> = [
  { name: 'sqli', regex: /(\bunion\s+select\b|\bor\s+'1'='1'|drop\s+table|--\s*$)/i },
  { name: 'nosql_injection', regex: /(\$ne|\$gt|\$where|\$regex)(?=$|[^a-z0-9_])/i },
  { name: 'xxe', regex: /(<!doctype\b|<!entity\b|system\s+["']file:\/\/)/i },
  { name: 'ssrf', regex: /(\blocalhost\b|\b127\.0\.0\.1\b|\b169\.254\.169\.254\b|file:\/\/|gopher:\/\/)/i },
  { name: 'path_traversal', regex: /(\.\.\/|\.\.\\|\/etc\/passwd|win\.ini|\.env\b)/i },
  { name: 'xss', regex: /(<script\b|javascript:|onerror\s*=|onload\s*=)/i },
  { name: 'cmd_injection', regex: /(;\s*(cat|id|whoami|wget|curl)\b|\|\s*(sh|bash)\b)/i },
  { name: 'open_redirect', regex: /((?:redirect|redirect_uri|next|return|return_to|goto|url)\s*=\s*(?:https?:\/\/|\/\/|https?%3a%2f%2f))/i },
  { name: 'api_abuse', regex: /(["']?(?:is_?admin|isadmin|role)["']?\s*[:=]\s*["']?(?:true|admin|superadmin|root)|limit\s*=\s*(?:[5-9]\d{2,}|\d{4,})|\/api\/v\d+\/(?:internal|debug|export-all|admin))/i },
];

export function detectExploitIndicator(text: string): { matched: boolean; type: string } {
  for (const rule of EXPLOIT_RULES) {
    if (rule.regex.test(text || '')) {
      return { matched: true, type: rule.name };
    }
  }
  return { matched: false, type: 'none' };
}

export function detectRequestAnomalies(opts: {
  method?: string;
  originMismatch?: boolean;
  csrfValid?: boolean;
  requestsInLastMinute?: number;
  dosThresholdPerMinute?: number;
}): { matched: boolean; type: string } {
  const method = (opts.method || 'GET').toUpperCase();
  const isStateChanging = method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE';
  if (isStateChanging && (opts.originMismatch === true || opts.csrfValid === false)) {
    return { matched: true, type: 'csrf_probe' };
  }
  const threshold = opts.dosThresholdPerMinute ?? 15;
  if ((opts.requestsInLastMinute ?? 0) >= threshold) {
    return { matched: true, type: 'dos_http_flood' };
  }
  return { matched: false, type: 'none' };
}

export function normalizePathCategory(rawPath: string): string {
  const clean = (rawPath || '/').split('?')[0].toLowerCase();
  if (clean.includes('login') || clean.includes('auth') || clean.includes('wp-admin')) return 'login';
  if (clean.includes('admin') || clean.includes('phpmyadmin')) return 'admin';
  if (clean.includes('.env') || clean.includes('config') || clean.includes('backup')) return 'secrets_canary';
  if (clean.includes('health') || clean.includes('status')) return 'health';
  if (clean.includes('user')) return 'users_api';
  if (clean.includes('file') || clean.includes('download')) return 'files_api';
  if (clean.includes('ssh')) return 'ssh_session';
  return 'general';
}

export function classifyCommandFamily(cmd: string): string {
  const lower = (cmd || '').toLowerCase();
  if (!lower) return 'none';
  if (/(whoami|\bid\b|uname|netstat|ps\b|ss\b|ip\s+addr|ifconfig)/.test(lower)) {
    return 'host_discovery';
  }
  if (/(wget|curl|chmod|sudo|su\b|passwd|chown)/.test(lower)) {
    return 'priv_esc_or_download';
  }
  if (/(cat\s+\/etc|ls\s+|find\s+|grep\s+)/.test(lower)) {
    return 'credential_or_file_enum';
  }
  return 'general_shell';
}

export function parseStrictUtcTimestamp(value: unknown): string | null {
  if (typeof value !== 'string' || !value.trim()) return null;
  const parsed = Date.parse(value);
  if (Number.isNaN(parsed)) return null;
  if (!/(Z|[+-]\d{2}:?\d{2})$/i.test(value.trim()) && !value.includes('T')) {
    return null;
  }
  return new Date(parsed).toISOString();
}

export function normalizeRawLogObject(
  raw: Record<string, unknown>,
  sourceType: 'vuln_api' | 'cowrie' | 'opencanary' | 'auto' = 'auto',
): { ok: true; event: NormalizedEvent } | { ok: false; reason: string } {
  const rawTimestamp = raw.timestamp ?? raw.event_time;
  const validTs = parseStrictUtcTimestamp(rawTimestamp);
  if (!validTs) {
    return {
      ok: false,
      reason: `Invalid or missing timezone-aware timestamp: ${String(rawTimestamp ?? 'undefined')}`,
    };
  }

  let resolvedType = sourceType;
  if (resolvedType === 'auto') {
    if (typeof raw.eventid === 'string' && raw.eventid.startsWith('cowrie.')) {
      resolvedType = 'cowrie';
    } else if (raw.logtype !== undefined || raw.dst_port !== undefined) {
      resolvedType = 'opencanary';
    } else {
      resolvedType = 'vuln_api';
    }
  }

  const eventId =
    typeof raw.event_id === 'string' && raw.event_id.trim()
      ? raw.event_id.trim().slice(0, 128)
      : crypto.randomUUID();
  const ingestionTime = new Date().toISOString();

  if (resolvedType === 'cowrie') {
    const srcIp = String(raw.src_ip ?? raw.source_ip ?? '127.0.0.1');
    const eventid = String(raw.eventid ?? 'cowrie.session.connect').slice(0, 100);
    let authOutcome: EventFeatures['auth_outcome'] = 'none';
    if (eventid.includes('login.failed')) authOutcome = 'failed';
    else if (eventid.includes('login.success')) authOutcome = 'success';
    const cmdInput = typeof raw.input === 'string' ? raw.input : '';
    const cmdFamily = eventid.includes('command.input')
      ? classifyCommandFamily(cmdInput)
      : String(raw.command_family ?? 'none');
    return {
      ok: true,
      event: {
        schema_version: '1.1',
        event_id: eventId,
        event_time: validTs,
        ingestion_time: ingestionTime,
        source_pseudonym: pseudonymizeIp(srcIp),
        decoy_id: 'cowrie_ssh',
        target_service: 'ssh',
        event_type: eventid,
        features: {
          path: '/ssh',
          path_category: 'ssh_session',
          auth_outcome: authOutcome,
          exploit_indicator: false,
          exploit_type: 'none',
          command_family: cmdFamily,
          event_stage_hint:
            cmdFamily !== 'none'
              ? 'post_compromise'
              : authOutcome === 'failed'
                ? 'credential_probing'
                : 'neutral',
        },
      },
    };
  }

  if (resolvedType === 'opencanary') {
    const srcIp = String(raw.src_host ?? raw.src_ip ?? raw.source_ip ?? '127.0.0.1');
    const dstPort = Number(raw.dst_port ?? 0);
    const service =
      dstPort === 21 || dstPort === 2121
        ? 'ftp'
        : dstPort === 22 || dstPort === 2222
          ? 'ssh'
          : dstPort === 80 || dstPort === 8888
            ? 'http'
            : 'port_sweep';
    return {
      ok: true,
      event: {
        schema_version: '1.1',
        event_id: eventId,
        event_time: validTs,
        ingestion_time: ingestionTime,
        source_pseudonym: pseudonymizeIp(srcIp),
        decoy_id: 'opencanary_low',
        target_service: service,
        event_type: String(raw.event_type ?? `port_probe_${dstPort || 'sweep'}`).slice(0, 100),
        features: {
          path: `/port/${dstPort || 'sweep'}`,
          path_category: 'port_probe',
          auth_outcome: 'none',
          exploit_indicator: false,
          exploit_type: 'none',
          command_family: 'none',
          event_stage_hint: 'reconnaissance',
        },
      },
    };
  }

  const srcIp = String(raw.source_ip ?? raw.src_ip ?? '127.0.0.1');
  const rawPath = String(raw.path ?? '/').slice(0, 160);
  const extraPayload = String(raw.payload ?? raw.query ?? '').slice(0, 500);
  const exploitCheck =
    raw.exploit_indicator === true
      ? { matched: true, type: String(raw.exploit_type ?? 'pre_flagged').slice(0, 60) }
      : detectExploitIndicator(`${rawPath} ${extraPayload}`);
  const rawAuth = String(raw.auth_outcome ?? 'none');
  const authOutcome: EventFeatures['auth_outcome'] =
    rawAuth === 'failed' || rawAuth === 'success' ? rawAuth : 'none';

  return {
    ok: true,
    event: {
      schema_version: '1.1',
      event_id: eventId,
      event_time: validTs,
      ingestion_time: ingestionTime,
      source_pseudonym: pseudonymizeIp(srcIp),
      decoy_id: String(raw.decoy_id ?? 'vuln_web_api').slice(0, 64),
      target_service: String(raw.target_service ?? 'http_api').slice(0, 40),
      event_type: String(raw.event_type ?? 'http_request').slice(0, 100),
      features: {
        path: rawPath.split('?')[0].slice(0, 120),
        path_category: normalizePathCategory(rawPath),
        auth_outcome: authOutcome,
        exploit_indicator: exploitCheck.matched,
        exploit_type: exploitCheck.type,
        command_family: String(raw.command_family ?? 'none').slice(0, 60),
        event_stage_hint: exploitCheck.matched
          ? 'exploitation'
          : authOutcome === 'failed'
            ? 'credential_probing'
            : normalizePathCategory(rawPath) === 'health'
              ? 'benign'
              : 'neutral',
      },
    },
  };
}

export function ingestJsonlBatch(
  jsonlText: string,
  sourceType: 'vuln_api' | 'cowrie' | 'opencanary' | 'auto',
  existingEventIds: Set<string>,
): {
  accepted: NormalizedEvent[];
  quarantined: QuarantinedRecord[];
  duplicatesSkipped: number;
} {
  const accepted: NormalizedEvent[] = [];
  const quarantined: QuarantinedRecord[] = [];
  let duplicatesSkipped = 0;
  const lines = jsonlText.split(/\r?\n/).slice(0, 1000);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      quarantined.push({
        id: crypto.randomUUID(),
        quarantined_at: new Date().toISOString(),
        source_format: sourceType,
        reason: 'Malformed JSON syntax',
        raw_line: trimmed.slice(0, 300),
      });
      continue;
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      quarantined.push({
        id: crypto.randomUUID(),
        quarantined_at: new Date().toISOString(),
        source_format: sourceType,
        reason: 'JSON line is not an object record',
        raw_line: trimmed.slice(0, 300),
      });
      continue;
    }
    const normalized = normalizeRawLogObject(parsed as Record<string, unknown>, sourceType);
    if (!normalized.ok) {
      quarantined.push({
        id: crypto.randomUUID(),
        quarantined_at: new Date().toISOString(),
        source_format: sourceType,
        reason: normalized.reason,
        raw_line: trimmed.slice(0, 300),
      });
      continue;
    }
    if (existingEventIds.has(normalized.event.event_id)) {
      duplicatesSkipped += 1;
      continue;
    }
    existingEventIds.add(normalized.event.event_id);
    accepted.push(normalized.event);
  }
  return { accepted, quarantined, duplicatesSkipped };
}
