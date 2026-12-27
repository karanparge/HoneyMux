import type {
  IncidentDetailPayload,
  IncidentRuleSummary,
  IncidentSeverity,
} from '../../types/v2.ts';
import { redactText } from './redaction.ts';

export interface StoryInputEvent {
  eventId: string;
  eventTime: Date;
  eventType: string;
  targetService: string;
  decoyId: string;
  path: string;
  method: string;
  isBaitHit: boolean;
  baitName: string | null;
  suspicious: boolean;
  attackType: string | null;
  sessionId: string | null;
}

const ATTACK_TYPE_LABELS: Record<string, string> = {
  sqli: 'SQL injection probe',
  nosql_injection: 'NoSQL injection probe',
  xxe: 'XML external entity (XXE) probe',
  ssrf: 'Server-side request forgery (SSRF) probe',
  path_traversal: 'Path traversal attempt',
  xss: 'Cross-site scripting (XSS) probe',
  cmd_injection: 'Command injection probe',
  open_redirect: 'Open redirect probe',
  api_abuse: 'Suspicious API enumeration',
  csrf_probe: 'CSRF / cross-origin anomaly',
  dos_http_flood: 'Rapid HTTP flood burst',
  canary_env_probe: 'Fake environment file access',
  wp_admin_probe: 'Decoy WordPress admin probe',
  wp_login_failed: 'Decoy WordPress login attempt',
  api_users_canary_probe: 'Decoy users API probe',
  admin_canary_probe: 'Decoy admin console probe',
  bait_asset_interaction: 'Digital bait interaction',
  auth_failed: 'Failed authentication attempt',
  recon_scan: 'Reconnaissance path scan',
  port_scan: 'Service / port sweep',
  ssh_bruteforce: 'SSH brute-force sequence',
};

export function humanizeAttackType(code: string): string {
  return ATTACK_TYPE_LABELS[code] || code.replace(/_/g, ' ');
}

export function deriveIncidentSeverity(events: StoryInputEvent[]): IncidentSeverity {
  const types = new Set<string>();
  let baitHits = 0;
  for (const e of events) {
    types.add(e.eventType);
    if (e.attackType) types.add(e.attackType);
    if (e.isBaitHit) baitHits += 1;
  }

  const criticalSet = ['sqli', 'cmd_injection', 'ssrf', 'xxe', 'nosql_injection'];
  const highSet = [
    'path_traversal',
    'xss',
    'dos_http_flood',
    'wp_login_failed',
    'ssh_bruteforce',
    'canary_env_probe',
  ];

  if (
    Array.from(types).some((t) => criticalSet.includes(t)) ||
    (baitHits >= 2 && events.length >= 4)
  ) {
    return 'critical';
  }
  if (
    Array.from(types).some((t) => highSet.includes(t)) ||
    baitHits >= 1 ||
    events.length >= 5
  ) {
    return 'high';
  }
  if (events.length >= 2 || types.size >= 2) {
    return 'medium';
  }
  return 'low';
}

export function derivePrimaryStage(events: StoryInputEvent[]): string {
  const types = new Set<string>();
  for (const e of events) {
    types.add(e.eventType);
    if (e.attackType) types.add(e.attackType);
  }
  if (
    Array.from(types).some((t) =>
      ['sqli', 'cmd_injection', 'ssrf', 'xxe', 'nosql_injection', 'xss', 'path_traversal'].includes(t),
    )
  ) {
    return 'exploitation_attempt';
  }
  if (
    Array.from(types).some((t) =>
      ['wp_login_failed', 'auth_failed', 'ssh_bruteforce', 'admin_canary_probe'].includes(t),
    )
  ) {
    return 'credential_access';
  }
  if (
    Array.from(types).some((t) =>
      ['canary_env_probe', 'bait_asset_interaction', 'api_users_canary_probe'].includes(t),
    )
  ) {
    return 'discovery_and_deception';
  }
  if (types.has('dos_http_flood')) return 'service_disruption';
  return 'reconnaissance';
}

export function buildIncidentTitle(
  primaryStage: string,
  attackTypes: string[],
  baitNames: string[],
): string {
  if (baitNames.length > 0 && attackTypes.length >= 2) {
    return `${humanizeAttackType(attackTypes[0])} with decoy bait trigger`;
  }
  if (baitNames.length > 0) {
    return `Interaction with ${baitNames[0]} decoy`;
  }
  switch (primaryStage) {
    case 'exploitation_attempt':
      return attackTypes[0]
        ? `Repeated ${humanizeAttackType(attackTypes[0])} sequence`
        : 'Suspicious exploitation probe sequence';
    case 'credential_access':
      return 'Repeated credential & admin access attempts';
    case 'discovery_and_deception':
      return 'Sensitive resource discovery attempt';
    case 'service_disruption':
      return 'High-rate HTTP request burst detected';
    default:
      return attackTypes[0]
        ? `Possible ${humanizeAttackType(attackTypes[0])}`
        : 'Suspicious reconnaissance activity';
  }
}

export function buildDeterministicRuleSummary(params: {
  websiteName: string;
  sourcePseudonym: string;
  events: StoryInputEvent[];
  recommendedDecoy: string | null;
}): {
  title: string;
  shortDescription: string;
  severity: IncidentSeverity;
  primaryStage: string;
  attackTypes: string[];
  ruleSummary: IncidentRuleSummary;
} {
  const ordered = [...params.events].sort(
    (a, b) => a.eventTime.getTime() - b.eventTime.getTime(),
  );

  const attackTypeSet = new Set<string>();
  const pathSet = new Set<string>();
  const serviceSet = new Set<string>();
  const baitNameSet = new Set<string>();
  const evidenceEventIds: string[] = [];

  for (const ev of ordered) {
    if (ev.attackType && ev.attackType.trim().toLowerCase() !== 'none') {
      attackTypeSet.add(ev.attackType.trim());
    } else if (ev.suspicious && ev.eventType !== 'http_request' && ev.eventType.toLowerCase() !== 'none') {
      attackTypeSet.add(ev.eventType);
    }
    if (ev.path) pathSet.add(redactText(ev.path, 120));
    if (ev.targetService) serviceSet.add(ev.targetService);
    if (ev.isBaitHit && ev.baitName) baitNameSet.add(ev.baitName);
    evidenceEventIds.push(ev.eventId);
  }

  const attackTypes = Array.from(attackTypeSet);
  const attackPaths = Array.from(pathSet).slice(0, 8);
  const distinctServices = Array.from(serviceSet);
  const baitNames = Array.from(baitNameSet);
  const severity = deriveIncidentSeverity(ordered);
  const primaryStage = derivePrimaryStage(ordered);
  const title = buildIncidentTitle(primaryStage, attackTypes, baitNames);

  const firstTs = ordered[0]?.eventTime.toISOString() ?? new Date().toISOString();
  const lastTs = ordered[ordered.length - 1]?.eventTime.toISOString() ?? firstTs;
  const suspiciousCount = ordered.filter((e) => e.suspicious || e.isBaitHit).length;

  const observedFacts: string[] = [
    `${ordered.length} event${ordered.length === 1 ? '' : 's'} (${suspiciousCount} flagged suspicious) recorded for pseudonymized visitor ${params.sourcePseudonym} on ${params.websiteName}.`,
    `Observed window ran from ${firstTs.replace('T', ' ').slice(0, 19)} UTC to ${lastTs.replace('T', ' ').slice(0, 19)} UTC.`,
  ];

  if (attackPaths.length > 0) {
    observedFacts.push(`Targeted paths included ${attackPaths.slice(0, 4).join(', ')}.`);
  }
  if (attackTypes.length > 0) {
    observedFacts.push(
      `Rule detectors matched: ${attackTypes.slice(0, 5).map(humanizeAttackType).join(', ')}.`,
    );
  }
  if (baitNames.length > 0) {
    observedFacts.push(
      `Controlled digital bait asset${baitNames.length === 1 ? '' : 's'} triggered: ${baitNames.join(', ')}.`,
    );
  }
  if (ordered.length > 0) {
    observedFacts.push(
      `First linked record: ${ordered[0].eventId} (${ordered[0].method} ${redactText(ordered[0].path, 80)}).`,
    );
  }

  const inferredInterpretations: string[] = [];
  if (primaryStage === 'exploitation_attempt') {
    inferredInterpretations.push(
      'The sequence may indicate active probing for input-handling or server-side vulnerabilities rather than accidental browsing.',
    );
  } else if (primaryStage === 'credential_access') {
    inferredInterpretations.push(
      'Repeated authentication or admin-route requests may indicate automated password guessing or unauthorized panel discovery.',
    );
  } else if (primaryStage === 'discovery_and_deception') {
    inferredInterpretations.push(
      'Accessing synthetic config or canary routes is consistent with looking for exposed secrets or internal resources.',
    );
  } else if (primaryStage === 'service_disruption') {
    inferredInterpretations.push(
      'Bursting request volume may indicate automated scanning, scraping, or a load-testing/flooding script.',
    );
  } else {
    inferredInterpretations.push(
      'The observed path requests may reflect early-stage reconnaissance to map exposed endpoints.',
    );
  }

  if (baitNames.length > 0) {
    inferredInterpretations.push(
      'Because synthetic bait routes are not linked for legitimate workflows, touching them increases confidence that the visitor is exploring off-path resources.',
    );
  }

  const unknownMissing: string[] = [
    'Real-world identity, device ownership, and operator intent are not collected and cannot be confirmed.',
    'Client-side browser rendering state and unrecorded intermediate clicks are unavailable unless snapshot capture was enabled.',
    'Downstream effects outside HoneyMux-instrumented endpoints are not visible.',
  ];
  if (ordered.every((e) => e.isBaitHit)) {
    unknownMissing.push(
      'No prior normal navigation events were recorded for this visitor before the bait interaction.',
    );
  }

  const narrativeParts = [
    `A pseudonymized visitor (${params.sourcePseudonym}) generated ${ordered.length} recorded event${ordered.length === 1 ? '' : 's'} on ${params.websiteName}.`,
  ];
  if (attackTypes.length > 0) {
    narrativeParts.push(
      `The sequence matched ${attackTypes.slice(0, 3).map(humanizeAttackType).join(', ')}.`,
    );
  }
  if (baitNames.length > 0) {
    narrativeParts.push(
      `Crucially, the activity triggered controlled deception bait (${baitNames.join(', ')}).`,
    );
  }
  narrativeParts.push(
    `Based on rules alone, this pattern is classified as ${severity} priority under ${primaryStage.replace(/_/g, ' ')}.`,
  );

  const assessment =
    severity === 'critical' || severity === 'high'
      ? `Flagged as ${severity} because observed signatures (${attackTypes.slice(0, 4).map(humanizeAttackType).join(', ') || 'suspicious probes'})${baitNames.length > 0 ? ` combined with ${baitNames.length} synthetic bait hit(s)` : ''} exceed normal browsing behavior.`
      : `Flagged as ${severity} based on limited suspicious indicators (${attackTypes.slice(0, 3).map(humanizeAttackType).join(', ') || 'off-path requests'}).`;

  const recommendations: string[] = [
    'Open Attack Replay to step through the chronological event timeline and inspect redacted request metadata.',
    `Verify that decoy routing (${params.recommendedDecoy || 'opencanary_low'}) remained isolated under Consistency & Health.`,
  ];
  if (baitNames.length > 0) {
    recommendations.push(
      `Inspect Bait Studio history for ${baitNames[0]} to check whether other sessions touched the same synthetic resource.`,
    );
  }
  if (primaryStage === 'exploitation_attempt') {
    recommendations.push(
      'Confirm that input validation and parameterized queries protect the real corresponding routes on the monitored website.',
    );
  } else if (primaryStage === 'credential_access') {
    recommendations.push(
      'Review rate limits and lockout policies on authentication endpoints for the monitored website.',
    );
  }
  recommendations.push(
    'Record analyst findings in Investigation Notes and update status to Investigating, Resolved, or Dismissed.',
  );

  const shortDescription =
    baitNames.length > 0
      ? `${ordered.length} events · ${baitNames.length} bait hit${baitNames.length === 1 ? '' : 's'} · ${attackTypes[0] ? humanizeAttackType(attackTypes[0]) : 'Decoy trigger'}`
      : `${ordered.length} events · ${attackTypes.slice(0, 2).map(humanizeAttackType).join(' + ') || 'Suspicious sequence'}`;

  return {
    title,
    shortDescription,
    severity,
    primaryStage,
    attackTypes,
    ruleSummary: {
      observed_facts: observedFacts,
      inferred_interpretations: inferredInterpretations,
      unknown_missing: unknownMissing,
      assessment,
      recommendations,
      narrative: narrativeParts.join(' '),
      evidence_event_ids: evidenceEventIds.slice(0, 40),
      attack_paths: attackPaths,
      distinct_services: distinctServices,
      bait_names: baitNames,
    },
  };
}

export function formatIncidentMarkdownReport(payload: IncidentDetailPayload): string {
  const { incident, events, bait_interactions, notes, explanation } = payload;
  const activeExp = explanation ?? {
    source: 'rules_fallback' as const,
    model_version: 'rules-engine-v2.0',
    narrative: incident.rule_summary.narrative,
    observed_facts: incident.rule_summary.observed_facts,
    inferred_interpretations: incident.rule_summary.inferred_interpretations,
    unknown_missing: incident.rule_summary.unknown_missing,
    assessment: incident.rule_summary.assessment,
    recommendations: incident.rule_summary.recommendations,
    evidence_event_ids: incident.rule_summary.evidence_event_ids,
    generated_at: incident.updated_at,
  };

  const lines: string[] = [
    `# HoneyMux 2.0 Incident Report — ${incident.id}`,
    '',
    `**Title:** ${incident.title}`,
    `**Website:** ${incident.website_name}`,
    `**Severity:** ${incident.severity.toUpperCase()}`,
    `**Status:** ${incident.status}`,
    `**Visitor Pseudonym:** ${incident.source_pseudonym}`,
    `**Sessions:** ${incident.session_ids.join(', ') || 'None'}`,
    `**First Seen:** ${incident.first_seen_at}`,
    `**Last Seen:** ${incident.last_seen_at}`,
    `**Event Count:** ${incident.event_count} | **Bait Hits:** ${incident.bait_interaction_count}`,
    `**Recommended Decoy:** ${incident.recommended_decoy || 'None'}`,
    '',
    '## Plain-Language Story',
    `> Source: ${activeExp.source === 'gemini_ai' ? `Gemini AI (${activeExp.model_version})` : `Rules Fallback (${activeExp.model_version})`}`,
    '',
    activeExp.narrative,
    '',
    '### Observed Facts',
    ...activeExp.observed_facts.map((f) => `- ${f}`),
    '',
    '### Inferred Interpretations',
    ...activeExp.inferred_interpretations.map((f) => `- ${f}`),
    '',
    '### Unknown / Not Collected',
    ...activeExp.unknown_missing.map((f) => `- ${f}`),
    '',
    '## Assessment',
    activeExp.assessment,
    '',
    '## Suggested Next Steps',
    ...activeExp.recommendations.map((r) => `- ${r}`),
    '',
    '## Chronological Evidence Timeline',
    '| Time (UTC) | Method | Path | Detector | Bait | Event ID |',
    '| --- | --- | --- | --- | --- | --- |',
    ...events.map(
      (ev) =>
        `| ${ev.event_time.replace('T', ' ').slice(0, 19)} | ${ev.method} | ${ev.path.replace(/\|/g, '/')} | ${ev.event_type} | ${ev.bait_name || '-'} | ${ev.event_id} |`,
    ),
    '',
  ];

  if (bait_interactions.length > 0) {
    lines.push('## Bait Interactions');
    for (const hit of bait_interactions) {
      lines.push(
        `- **${hit.bait_name}** (${hit.asset_type}) — ${hit.request_method} ${hit.request_path} at ${hit.triggered_at} [visitor: ${hit.source_pseudonym}]`,
      );
    }
    lines.push('');
  }

  if (notes.length > 0) {
    lines.push('## Investigation Notes');
    for (const n of notes) {
      lines.push(`- [${n.created_at}] **${n.author_email}** (${n.author_role}, ${n.note_type}): ${n.body}`);
    }
    lines.push('');
  }

  lines.push('---');
  lines.push('*Generated by HoneyMux 2.0. Sensitive credentials and tokens are redacted prior to export.*');
  return lines.join('\n');
}
