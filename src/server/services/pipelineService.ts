import crypto from 'node:crypto';
import { desc, eq, sql } from 'drizzle-orm';
import { db } from '../../db/index.ts';
import {
  consistencyChecks,
  contextHistory,
  decoyInteractions,
  events,
  mlModels,
  policyConfigs,
  securityAlerts,
  selfAuditRuns,
  websites,
} from '../../db/schema.ts';
import type {
  ContextSnapshot,
  DecisionRecord,
  DecoyInteraction,
  MLTrainingBundle,
  MonitoredWebsite,
  NormalizedEvent,
  PolicyConfig,
  SecurityAlert,
  SelfAuditCheck,
  SelfAuditReport,
  SessionRecord,
} from '../../types/deception.ts';
import { createDefaultContext } from '../../engine/contextRegistry.ts';
import { buildSessions } from '../../engine/sessionManager.ts';
import { profileBehaviour } from '../../engine/behaviourProfiler.ts';
import { selectHoneypot, POLICY_VERSION } from '../../engine/selectionPolicy.ts';
import {
  getTrainedModelBundle,
  setTrainedModelBundle,
  trainAllModels,
} from '../../engine/mlModel.ts';
import { generateSyntheticEvents } from '../../engine/syntheticGenerator.ts';
import {
  evaluateDecoyConsistency,
  type DecoyConsistencyReport,
} from '../../engine/consistencyEngine.ts';
import {
  detectExploitIndicator,
  detectRequestAnomalies,
  normalizePathCategory,
} from '../../engine/eventCollector.ts';
import {
  generateIntegrationKey,
  isPseudonymSaltPersistent,
  pseudonymizeIp,
} from '../crypto.ts';
import {
  appendDecisionTransactionally,
  listDecisionsOrdered,
  verifyStoredAuditChain,
} from './auditService.ts';
import type { BaitAssetRecord } from '../../types/v2.ts';
import { correlateEventToV2, ensureV2Seeded } from './v2PipelineService.ts';

export type PublicWebsite = Omit<MonitoredWebsite, 'integration_key'> & {
  key_prefix: string;
};

let seedPromise: Promise<void> | null = null;

export function defaultPolicyConfig(): PolicyConfig {
  return {
    weights: { w1: 0.4, w2: 0.3, w3: 0.2, w4: 0.1 },
    normalize_weights: true,
    sessionization_mode: 'inactivity_timeout',
    inactivity_timeout_minutes: 15,
    execution_mode: 'active_orchestration',
    profiler_mode: 'gbdt_lightgbm_v1',
  };
}

function rowToContext(row: typeof contextHistory.$inferSelect): ContextSnapshot {
  return {
    context_version: row.contextVersion,
    updated_at: row.updatedAt.toISOString(),
    updated_note: row.note,
    missing_context: row.missingContext,
    network_zone: row.networkZone as ContextSnapshot['network_zone'],
    exposed_services: row.exposedServices as string[],
    time_window_label: row.timeWindowLabel as ContextSnapshot['time_window_label'],
    containment_policy: row.containmentPolicy as ContextSnapshot['containment_policy'],
    asset_criticality: row.assetCriticality,
    current_alert_severity: row.currentAlertSeverity,
    host_cpu_utilization: row.hostCpuUtilization,
    host_memory_utilization: row.hostMemoryUtilization,
    high_interaction_approved: row.highInteractionApproved,
    min_confidence_threshold: row.minConfidenceThreshold,
    decoys: row.decoys as ContextSnapshot['decoys'],
  };
}

function rowToPolicy(row: typeof policyConfigs.$inferSelect): PolicyConfig {
  return {
    weights: row.weights as PolicyConfig['weights'],
    normalize_weights: row.normalizeWeights,
    sessionization_mode: row.sessionizationMode as PolicyConfig['sessionization_mode'],
    inactivity_timeout_minutes: row.inactivityTimeoutMinutes,
    execution_mode: row.executionMode as PolicyConfig['execution_mode'],
    profiler_mode: row.profilerMode as PolicyConfig['profiler_mode'],
  };
}

function rowToEvent(row: typeof events.$inferSelect): NormalizedEvent {
  return {
    schema_version: '1.1',
    event_id: row.eventId,
    event_time: row.eventTime.toISOString(),
    ingestion_time: row.ingestionTime.toISOString(),
    source_pseudonym: row.sourcePseudonym,
    decoy_id: row.decoyId,
    target_service: row.targetService,
    event_type: row.eventType,
    features: row.features as NormalizedEvent['features'],
    website_id: row.websiteId ?? undefined,
    website_name: row.websiteName ?? undefined,
    source_label: row.sourceLabel as NormalizedEvent['source_label'],
  };
}

export function rowToWebsite(row: typeof websites.$inferSelect): PublicWebsite {
  return {
    id: row.id,
    name: row.name,
    domain: row.domain,
    environment: row.environment as MonitoredWebsite['environment'],
    status: row.status as MonitoredWebsite['status'],
    monitoring_enabled: row.monitoringEnabled,
    health: row.health as MonitoredWebsite['health'],
    last_event_at: row.lastEventAt ? row.lastEventAt.toISOString() : null,
    event_sources: row.eventSources as MonitoredWebsite['event_sources'],
    assigned_decoys: row.assignedDecoys as string[],
    key_prefix: row.keyPrefix,
    total_events_collected: row.totalEventsCollected,
    suspicious_events_collected: row.suspiciousEventsCollected,
    created_at: row.createdAt.toISOString(),
  };
}

export async function loadActiveContext(): Promise<ContextSnapshot> {
  const rows = await db
    .select()
    .from(contextHistory)
    .orderBy(desc(contextHistory.updatedAt))
    .limit(1);
  if (rows.length > 0) return rowToContext(rows[0]);
  return createDefaultContext();
}

export async function loadContextHistoryList(limit = 30) {
  const rows = await db
    .select()
    .from(contextHistory)
    .orderBy(desc(contextHistory.updatedAt))
    .limit(limit);
  return rows.map((r) => ({
    context_version: r.contextVersion,
    updated_at: r.updatedAt.toISOString(),
    note: r.note,
    network_zone: r.networkZone,
    asset_criticality: r.assetCriticality,
    current_alert_severity: r.currentAlertSeverity,
    host_cpu_utilization: r.hostCpuUtilization,
    high_interaction_approved: r.highInteractionApproved,
    missing_context: r.missingContext,
  }));
}

export async function loadActivePolicy(): Promise<PolicyConfig> {
  const rows = await db
    .select()
    .from(policyConfigs)
    .where(eq(policyConfigs.id, 'active'))
    .limit(1);
  if (rows.length > 0) return rowToPolicy(rows[0]);
  return defaultPolicyConfig();
}

export async function loadActiveMlBundle(): Promise<MLTrainingBundle> {
  const rows = await db
    .select()
    .from(mlModels)
    .where(eq(mlModels.isActive, true))
    .orderBy(desc(mlModels.trainedAt))
    .limit(1);
  if (rows.length > 0) {
    const bundle = rows[0].bundle as MLTrainingBundle;
    setTrainedModelBundle(bundle);
    return bundle;
  }
  return getTrainedModelBundle();
}

export async function persistMlBundle(
  bundle: MLTrainingBundle,
  datasetSource = 'benchmark_synthetic',
): Promise<void> {
  const modelId = `gbdt_${crypto.randomUUID().slice(0, 8)}`;
  await db.transaction(async (tx) => {
    await tx.update(mlModels).set({ isActive: false });
    await tx.insert(mlModels).values({
      modelId,
      algorithm: 'gbdt_lightgbm_v1',
      datasetSource,
      seed: bundle.seed,
      trainedAt: new Date(bundle.trained_at),
      testAccuracyPct: bundle.gbdt.test_metrics.accuracy_pct,
      testMacroF1Pct: bundle.gbdt.test_metrics.macro_f1_pct,
      testLogLoss: bundle.gbdt.test_metrics.log_loss,
      sampleCount: bundle.dataset_summary.total_samples,
      leakageFree: bundle.dataset_summary.family_overlap_count === 0,
      featureImportances: bundle.gbdt.model.feature_importances,
      metadata: {
        logreg_macro_f1: bundle.logreg.test_metrics.macro_f1_pct,
        rule_macro_f1: bundle.rule_baseline_test_metrics.macro_f1_pct,
        abstention_threshold: bundle.abstention_threshold,
      },
      bundle,
      isActive: true,
    });
  });
  setTrainedModelBundle(bundle);
}

export async function loadEvents(limit = 600): Promise<NormalizedEvent[]> {
  const rows = await db
    .select()
    .from(events)
    .orderBy(desc(events.eventTime))
    .limit(limit);
  return rows.map(rowToEvent).reverse();
}

export async function isSuspiciousEvent(ev: NormalizedEvent): Promise<boolean> {
  return (
    ev.features.exploit_indicator ||
    ev.features.auth_outcome === 'failed' ||
    ev.features.command_family !== 'none' ||
    ev.features.event_stage_hint === 'reconnaissance' ||
    ev.features.path_category === 'secrets_canary'
  );
}

export async function runConsistencyAndPersist(
  context?: ContextSnapshot,
): Promise<DecoyConsistencyReport> {
  const activeCtx = context ?? (await loadActiveContext());
  const report = evaluateDecoyConsistency(activeCtx, {
    saltPersistent: isPseudonymSaltPersistent(),
  });
  await db.insert(consistencyChecks).values({
    runId: report.run_id,
    checkedAt: new Date(report.checked_at),
    overallScore: report.overall_score,
    overallStatus: report.overall_status,
    checks: report.checks,
    driftFindings: report.drift_findings,
  });
  return report;
}

export async function runSelfAuditAndPersist(): Promise<SelfAuditReport> {
  const [ctx, siteRows, chain, consistency] = await Promise.all([
    loadActiveContext(),
    db.select().from(websites),
    verifyStoredAuditChain(),
    runConsistencyAndPersist(),
  ]);

  const healthyDecoys = ctx.decoys.filter(
    (d) => d.allowlisted && d.healthy && d.egress_isolated,
  );
  const activeSites = siteRows.filter((s) => s.monitoringEnabled);
  const badSites = activeSites.filter((s) => (s.assignedDecoys as string[]).length === 0);

  const checks: SelfAuditCheck[] = [
    {
      id: crypto.randomUUID(),
      name: 'Decoy Health & Egress Isolation',
      category: 'decoy_health',
      status: healthyDecoys.length >= 2 ? 'pass' : healthyDecoys.length === 1 ? 'warning' : 'fail',
      detail: `${healthyDecoys.length}/${ctx.decoys.length} allowlisted decoys healthy and egress-isolated.`,
      checked_at: new Date().toISOString(),
    },
    {
      id: crypto.randomUUID(),
      name: 'Decoy Consistency Score',
      category: 'config_consistency',
      status: consistency.overall_status,
      detail: `Overall coherence ${consistency.overall_score}/100 across ${consistency.checks.length} automated checks (${consistency.drift_findings.length} drift finding(s)).`,
      checked_at: new Date().toISOString(),
    },
    {
      id: crypto.randomUUID(),
      name: 'Website Monitoring Coverage',
      category: 'config_consistency',
      status: badSites.length === 0 ? 'pass' : 'warning',
      detail:
        badSites.length === 0
          ? `${activeSites.length} monitored website(s) have active decoy assignments.`
          : `${badSites.length} monitored website(s) lack assigned decoys.`,
      checked_at: new Date().toISOString(),
    },
    {
      id: crypto.randomUUID(),
      name: 'SHA-256 Hash-Chained Audit Ledger',
      category: 'ml_integrity',
      status: chain.valid ? 'pass' : 'fail',
      detail: chain.valid
        ? `Verified ${chain.total_records} immutable PostgreSQL decision records with zero chain breaks.`
        : `Integrity break detected at record index ${chain.broken_at_index}.`,
      checked_at: new Date().toISOString(),
    },
    {
      id: crypto.randomUUID(),
      name: 'Persistent HMAC Salt Readiness',
      category: 'event_delivery',
      status: isPseudonymSaltPersistent() ? 'pass' : 'warning',
      detail: isPseudonymSaltPersistent()
        ? 'LAB_PSEUDONYM_SALT is configured for stable cross-restart source pseudonymization.'
        : 'Using in-memory startup salt. Set LAB_PSEUDONYM_SALT for persistent cross-restart linkage.',
      checked_at: new Date().toISOString(),
    },
  ];

  const passedCount = checks.filter((c) => c.status === 'pass').length;
  const overallStatus: SelfAuditReport['overall_status'] =
    checks.some((c) => c.status === 'fail' || c.status === 'warning')
      ? 'attention_required'
      : 'pass';

  const report: SelfAuditReport = {
    run_id: crypto.randomUUID(),
    checked_at: new Date().toISOString(),
    overall_status: overallStatus,
    passed_count: passedCount,
    total_count: checks.length,
    checks,
  };

  await db.insert(selfAuditRuns).values({
    runId: report.run_id,
    checkedAt: new Date(report.checked_at),
    overallStatus: report.overall_status,
    passedCount: report.passed_count,
    totalCount: report.total_count,
    checks: report.checks,
  });

  return report;
}

export async function runPipelineForAllSessions(): Promise<{
  sessions: SessionRecord[];
  decisions: DecisionRecord[];
}> {
  const [evList, ctx, policy] = await Promise.all([
    loadEvents(600),
    loadActiveContext(),
    loadActivePolicy(),
    loadActiveMlBundle(),
  ]);

  const sessions = buildSessions(
    evList,
    policy.sessionization_mode,
    policy.inactivity_timeout_minutes,
  );
  const appended: DecisionRecord[] = [];

  for (const session of sessions.slice(-12)) {
    const profile = profileBehaviour(session.features, policy.profiler_mode);
    const decision = selectHoneypot(profile, ctx, {
      weights: policy.weights,
      normalize: policy.normalize_weights,
      executionMode: policy.execution_mode,
      eventCount: session.features.event_count,
    });
    const record = await appendDecisionTransactionally(session.session_id, decision);
    appended.push(record);
  }

  return { sessions, decisions: appended };
}

const DOS_WINDOW_MS = 60_000;
const DOS_FLOOD_THRESHOLD = 15;
const sourceRequestTimestamps = new Map<string, number[]>();

function recordAndCountSourceRequests(sourcePseudonym: string, nowMs: number): number {
  const cutoff = nowMs - DOS_WINDOW_MS;
  const list = (sourceRequestTimestamps.get(sourcePseudonym) || []).filter((ts) => ts >= cutoff);
  list.push(nowMs);
  sourceRequestTimestamps.set(sourcePseudonym, list);
  // Periodic light cleanup to prevent unbounded growth in long-running instances
  if (sourceRequestTimestamps.size > 1000) {
    for (const [key, timestamps] of sourceRequestTimestamps.entries()) {
      const fresh = timestamps.filter((ts) => ts >= cutoff);
      if (fresh.length === 0) sourceRequestTimestamps.delete(key);
      else sourceRequestTimestamps.set(key, fresh);
    }
  }
  return list.length;
}

export async function ingestEventAndEvaluate(params: {
  websiteId: string;
  websiteName: string;
  sourceLabel: NormalizedEvent['source_label'];
  sourceIp: string;
  path: string;
  method?: string;
  payload?: string;
  authOutcome?: 'none' | 'failed' | 'success';
  commandFamily?: string;
  targetService?: string;
  decoyId?: string;
  eventType?: string;
  originMismatch?: boolean;
  csrfValid?: boolean;
  matchedBait?: BaitAssetRecord | null;
}): Promise<{
  event: NormalizedEvent;
  suspicious: boolean;
  alertCreated: SecurityAlert | null;
  interactionCreated: DecoyInteraction | null;
  selectedDecoy: string;
  incidentId?: string | null;
  sessionId?: string;
}> {
  const now = new Date();
  const sourcePseudonym = pseudonymizeIp(params.sourceIp);
  const requestsInLastMinute = recordAndCountSourceRequests(sourcePseudonym, now.getTime());
  const sigExploit = detectExploitIndicator(`${params.path} ${params.payload || ''}`);
  const anomalyExploit = detectRequestAnomalies({
    method: params.method,
    originMismatch: params.originMismatch,
    csrfValid: params.csrfValid,
    requestsInLastMinute,
    dosThresholdPerMinute: DOS_FLOOD_THRESHOLD,
  });
  const exploit = sigExploit.matched ? sigExploit : anomalyExploit;
  const pathCategory = normalizePathCategory(params.path);
  const authOutcome = params.authOutcome || 'none';
  const isCanaryPath =
    pathCategory === 'secrets_canary' ||
    params.path.startsWith('/trap/') ||
    pathCategory === 'admin';

  const event: NormalizedEvent = {
    schema_version: '1.1',
    event_id: crypto.randomUUID(),
    event_time: now.toISOString(),
    ingestion_time: now.toISOString(),
    source_pseudonym: sourcePseudonym,
    decoy_id: params.decoyId || 'vuln_web_api',
    target_service: params.targetService || 'http_api',
    event_type: params.eventType || `${(params.method || 'GET').toLowerCase()}_request`,
    website_id: params.websiteId,
    website_name: params.websiteName,
    source_label: params.sourceLabel,
    features: {
      path: params.path.split('?')[0].slice(0, 140),
      path_category: pathCategory,
      auth_outcome: authOutcome,
      exploit_indicator: exploit.matched,
      exploit_type: exploit.type,
      command_family: params.commandFamily || 'none',
      event_stage_hint: exploit.matched
        ? 'exploitation'
        : authOutcome === 'failed'
          ? 'credential_probing'
          : isCanaryPath
            ? 'reconnaissance'
            : pathCategory === 'health'
              ? 'benign'
              : 'neutral',
    },
  };

  const suspicious = await isSuspiciousEvent(event);

  await db.insert(events).values({
    eventId: event.event_id,
    websiteId: params.websiteId === 'live_trap_gateway' ? null : params.websiteId,
    websiteName: params.websiteName,
    sourceLabel: params.sourceLabel,
    eventTime: now,
    ingestionTime: now,
    sourcePseudonym: event.source_pseudonym,
    decoyId: event.decoy_id,
    targetService: event.target_service,
    eventType: event.event_type,
    features: event.features,
  });

  if (params.websiteId !== 'live_trap_gateway') {
    await db
      .update(websites)
      .set({
        lastEventAt: now,
        totalEventsCollected: sql`${websites.totalEventsCollected} + 1`,
        suspiciousEventsCollected: suspicious
          ? sql`${websites.suspiciousEventsCollected} + 1`
          : websites.suspiciousEventsCollected,
      })
      .where(eq(websites.id, params.websiteId));
  }

  // Run adaptive selection on this event's session context
  const [ctx, policy] = await Promise.all([
    loadActiveContext(),
    loadActivePolicy(),
    loadActiveMlBundle(),
  ]);
  const miniSessions = buildSessions([event], policy.sessionization_mode, policy.inactivity_timeout_minutes);
  const profile = profileBehaviour(miniSessions[0].features, policy.profiler_mode);
  const decision = selectHoneypot(profile, ctx, {
    weights: policy.weights,
    normalize: policy.normalize_weights,
    executionMode: policy.execution_mode,
    eventCount: miniSessions[0].features.event_count,
  });
  await appendDecisionTransactionally(miniSessions[0].session_id, decision);

  let alertCreated: SecurityAlert | null = null;
  let interactionCreated: DecoyInteraction | null = null;

  if (suspicious) {
    const severity: SecurityAlert['severity'] = exploit.matched
      ? 'critical'
      : pathCategory === 'secrets_canary'
        ? 'high'
        : authOutcome === 'failed'
          ? 'high'
          : 'medium';

    alertCreated = {
      id: `alt-${crypto.randomUUID().slice(0, 8)}`,
      website_id: params.websiteId,
      website_name: params.websiteName,
      title: exploit.matched
        ? `${exploit.type.toUpperCase()} attempt on ${event.features.path}`
        : pathCategory === 'secrets_canary'
          ? `Canary secret probe on ${event.features.path}`
          : authOutcome === 'failed'
            ? `Failed credential attempt on ${event.features.path}`
            : `Suspicious probe on ${event.features.path}`,
      severity,
      stage: profile.stage,
      source_pseudonym: event.source_pseudonym,
      path: event.features.path,
      status: 'open',
      recommended_decoy: decision.selected_decoy,
      created_at: now.toISOString(),
    };

    await db.insert(securityAlerts).values({
      id: alertCreated.id,
      websiteId: alertCreated.website_id,
      websiteName: alertCreated.website_name,
      title: alertCreated.title,
      severity: alertCreated.severity,
      stage: alertCreated.stage,
      sourcePseudonym: alertCreated.source_pseudonym,
      path: alertCreated.path,
      status: alertCreated.status,
      recommendedDecoy: alertCreated.recommended_decoy,
      createdAt: now,
    });

    const decoyMeta = ctx.decoys.find((d) => d.id === decision.selected_decoy);
    interactionCreated = {
      id: `dec-${crypto.randomUUID().slice(0, 8)}`,
      website_id: params.websiteId,
      website_name: params.websiteName,
      decoy_id: decision.selected_decoy,
      decoy_name: decoyMeta?.name || decision.selected_decoy,
      trap_path: event.features.path,
      action: exploit.matched ? 'Payload Captured & Isolated' : 'Canary Engagement Logged',
      payload_summary: (params.payload || params.path).slice(0, 140),
      source_pseudonym: event.source_pseudonym,
      timestamp: now.toISOString(),
    };

    await db.insert(decoyInteractions).values({
      id: interactionCreated.id,
      websiteId: interactionCreated.website_id,
      websiteName: interactionCreated.website_name,
      decoyId: interactionCreated.decoy_id,
      decoyName: interactionCreated.decoy_name,
      trapPath: interactionCreated.trap_path,
      action: interactionCreated.action,
      payloadSummary: interactionCreated.payload_summary,
      sourcePseudonym: interactionCreated.source_pseudonym,
      timestamp: now,
    });
  }

  let v2Result: { incidentId: string | null; sessionId: string; baitHit: boolean } = {
    incidentId: null,
    sessionId: miniSessions[0].session_id,
    baitHit: false,
  };
  try {
    v2Result = await correlateEventToV2({
      eventId: event.event_id,
      eventTime: now,
      websiteId: params.websiteId === 'live_trap_gateway' ? null : params.websiteId,
      websiteName: params.websiteName,
      sourcePseudonym: event.source_pseudonym,
      decoyId: event.decoy_id,
      targetService: event.target_service,
      eventType: event.event_type,
      features: event.features as unknown as Record<string, unknown>,
      selectedDecoy: decision.selected_decoy,
      matchedBait: params.matchedBait,
      suspiciousOverride: suspicious,
      sessionIdOverride: miniSessions[0].session_id,
    });
  } catch (err) {
    console.error('HoneyMux 2.0 event correlation error:', err);
  }

  return {
    event,
    suspicious,
    alertCreated,
    interactionCreated,
    selectedDecoy: decision.selected_decoy,
    incidentId: v2Result.incidentId,
    sessionId: v2Result.sessionId,
  };
}

export async function ensureSeeded(): Promise<void> {
  if (seedPromise) return seedPromise;
  seedPromise = (async () => {
    const existingCtx = await db.select({ v: contextHistory.contextVersion }).from(contextHistory).limit(1);
    if (existingCtx.length > 0) {
      await loadActiveMlBundle();
      await ensureV2Seeded();
      return;
    }

    const now = Date.now();
    const ctx = createDefaultContext();
    await db.insert(contextHistory).values({
      contextVersion: ctx.context_version,
      updatedAt: new Date(ctx.updated_at),
      note: ctx.updated_note || 'Initial lab baseline context',
      networkZone: ctx.network_zone,
      exposedServices: ctx.exposed_services,
      timeWindowLabel: ctx.time_window_label,
      containmentPolicy: ctx.containment_policy,
      assetCriticality: ctx.asset_criticality,
      currentAlertSeverity: ctx.current_alert_severity,
      hostCpuUtilization: ctx.host_cpu_utilization,
      hostMemoryUtilization: ctx.host_memory_utilization,
      highInteractionApproved: ctx.high_interaction_approved,
      minConfidenceThreshold: ctx.min_confidence_threshold,
      missingContext: ctx.missing_context,
      decoys: ctx.decoys,
    }).onConflictDoNothing();

    const policy = defaultPolicyConfig();
    await db.insert(policyConfigs).values({
      id: 'active',
      policyVersion: POLICY_VERSION,
      profilerMode: policy.profiler_mode,
      sessionizationMode: policy.sessionization_mode,
      inactivityTimeoutMinutes: policy.inactivity_timeout_minutes,
      executionMode: policy.execution_mode,
      normalizeWeights: policy.normalize_weights,
      weights: policy.weights,
    }).onConflictDoNothing();

    // Generate cryptographically random hashed keys (zero hardcoded secrets!)
    const seedSites = [
      {
        id: 'acme-commerce',
        name: 'ACME Storefront Portal',
        domain: 'shop.university-lab.local',
        environment: 'staging',
        decoys: ['opencanary_low', 'vuln_web_api', 'cowrie_ssh'],
      },
      {
        id: 'employee-sso',
        name: 'Campus Identity Gateway',
        domain: 'sso.university-lab.local',
        environment: 'staging',
        decoys: ['opencanary_low', 'cowrie_ssh'],
      },
      {
        id: 'partner-api',
        name: 'Partner API Mesh',
        domain: 'api.university-lab.local',
        environment: 'local_lab',
        decoys: ['vuln_web_api'],
      },
    ];

    for (const s of seedSites) {
      const k = generateIntegrationKey();
      await db.insert(websites).values({
        id: s.id,
        name: s.name,
        domain: s.domain,
        environment: s.environment,
        status: 'online',
        monitoringEnabled: true,
        health: 'healthy',
        lastEventAt: new Date(now - 2 * 60 * 1000),
        eventSources: { web_middleware: true, auth_logs: true, api_gateway: true, decoy_telemetry: true },
        assignedDecoys: s.decoys,
        integrationKeyHash: k.keyHash,
        keyPrefix: k.keyPrefix,
        totalEventsCollected: 12,
        suspiciousEventsCollected: 5,
      }).onConflictDoNothing();
    }

    const bundle = trainAllModels({ seed: 42 });
    await persistMlBundle(bundle, 'benchmark_synthetic');

    const seededEvents: NormalizedEvent[] = [
      ...generateSyntheticEvents('reconnaissance', '10.10.0.11', now - 22 * 60 * 1000).map((e) => ({
        ...e,
        website_id: 'acme-commerce',
        website_name: 'ACME Storefront Portal',
        source_label: 'aegis_middleware' as const,
      })),
      ...generateSyntheticEvents('credential_probing', '10.10.0.12', now - 16 * 60 * 1000).map((e) => ({
        ...e,
        website_id: 'employee-sso',
        website_name: 'Campus Identity Gateway',
        source_label: 'aegis_middleware' as const,
      })),
      ...generateSyntheticEvents('exploitation', '10.10.0.13', now - 10 * 60 * 1000).map((e) => ({
        ...e,
        website_id: 'partner-api',
        website_name: 'Partner API Mesh',
        source_label: 'aegis_middleware' as const,
      })),
      ...generateSyntheticEvents('post_compromise', '10.10.0.14', now - 6 * 60 * 1000).map((e) => ({
        ...e,
        website_id: 'employee-sso',
        website_name: 'Campus Identity Gateway',
        source_label: 'decoy_trap' as const,
      })),
      ...generateSyntheticEvents('benign', '10.10.0.15', now - 2 * 60 * 1000).map((e) => ({
        ...e,
        website_id: 'acme-commerce',
        website_name: 'ACME Storefront Portal',
        source_label: 'aegis_middleware' as const,
      })),
    ];

    for (const ev of seededEvents) {
      await db.insert(events).values({
        eventId: ev.event_id,
        websiteId: ev.website_id ?? null,
        websiteName: ev.website_name ?? null,
        sourceLabel: ev.source_label || 'aegis_middleware',
        eventTime: new Date(ev.event_time),
        ingestionTime: new Date(ev.ingestion_time),
        sourcePseudonym: ev.source_pseudonym,
        decoyId: ev.decoy_id,
        targetService: ev.target_service,
        eventType: ev.event_type,
        features: ev.features,
      }).onConflictDoNothing();
    }

    await runPipelineForAllSessions();

    const seedAlerts = [
      {
        id: 'alt-seed-01',
        websiteId: 'partner-api',
        websiteName: 'Partner API Mesh',
        title: 'SQL Injection probe on /api/v1/users',
        severity: 'critical',
        stage: 'exploitation',
        sourcePseudonym: seededEvents.find((e) => e.features.exploit_indicator)?.source_pseudonym || 'src_seed01',
        path: '/api/v1/users',
        status: 'open',
        recommendedDecoy: 'vuln_web_api',
      },
      {
        id: 'alt-seed-02',
        websiteId: 'employee-sso',
        websiteName: 'Campus Identity Gateway',
        title: 'Repeated SSH / login credential stuffing',
        severity: 'high',
        stage: 'credential_probing',
        sourcePseudonym: seededEvents.find((e) => e.features.auth_outcome === 'failed')?.source_pseudonym || 'src_seed02',
        path: '/auth/login',
        status: 'open',
        recommendedDecoy: 'cowrie_ssh',
      },
    ];
    for (const a of seedAlerts) {
      await db.insert(securityAlerts).values(a).onConflictDoNothing();
    }

    const seedInteractions = [
      {
        id: 'dec-seed-01',
        websiteId: 'partner-api',
        websiteName: 'Partner API Mesh',
        decoyId: 'vuln_web_api',
        decoyName: 'Vulnerable Web API Container',
        trapPath: '/trap/api/v1/users',
        action: 'Payload Captured & Isolated',
        payloadSummary: "GET /trap/api/v1/users?id=1' UNION SELECT null--",
        sourcePseudonym: seedAlerts[0].sourcePseudonym,
      },
      {
        id: 'dec-seed-02',
        websiteId: 'employee-sso',
        websiteName: 'Campus Identity Gateway',
        decoyId: 'cowrie_ssh',
        decoyName: 'Cowrie SSH/Telnet Medium Decoy',
        trapPath: '/ssh',
        action: 'Brute-force Session Redirected',
        payloadSummary: 'Repeated root login failures isolated in Cowrie medium-interaction shell',
        sourcePseudonym: seedAlerts[1].sourcePseudonym,
      },
    ];
    for (const di of seedInteractions) {
      await db.insert(decoyInteractions).values(di).onConflictDoNothing();
    }

    await runSelfAuditAndPersist();
    await ensureV2Seeded();
  })().finally(() => {
    seedPromise = null;
  });
  return seedPromise;
}

export async function getDecisions(limit = 250): Promise<DecisionRecord[]> {
  return listDecisionsOrdered(limit);
}
