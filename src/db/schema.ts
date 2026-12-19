import {
  boolean,
  doublePrecision,
  index,
  integer,
  jsonb,
  pgTable,
  serial,
  text,
  timestamp,
} from 'drizzle-orm/pg-core';

export const users = pgTable('users', {
  id: serial('id').primaryKey(),
  uid: text('uid').notNull().unique(),
  email: text('email').notNull(),
  displayName: text('display_name').notNull().default('Analyst'),
  role: text('role').notNull().default('viewer'), // 'admin' | 'analyst' | 'viewer'
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  lastSeenAt: timestamp('last_seen_at', { withTimezone: true }).defaultNow().notNull(),
});

export const allowedOperators = pgTable('allowed_operators', {
  email: text('email').primaryKey(),
  role: text('role').notNull().default('viewer'), // 'admin' | 'analyst' | 'viewer'
  addedByEmail: text('added_by_email'),
  note: text('note').notNull().default(''),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
});

export const websites = pgTable('websites', {
  id: text('id').primaryKey(),
  name: text('name').notNull(),
  domain: text('domain').notNull(),
  environment: text('environment').notNull().default('production_demo'),
  status: text('status').notNull().default('online'),
  monitoringEnabled: boolean('monitoring_enabled').notNull().default(true),
  health: text('health').notNull().default('healthy'),
  lastEventAt: timestamp('last_event_at', { withTimezone: true }),
  eventSources: jsonb('event_sources').notNull(),
  assignedDecoys: jsonb('assigned_decoys').notNull(),
  integrationKeyHash: text('integration_key_hash').notNull(),
  keyPrefix: text('key_prefix').notNull(),
  totalEventsCollected: integer('total_events_collected').notNull().default(0),
  suspiciousEventsCollected: integer('suspicious_events_collected').notNull().default(0),
  createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
});

export const contextHistory = pgTable('context_history', {
  contextVersion: text('context_version').primaryKey(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
  note: text('note').notNull(),
  networkZone: text('network_zone').notNull(),
  exposedServices: jsonb('exposed_services').notNull(),
  timeWindowLabel: text('time_window_label').notNull(),
  containmentPolicy: text('containment_policy').notNull(),
  assetCriticality: doublePrecision('asset_criticality').notNull(),
  currentAlertSeverity: doublePrecision('current_alert_severity').notNull(),
  hostCpuUtilization: doublePrecision('host_cpu_utilization').notNull(),
  hostMemoryUtilization: doublePrecision('host_memory_utilization').notNull(),
  highInteractionApproved: boolean('high_interaction_approved').notNull().default(false),
  minConfidenceThreshold: doublePrecision('min_confidence_threshold').notNull().default(0.5),
  missingContext: boolean('missing_context').notNull().default(false),
  decoys: jsonb('decoys').notNull(),
  createdByUid: text('created_by_uid'),
});

export const policyConfigs = pgTable('policy_configs', {
  id: text('id').primaryKey(),
  policyVersion: text('policy_version').notNull(),
  profilerMode: text('profiler_mode').notNull().default('gbdt_lightgbm_v1'),
  sessionizationMode: text('sessionization_mode').notNull().default('inactivity_window'),
  inactivityTimeoutMinutes: integer('inactivity_timeout_minutes').notNull().default(15),
  executionMode: text('execution_mode').notNull().default('adaptive_orchestration'),
  normalizeWeights: boolean('normalize_weights').notNull().default(true),
  weights: jsonb('weights').notNull(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
  updatedByUid: text('updated_by_uid'),
});

export const mlModels = pgTable('ml_models', {
  modelId: text('model_id').primaryKey(),
  algorithm: text('algorithm').notNull(),
  datasetSource: text('dataset_source').notNull().default('benchmark_synthetic'),
  seed: integer('seed').notNull().default(42),
  trainedAt: timestamp('trained_at', { withTimezone: true }).defaultNow().notNull(),
  testAccuracyPct: doublePrecision('test_accuracy_pct').notNull(),
  testMacroF1Pct: doublePrecision('test_macro_f1_pct').notNull(),
  testLogLoss: doublePrecision('test_log_loss').notNull(),
  sampleCount: integer('sample_count').notNull().default(0),
  leakageFree: boolean('leakage_free').notNull().default(true),
  featureImportances: jsonb('feature_importances'),
  metadata: jsonb('metadata').notNull(),
  bundle: jsonb('bundle').notNull(),
  isActive: boolean('is_active').notNull().default(false),
});

export const events = pgTable(
  'events',
  {
    eventId: text('event_id').primaryKey(),
    websiteId: text('website_id').references(() => websites.id, { onDelete: 'set null' }),
    websiteName: text('website_name'),
    sourceLabel: text('source_label').notNull().default('aegis_middleware'),
    eventTime: timestamp('event_time', { withTimezone: true }).notNull(),
    ingestionTime: timestamp('ingestion_time', { withTimezone: true }).defaultNow().notNull(),
    sourcePseudonym: text('source_pseudonym').notNull(),
    decoyId: text('decoy_id').notNull(),
    targetService: text('target_service').notNull(),
    eventType: text('event_type').notNull(),
    features: jsonb('features').notNull(),
  },
  (table) => [
    index('events_event_time_idx').on(table.eventTime),
    index('events_website_id_idx').on(table.websiteId),
    index('events_source_pseudo_idx').on(table.sourcePseudonym),
  ],
);

export const selectionDecisions = pgTable(
  'selection_decisions',
  {
    seq: serial('seq').notNull().unique(),
    decisionId: text('decision_id').primaryKey(),
    sessionId: text('session_id').notNull(),
    loggedAt: timestamp('logged_at', { withTimezone: true }).notNull(),
    selectedDecoy: text('selected_decoy').notNull(),
    fallbackUsed: boolean('fallback_used').notNull().default(false),
    executionMode: text('execution_mode').notNull(),
    orchestrationAction: text('orchestration_action').notNull(),
    policyVersion: text('policy_version').notNull(),
    contextVersion: text('context_version').notNull(),
    contextSnapshot: jsonb('context_snapshot').notNull(),
    behaviourProfile: jsonb('behaviour_profile').notNull(),
    reasonCodes: jsonb('reason_codes').notNull(),
    candidatesRanked: jsonb('candidates_ranked').notNull(),
    rejectedCandidates: jsonb('rejected_candidates').notNull(),
    outcomeMetrics: jsonb('outcome_metrics').notNull(),
    rationale: text('rationale').notNull(),
    decisionLatencyMs: doublePrecision('decision_latency_ms').notNull(),
    prevHash: text('prev_hash').notNull(),
    recordHash: text('record_hash').notNull(),
  },
  (table) => [
    index('selection_decisions_seq_idx').on(table.seq),
    index('selection_decisions_session_idx').on(table.sessionId),
  ],
);

export const securityAlerts = pgTable(
  'security_alerts',
  {
    id: text('id').primaryKey(),
    websiteId: text('website_id').notNull(),
    websiteName: text('website_name').notNull(),
    title: text('title').notNull(),
    severity: text('severity').notNull(),
    stage: text('stage').notNull(),
    sourcePseudonym: text('source_pseudonym').notNull(),
    path: text('path').notNull(),
    status: text('status').notNull().default('open'),
    recommendedDecoy: text('recommended_decoy').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index('security_alerts_created_idx').on(table.createdAt)],
);

export const decoyInteractions = pgTable(
  'decoy_interactions',
  {
    id: text('id').primaryKey(),
    websiteId: text('website_id').notNull(),
    websiteName: text('website_name').notNull(),
    decoyId: text('decoy_id').notNull(),
    decoyName: text('decoy_name').notNull(),
    trapPath: text('trap_path').notNull(),
    action: text('action').notNull(),
    payloadSummary: text('payload_summary').notNull(),
    sourcePseudonym: text('source_pseudonym').notNull(),
    timestamp: timestamp('timestamp', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index('decoy_interactions_ts_idx').on(table.timestamp)],
);

export const consistencyChecks = pgTable('consistency_checks', {
  runId: text('run_id').primaryKey(),
  checkedAt: timestamp('checked_at', { withTimezone: true }).defaultNow().notNull(),
  overallScore: doublePrecision('overall_score').notNull(),
  overallStatus: text('overall_status').notNull(),
  checks: jsonb('checks').notNull(),
  driftFindings: jsonb('drift_findings').notNull(),
});

export const selfAuditRuns = pgTable('self_audit_runs', {
  runId: text('run_id').primaryKey(),
  checkedAt: timestamp('checked_at', { withTimezone: true }).defaultNow().notNull(),
  overallStatus: text('overall_status').notNull(),
  passedCount: integer('passed_count').notNull(),
  totalCount: integer('total_count').notNull(),
  checks: jsonb('checks').notNull(),
});

export const evaluationRuns = pgTable('evaluation_runs', {
  runId: text('run_id').primaryKey(),
  ranAt: timestamp('ran_at', { withTimezone: true }).defaultNow().notNull(),
  profilerMode: text('profiler_mode').notNull(),
  splitMode: text('split_mode').notNull(),
  report: jsonb('report').notNull(),
});
