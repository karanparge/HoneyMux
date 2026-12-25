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
  uniqueIndex,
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
    weights: jsonb('weights'),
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

/* -------------------------------------------------------------------------- */
/*                         HoneyMux 2.0 Extension Tables                      */
/* -------------------------------------------------------------------------- */

export const sessionHistory = pgTable(
  'session_history',
  {
    sessionId: text('session_id').primaryKey(),
    websiteId: text('website_id').references(() => websites.id, { onDelete: 'set null' }),
    websiteName: text('website_name').notNull().default('Direct / Lab'),
    sourcePseudonym: text('source_pseudonym').notNull(),
    startedAt: timestamp('started_at', { withTimezone: true }).notNull(),
    lastEventAt: timestamp('last_event_at', { withTimezone: true }).notNull(),
    eventCount: integer('event_count').notNull().default(0),
    suspiciousCount: integer('suspicious_count').notNull().default(0),
    baitHitCount: integer('bait_hit_count').notNull().default(0),
    stage: text('stage').notNull().default('benign_or_normal'),
    confidence: doublePrecision('confidence').notNull().default(0.5),
    selectedDecoy: text('selected_decoy'),
    // 'event_only' | 'metadata_enhanced' | 'snapshot_enabled'
    recordingLevel: text('recording_level').notNull().default('metadata_enhanced'),
    summaryMetadata: jsonb('summary_metadata').notNull(),
  },
  (table) => [
    index('session_history_website_idx').on(table.websiteId),
    index('session_history_pseudo_idx').on(table.sourcePseudonym),
    index('session_history_last_event_idx').on(table.lastEventAt),
  ],
);

export const incidents = pgTable(
  'incidents',
  {
    id: text('id').primaryKey(), // e.g. HM-1001
    websiteId: text('website_id').references(() => websites.id, { onDelete: 'set null' }),
    websiteName: text('website_name').notNull().default('Direct / Lab'),
    title: text('title').notNull(),
    shortDescription: text('short_description').notNull(),
    severity: text('severity').notNull().default('medium'), // 'low' | 'medium' | 'high' | 'critical'
    status: text('status').notNull().default('new'), // 'new' | 'investigating' | 'resolved' | 'dismissed'
    primaryStage: text('primary_stage').notNull().default('reconnaissance'),
    attackTypes: jsonb('attack_types').notNull(),
    sourcePseudonym: text('source_pseudonym').notNull(),
    sessionIds: jsonb('session_ids').notNull(),
    linkedIncidentIds: jsonb('linked_incident_ids').notNull(),
    firstSeenAt: timestamp('first_seen_at', { withTimezone: true }).notNull(),
    lastSeenAt: timestamp('last_seen_at', { withTimezone: true }).notNull(),
    eventCount: integer('event_count').notNull().default(0),
    baitInteractionCount: integer('bait_interaction_count').notNull().default(0),
    recommendedDecoy: text('recommended_decoy'),
    ruleSummary: jsonb('rule_summary').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index('incidents_website_idx').on(table.websiteId),
    index('incidents_pseudo_idx').on(table.sourcePseudonym),
    index('incidents_status_idx').on(table.status),
    index('incidents_last_seen_idx').on(table.lastSeenAt),
  ],
);

export const incidentEvents = pgTable(
  'incident_events',
  {
    id: serial('id').primaryKey(),
    incidentId: text('incident_id')
      .notNull()
      .references(() => incidents.id, { onDelete: 'cascade' }),
    eventId: text('event_id')
      .notNull()
      .references(() => events.eventId, { onDelete: 'cascade' }),
    linkedReason: text('linked_reason').notNull().default('same_session_and_site'),
    addedAt: timestamp('added_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    uniqueIndex('incident_events_pair_uidx').on(table.incidentId, table.eventId),
    index('incident_events_incident_idx').on(table.incidentId),
    index('incident_events_event_idx').on(table.eventId),
  ],
);

export const investigationNotes = pgTable(
  'investigation_notes',
  {
    id: text('id').primaryKey(),
    incidentId: text('incident_id')
      .notNull()
      .references(() => incidents.id, { onDelete: 'cascade' }),
    authorEmail: text('author_email').notNull(),
    authorRole: text('author_role').notNull(),
    body: text('body').notNull(),
    noteType: text('note_type').notNull().default('comment'), // 'comment' | 'status_change' | 'manual_link'
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index('investigation_notes_incident_idx').on(table.incidentId)],
);

export const aiExplanations = pgTable(
  'ai_explanations',
  {
    id: text('id').primaryKey(),
    incidentId: text('incident_id')
      .notNull()
      .references(() => incidents.id, { onDelete: 'cascade' }),
    source: text('source').notNull(), // 'gemini_ai' | 'rules_fallback'
    modelVersion: text('model_version').notNull(),
    narrative: text('narrative').notNull(),
    observedFacts: jsonb('observed_facts').notNull(),
    inferredInterpretations: jsonb('inferred_interpretations').notNull(),
    unknownMissing: jsonb('unknown_missing').notNull(),
    assessment: text('assessment').notNull(),
    recommendations: jsonb('recommendations').notNull(),
    evidenceEventIds: jsonb('evidence_event_ids').notNull(),
    generatedAt: timestamp('generated_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index('ai_explanations_incident_idx').on(table.incidentId)],
);

export const baitAssets = pgTable(
  'bait_assets',
  {
    id: text('id').primaryKey(),
    slug: text('slug').notNull().unique(),
    name: text('name').notNull(),
    // 'fake_config' | 'fake_database' | 'fake_admin_portal' | 'fake_credentials' | 'fake_cloud_resource' | 'fake_document'
    assetType: text('asset_type').notNull(),
    description: text('description').notNull().default(''),
    websiteId: text('website_id').references(() => websites.id, { onDelete: 'set null' }),
    websiteName: text('website_name').notNull().default('Global / HoneyMux'),
    resourcePath: text('resource_path').notNull(),
    trackingToken: text('tracking_token').notNull().unique(),
    status: text('status').notNull().default('active'), // 'active' | 'inactive' | 'retired'
    isBuiltin: boolean('is_builtin').notNull().default(false),
    contentTemplate: jsonb('content_template').notNull(),
    triggerCount: integer('trigger_count').notNull().default(0),
    lastTriggeredAt: timestamp('last_triggered_at', { withTimezone: true }),
    createdByEmail: text('created_by_email').notNull().default('system'),
    createdAt: timestamp('created_at', { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index('bait_assets_website_idx').on(table.websiteId),
    index('bait_assets_status_idx').on(table.status),
    index('bait_assets_path_idx').on(table.resourcePath),
  ],
);

export const baitInteractions = pgTable(
  'bait_interactions',
  {
    id: text('id').primaryKey(),
    baitAssetId: text('bait_asset_id').references(() => baitAssets.id, {
      onDelete: 'set null',
    }),
    baitName: text('bait_name').notNull(),
    assetType: text('asset_type').notNull(),
    trackingToken: text('tracking_token').notNull(),
    websiteId: text('website_id'),
    websiteName: text('website_name').notNull().default('Direct / Lab'),
    incidentId: text('incident_id').references(() => incidents.id, {
      onDelete: 'set null',
    }),
    sessionId: text('session_id'),
    eventId: text('event_id'),
    sourcePseudonym: text('source_pseudonym').notNull(),
    requestPath: text('request_path').notNull(),
    requestMethod: text('request_method').notNull().default('GET'),
    requestCategory: text('request_category').notNull().default('bait_probe'),
    redactedSummary: text('redacted_summary').notNull(),
    triggeredAt: timestamp('triggered_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index('bait_interactions_asset_idx').on(table.baitAssetId),
    index('bait_interactions_incident_idx').on(table.incidentId),
    index('bait_interactions_ts_idx').on(table.triggeredAt),
  ],
);

export const replayEvents = pgTable(
  'replay_events',
  {
    id: text('id').primaryKey(),
    sessionId: text('session_id').notNull(),
    incidentId: text('incident_id').references(() => incidents.id, {
      onDelete: 'set null',
    }),
    eventId: text('event_id').references(() => events.eventId, {
      onDelete: 'cascade',
    }),
    websiteId: text('website_id'),
    websiteName: text('website_name').notNull().default('Direct / Lab'),
    sourcePseudonym: text('source_pseudonym').notNull(),
    seqOrder: integer('seq_order').notNull().default(0),
    timestamp: timestamp('timestamp', { withTimezone: true }).notNull(),
    method: text('method').notNull().default('GET'),
    path: text('path').notNull(),
    responseStatus: integer('response_status').notNull().default(200),
    classification: text('classification').notNull().default('normal'),
    attackType: text('attack_type'),
    isBaitHit: boolean('is_bait_hit').notNull().default(false),
    baitAssetId: text('bait_asset_id'),
    baitName: text('bait_name'),
    pageTitle: text('page_title'),
    redactedPayload: jsonb('redacted_payload').notNull(),
    metadata: jsonb('metadata').notNull(),
  },
  (table) => [
    index('replay_events_session_idx').on(table.sessionId),
    index('replay_events_incident_idx').on(table.incidentId),
    index('replay_events_event_idx').on(table.eventId),
    index('replay_events_ts_idx').on(table.timestamp),
  ],
);

export const replaySnapshots = pgTable(
  'replay_snapshots',
  {
    id: text('id').primaryKey(),
    replayEventId: text('replay_event_id')
      .notNull()
      .references(() => replayEvents.id, { onDelete: 'cascade' }),
    sessionId: text('session_id').notNull(),
    snapshotTitle: text('snapshot_title').notNull(),
    routePath: text('route_path').notNull(),
    sanitizedElements: jsonb('sanitized_elements').notNull(),
    capturedAt: timestamp('captured_at', { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index('replay_snapshots_replay_event_idx').on(table.replayEventId),
    index('replay_snapshots_session_idx').on(table.sessionId),
  ],
);
