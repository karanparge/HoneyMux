import crypto from 'node:crypto';
import { and, asc, desc, eq, gte, inArray, sql } from 'drizzle-orm';
import { db } from '../../db/index.ts';
import {
  aiExplanations,
  baitAssets,
  baitInteractions,
  events,
  incidentEvents,
  incidents,
  investigationNotes,
  replayEvents,
  replaySnapshots,
  sessionHistory,
} from '../../db/schema.ts';
import type {
  BaitAssetRecord,
  BaitInteractionRecord,
  IncidentDetailPayload,
  IncidentEventDetail,
  IncidentExplanation,
  IncidentRecord,
  IncidentRuleSummary,
  IncidentSeverity,
  IncidentStatus,
  InvestigationNote,
  V2OverviewSnapshot,
} from '../../types/v2.ts';
import {
  ensureBuiltinBaitsSeeded,
  findBaitByPath,
  listBaitInteractions,
} from './baitService.ts';
import { generateGeminiAttackStory } from './geminiService.ts';
import { redactObject, redactText } from './redaction.ts';
import { buildSafeSnapshotElements } from './replayService.ts';
import { buildDeterministicRuleSummary, type StoryInputEvent } from './storyEngine.ts';

const CORRELATION_WINDOW_MS = 6 * 60 * 60 * 1000; // 6 hours same-site same-visitor window
let v2SeedPromise: Promise<void> | null = null;

function extractEventMeta(row: {
  eventId: string;
  eventTime: Date;
  eventType: string;
  targetService: string;
  decoyId: string;
  features: unknown;
}) {
  const f = (row.features ?? {}) as Record<string, unknown>;
  const path = typeof f.path === 'string' ? f.path : '/';
  const method = typeof f.method === 'string' ? f.method : 'GET';
  const exploitMatched = Boolean(f.exploit_matched);
  const exploitType =
    typeof f.exploit_type === 'string' &&
    f.exploit_type.trim() &&
    f.exploit_type.trim().toLowerCase() !== 'none'
      ? f.exploit_type.trim()
      : null;
  const authOutcome = typeof f.auth_outcome === 'string' ? f.auth_outcome : 'none';
  const pathCategory = typeof f.path_category === 'string' ? f.path_category : 'general';
  const isCanaryPath = Boolean(f.is_canary_path) || path.startsWith('/trap/');
  const rawPayload = typeof f.payload_preview === 'string' ? f.payload_preview : '';
  const suspicious =
    exploitMatched ||
    isCanaryPath ||
    authOutcome === 'failed' ||
    pathCategory === 'secrets_canary' ||
    pathCategory === 'admin_auth' ||
    row.eventType !== 'http_request' ||
    Boolean(f.label_hint && f.label_hint !== 'benign' && f.label_hint !== 'neutral');

  const responseStatus =
    typeof f.response_status === 'number'
      ? f.response_status
      : authOutcome === 'failed'
        ? 401
        : exploitMatched
          ? 403
          : isCanaryPath
            ? 200
            : 200;

  return {
    path: redactText(path, 180),
    method: method.toUpperCase().slice(0, 10),
    exploitMatched,
    exploitType,
    authOutcome,
    pathCategory,
    isCanaryPath,
    suspicious,
    responseStatus,
    payloadPreview: redactText(rawPayload, 260),
    redactedFeatures: redactObject(f),
  };
}

function makeSessionIdForEvent(
  websiteKey: string,
  sourcePseudonym: string,
  eventTime: Date,
): string {
  // Stable 30-minute bucket per website + pseudonymized visitor
  const bucket = Math.floor(eventTime.getTime() / (30 * 60 * 1000));
  const raw = `${websiteKey}|${sourcePseudonym}|${bucket}`;
  const digest = crypto.createHash('sha256').update(raw).digest('hex').slice(0, 10);
  return `sess_${digest}`;
}

async function generateNextIncidentId(): Promise<string> {
  const existing = await db.select({ id: incidents.id }).from(incidents);
  let maxNum = 1000;
  for (const row of existing) {
    const m = /^HM-(\d+)$/.exec(row.id);
    if (m) {
      const n = Number.parseInt(m[1], 10);
      if (n > maxNum) maxNum = n;
    }
  }
  return `HM-${maxNum + 1}`;
}

function rowToIncident(row: typeof incidents.$inferSelect): IncidentRecord {
  return {
    id: row.id,
    website_id: row.websiteId,
    website_name: row.websiteName,
    title: row.title,
    short_description: row.shortDescription,
    severity: row.severity as IncidentSeverity,
    status: row.status as IncidentStatus,
    primary_stage: row.primaryStage,
    attack_types: (row.attackTypes as string[]) ?? [],
    source_pseudonym: row.sourcePseudonym,
    session_ids: (row.sessionIds as string[]) ?? [],
    linked_incident_ids: (row.linkedIncidentIds as string[]) ?? [],
    first_seen_at: row.firstSeenAt.toISOString(),
    last_seen_at: row.lastSeenAt.toISOString(),
    event_count: row.eventCount,
    bait_interaction_count: row.baitInteractionCount,
    recommended_decoy: row.recommendedDecoy,
    rule_summary: row.ruleSummary as IncidentRuleSummary,
    created_at: row.createdAt.toISOString(),
    updated_at: row.updatedAt.toISOString(),
  };
}

function rowToExplanation(
  row: typeof aiExplanations.$inferSelect,
): IncidentExplanation {
  return {
    id: row.id,
    incident_id: row.incidentId,
    source: row.source as IncidentExplanation['source'],
    model_version: row.modelVersion,
    narrative: row.narrative,
    observed_facts: (row.observedFacts as string[]) ?? [],
    inferred_interpretations: (row.inferredInterpretations as string[]) ?? [],
    unknown_missing: (row.unknownMissing as string[]) ?? [],
    assessment: row.assessment,
    recommendations: (row.recommendations as string[]) ?? [],
    evidence_event_ids: (row.evidenceEventIds as string[]) ?? [],
    generated_at: row.generatedAt.toISOString(),
  };
}

function rowToNote(row: typeof investigationNotes.$inferSelect): InvestigationNote {
  return {
    id: row.id,
    incident_id: row.incidentId,
    author_email: row.authorEmail,
    author_role: row.authorRole,
    body: row.body,
    note_type: row.noteType as InvestigationNote['note_type'],
    created_at: row.createdAt.toISOString(),
  };
}

async function refreshIncidentRollup(incidentId: string): Promise<void> {
  const incRows = await db
    .select()
    .from(incidents)
    .where(eq(incidents.id, incidentId))
    .limit(1);
  const inc = incRows[0];
  if (!inc) return;

  const links = await db
    .select({ eventId: incidentEvents.eventId })
    .from(incidentEvents)
    .where(eq(incidentEvents.incidentId, incidentId));

  if (!links.length) return;
  const evIds = links.map((l) => l.eventId);

  const [evRows, baitRows, replayRows] = await Promise.all([
    db.select().from(events).where(inArray(events.eventId, evIds)).orderBy(asc(events.eventTime)),
    db
      .select({ baitName: baitInteractions.baitName, eventId: baitInteractions.eventId })
      .from(baitInteractions)
      .where(eq(baitInteractions.incidentId, incidentId)),
    db
      .select({ sessionId: replayEvents.sessionId })
      .from(replayEvents)
      .where(eq(replayEvents.incidentId, incidentId)),
  ]);

  const baitByEvent = new Map<string, string>();
  for (const b of baitRows) {
    if (b.eventId) baitByEvent.set(b.eventId, b.baitName);
  }

  const storyEvents: StoryInputEvent[] = evRows.map((row) => {
    const meta = extractEventMeta(row);
    const baitName = baitByEvent.get(row.eventId) ?? null;
    return {
      eventId: row.eventId,
      eventTime: row.eventTime,
      eventType: row.eventType,
      targetService: row.targetService,
      decoyId: row.decoyId,
      path: meta.path,
      method: meta.method,
      isBaitHit: Boolean(baitName) || meta.isCanaryPath,
      baitName,
      suspicious: meta.suspicious,
      attackType: meta.exploitType,
      sessionId: null,
    };
  });

  const summary = buildDeterministicRuleSummary({
    websiteName: inc.websiteName,
    sourcePseudonym: inc.sourcePseudonym,
    events: storyEvents,
    recommendedDecoy: inc.recommendedDecoy || evRows[evRows.length - 1]?.decoyId || null,
  });

  const sessionIds = Array.from(new Set(replayRows.map((r) => r.sessionId)));
  const firstSeen = evRows[0]?.eventTime ?? inc.firstSeenAt;
  const lastSeen = evRows[evRows.length - 1]?.eventTime ?? inc.lastSeenAt;

  await db
    .update(incidents)
    .set({
      title: summary.title,
      shortDescription: summary.shortDescription,
      severity: summary.severity,
      primaryStage: summary.primaryStage,
      attackTypes: summary.attackTypes,
      sessionIds,
      firstSeenAt: firstSeen,
      lastSeenAt: lastSeen,
      eventCount: evRows.length,
      baitInteractionCount: baitRows.length,
      ruleSummary: summary.ruleSummary,
      updatedAt: new Date(),
    })
    .where(eq(incidents.id, incidentId));

  // Ensure a deterministic rules explanation exists if none recorded yet
  const existingExp = await db
    .select({ id: aiExplanations.id })
    .from(aiExplanations)
    .where(eq(aiExplanations.incidentId, incidentId))
    .limit(1);

  if (existingExp.length === 0) {
    await db.insert(aiExplanations).values({
      id: `exp_${crypto.randomUUID().slice(0, 10)}`,
      incidentId,
      source: 'rules_fallback',
      modelVersion: 'rules-engine-v2.0',
      narrative: summary.ruleSummary.narrative,
      observedFacts: summary.ruleSummary.observed_facts,
      inferredInterpretations: summary.ruleSummary.inferred_interpretations,
      unknownMissing: summary.ruleSummary.unknown_missing,
      assessment: summary.ruleSummary.assessment,
      recommendations: summary.ruleSummary.recommendations,
      evidenceEventIds: summary.ruleSummary.evidence_event_ids,
    });
  }
}

export async function correlateEventToV2(params: {
  eventId: string;
  eventTime: Date;
  websiteId: string | null;
  websiteName: string;
  sourcePseudonym: string;
  decoyId: string;
  targetService: string;
  eventType: string;
  features: Record<string, unknown>;
  selectedDecoy?: string;
  matchedBait?: BaitAssetRecord | null;
  suspiciousOverride?: boolean;
  sessionIdOverride?: string;
}): Promise<{ incidentId: string | null; sessionId: string; baitHit: boolean }> {
  const meta = extractEventMeta({
    eventId: params.eventId,
    eventTime: params.eventTime,
    eventType: params.eventType,
    targetService: params.targetService,
    decoyId: params.decoyId,
    features: params.features,
  });

  const websiteKey = params.websiteId || 'global_trap_gateway';
  const sessionId =
    params.sessionIdOverride ||
    makeSessionIdForEvent(websiteKey, params.sourcePseudonym, params.eventTime);

  const baitAsset =
    params.matchedBait !== undefined
      ? params.matchedBait
      : await findBaitByPath(meta.path, params.websiteId);
  const isBaitHit = Boolean(baitAsset);
  const isSuspicious = Boolean(params.suspiciousOverride || meta.suspicious || isBaitHit);

  // Idempotency check: skip duplicate replay_events for same eventId
  const existingReplay = await db
    .select({ id: replayEvents.id, incidentId: replayEvents.incidentId })
    .from(replayEvents)
    .where(eq(replayEvents.eventId, params.eventId))
    .limit(1);

  if (existingReplay.length > 0) {
    return {
      incidentId: existingReplay[0].incidentId,
      sessionId,
      baitHit: isBaitHit,
    };
  }

  // Upsert session_history
  const existingSession = await db
    .select()
    .from(sessionHistory)
    .where(eq(sessionHistory.sessionId, sessionId))
    .limit(1);

  if (!existingSession[0]) {
    await db
      .insert(sessionHistory)
      .values({
        sessionId,
        websiteId: params.websiteId,
        websiteName: params.websiteName,
        sourcePseudonym: params.sourcePseudonym,
        startedAt: params.eventTime,
        lastEventAt: params.eventTime,
        eventCount: 1,
        suspiciousCount: isSuspicious ? 1 : 0,
        baitHitCount: isBaitHit ? 1 : 0,
        stage: isBaitHit
          ? 'discovery_and_deception'
          : meta.exploitMatched
            ? 'exploitation_attempt'
            : isSuspicious
              ? 'reconnaissance'
              : 'benign_or_normal',
        confidence: isSuspicious ? 0.88 : 0.72,
        selectedDecoy: params.selectedDecoy || params.decoyId,
        recordingLevel: 'snapshot_enabled',
        summaryMetadata: {
          first_path: meta.path,
          last_path: meta.path,
          has_bait: isBaitHit,
        },
      })
      .onConflictDoNothing({ target: sessionHistory.sessionId });
  } else {
    const cur = existingSession[0];
    const startedAt =
      params.eventTime < cur.startedAt ? params.eventTime : cur.startedAt;
    const lastEventAt =
      params.eventTime > cur.lastEventAt ? params.eventTime : cur.lastEventAt;
    await db
      .update(sessionHistory)
      .set({
        startedAt,
        lastEventAt,
        eventCount: cur.eventCount + 1,
        suspiciousCount: cur.suspiciousCount + (isSuspicious ? 1 : 0),
        baitHitCount: cur.baitHitCount + (isBaitHit ? 1 : 0),
        stage: isBaitHit
          ? 'discovery_and_deception'
          : meta.exploitMatched
            ? 'exploitation_attempt'
            : cur.stage,
        selectedDecoy: params.selectedDecoy || cur.selectedDecoy || params.decoyId,
        summaryMetadata: {
          ...(cur.summaryMetadata as Record<string, unknown>),
          last_path: meta.path,
          has_bait: cur.baitHitCount + (isBaitHit ? 1 : 0) > 0,
        },
      })
      .where(eq(sessionHistory.sessionId, sessionId));
  }

  // Correlate suspicious/bait events into an incident scoped strictly by website + pseudonym
  let incidentId: string | null = null;
  if (isSuspicious) {
    const windowStart = new Date(params.eventTime.getTime() - CORRELATION_WINDOW_MS);
    const candidates = await db
      .select()
      .from(incidents)
      .where(
        and(
          eq(incidents.sourcePseudonym, params.sourcePseudonym),
          eq(incidents.websiteName, params.websiteName),
          gte(incidents.lastSeenAt, windowStart),
        ),
      )
      .orderBy(desc(incidents.lastSeenAt))
      .limit(1);

    const candidate = candidates[0];
    if (
      candidate &&
      candidate.status !== 'dismissed' &&
      candidate.websiteId === params.websiteId
    ) {
      incidentId = candidate.id;
    } else {
      incidentId = await generateNextIncidentId();
      const ruleData = buildDeterministicRuleSummary({
        websiteName: params.websiteName,
        sourcePseudonym: params.sourcePseudonym,
        events: [
          {
            eventId: params.eventId,
            eventTime: params.eventTime,
            eventType: params.eventType,
            targetService: params.targetService,
            decoyId: params.decoyId,
            path: meta.path,
            method: meta.method,
            isBaitHit,
            baitName: baitAsset?.name ?? null,
            suspicious: isSuspicious,
            attackType: meta.exploitType,
            sessionId,
          },
        ],
        recommendedDecoy: params.selectedDecoy || params.decoyId,
      });

      await db.insert(incidents).values({
        id: incidentId,
        websiteId: params.websiteId,
        websiteName: params.websiteName,
        title: ruleData.title,
        shortDescription: ruleData.shortDescription,
        severity: ruleData.severity,
        status: 'new',
        primaryStage: ruleData.primaryStage,
        attackTypes: ruleData.attackTypes,
        sourcePseudonym: params.sourcePseudonym,
        sessionIds: [sessionId],
        linkedIncidentIds: [],
        firstSeenAt: params.eventTime,
        lastSeenAt: params.eventTime,
        eventCount: 1,
        baitInteractionCount: isBaitHit ? 1 : 0,
        recommendedDecoy: params.selectedDecoy || params.decoyId,
        ruleSummary: ruleData.ruleSummary,
        createdAt: params.eventTime,
        updatedAt: params.eventTime,
      });
    }

    await db
      .insert(incidentEvents)
      .values({
        incidentId,
        eventId: params.eventId,
        linkedReason: isBaitHit
          ? 'bait_asset_trigger'
          : 'same_website_and_visitor_window',
      })
      .onConflictDoNothing();
  }

  // Record bait interaction if matched
  if (baitAsset) {
    await db.insert(baitInteractions).values({
      id: `bint_${crypto.randomUUID().slice(0, 10)}`,
      baitAssetId: baitAsset.id,
      baitName: baitAsset.name,
      assetType: baitAsset.asset_type,
      trackingToken: baitAsset.tracking_token,
      websiteId: params.websiteId,
      websiteName: params.websiteName,
      incidentId,
      sessionId,
      eventId: params.eventId,
      sourcePseudonym: params.sourcePseudonym,
      requestPath: meta.path,
      requestMethod: meta.method,
      requestCategory: baitAsset.asset_type,
      redactedSummary: redactText(`${meta.method} ${meta.path} — ${params.eventType}`, 180),
      triggeredAt: params.eventTime,
    });

    await db
      .update(baitAssets)
      .set({
        triggerCount: sql`${baitAssets.triggerCount} + 1`,
        lastTriggeredAt: params.eventTime,
        updatedAt: new Date(),
      })
      .where(eq(baitAssets.id, baitAsset.id));
  }

  // Persist replay frame + sanitized Level 3 visual reconstruction snapshot
  const seqCount = await db
    .select({ count: sql<number>`count(*)::int` })
    .from(replayEvents)
    .where(eq(replayEvents.sessionId, sessionId));
  const seqOrder = (seqCount[0]?.count ?? 0) + 1;

  const replayEventId = `rpl_${crypto.randomUUID().slice(0, 10)}`;
  const redactedPayload = {
    payload_preview: meta.payloadPreview,
    auth_outcome: meta.authOutcome,
    path_category: meta.pathCategory,
    target_service: params.targetService,
    event_type: params.eventType,
    decoy_id: params.selectedDecoy || params.decoyId,
  };

  await db.insert(replayEvents).values({
    id: replayEventId,
    sessionId,
    incidentId,
    eventId: params.eventId,
    websiteId: params.websiteId,
    websiteName: params.websiteName,
    sourcePseudonym: params.sourcePseudonym,
    seqOrder,
    timestamp: params.eventTime,
    method: meta.method,
    path: meta.path,
    responseStatus: meta.responseStatus,
    classification: isBaitHit
      ? 'bait_trigger'
      : isSuspicious
        ? 'suspicious'
        : 'normal',
    attackType: meta.exploitType ?? (isSuspicious ? params.eventType : null),
    isBaitHit,
    baitAssetId: baitAsset?.id ?? null,
    baitName: baitAsset?.name ?? null,
    pageTitle: isBaitHit && baitAsset ? baitAsset.name : meta.path,
    redactedPayload,
    metadata: {
      website_name: params.websiteName,
      recording_source: 'event_pipeline_v2',
      redacted: true,
    },
  });

  const snapshotElements = buildSafeSnapshotElements({
    path: meta.path,
    method: meta.method,
    responseStatus: meta.responseStatus,
    classification: isBaitHit ? 'bait_trigger' : isSuspicious ? 'suspicious' : 'normal',
    attackType: meta.exploitType ?? (isSuspicious ? params.eventType : null),
    isBaitHit,
    baitName: baitAsset?.name ?? null,
    websiteName: params.websiteName,
    redactedPayload,
  });

  await db.insert(replaySnapshots).values({
    id: `snp_${crypto.randomUUID().slice(0, 10)}`,
    replayEventId,
    sessionId,
    snapshotTitle: isBaitHit && baitAsset ? `Bait: ${baitAsset.name}` : meta.path,
    routePath: meta.path,
    sanitizedElements: snapshotElements,
    capturedAt: params.eventTime,
  });

  if (incidentId) {
    await refreshIncidentRollup(incidentId);
  }

  return { incidentId, sessionId, baitHit: isBaitHit };
}

export async function ensureV2Seeded(): Promise<void> {
  if (v2SeedPromise) return v2SeedPromise;
  v2SeedPromise = (async () => {
    await ensureBuiltinBaitsSeeded();

    // Check whether existing events still need correlation into replay_events
    const [existingEvents, existingReplays] = await Promise.all([
      db.select().from(events).orderBy(asc(events.eventTime)),
      db.select({ eventId: replayEvents.eventId }).from(replayEvents),
    ]);

    const mappedEventIds = new Set(
      existingReplays.map((r) => r.eventId).filter((v): v is string => Boolean(v)),
    );

    const missing = existingEvents.filter((e) => !mappedEventIds.has(e.eventId));
    for (const ev of missing) {
      await correlateEventToV2({
        eventId: ev.eventId,
        eventTime: ev.eventTime,
        websiteId: ev.websiteId,
        websiteName: ev.websiteName || 'Live Canary Trap Gateway',
        sourcePseudonym: ev.sourcePseudonym,
        decoyId: ev.decoyId,
        targetService: ev.targetService,
        eventType: ev.eventType,
        features: (ev.features as Record<string, unknown>) ?? {},
      });
    }
  })().finally(() => {
    v2SeedPromise = null;
  });

  return v2SeedPromise;
}

export async function listIncidents(filters?: {
  search?: string;
  websiteId?: string;
  severity?: string;
  status?: string;
  attackType?: string;
  dateFrom?: string;
  dateTo?: string;
  limit?: number;
  offset?: number;
}): Promise<{ items: IncidentRecord[]; total: number }> {
  const rows = await db.select().from(incidents).orderBy(desc(incidents.lastSeenAt));
  let items = rows.map(rowToIncident);

  if (filters?.websiteId && filters.websiteId !== 'all') {
    items = items.filter((i) =>
      filters.websiteId === 'global'
        ? i.website_id === null
        : i.website_id === filters.websiteId,
    );
  }
  if (filters?.severity && filters.severity !== 'all') {
    items = items.filter((i) => i.severity === filters.severity);
  }
  if (filters?.status && filters.status !== 'all') {
    items = items.filter((i) => i.status === filters.status);
  }
  if (filters?.attackType && filters.attackType !== 'all') {
    items = items.filter((i) => i.attack_types.includes(filters.attackType!));
  }
  if (filters?.dateFrom) {
    const fromMs = Date.parse(filters.dateFrom);
    if (!Number.isNaN(fromMs)) {
      items = items.filter((i) => Date.parse(i.last_seen_at) >= fromMs);
    }
  }
  if (filters?.dateTo) {
    const toMs = Date.parse(filters.dateTo);
    if (!Number.isNaN(toMs)) {
      items = items.filter((i) => Date.parse(i.first_seen_at) <= toMs + 86_400_000);
    }
  }
  if (filters?.search?.trim()) {
    const q = filters.search.trim().toLowerCase();
    items = items.filter(
      (i) =>
        i.id.toLowerCase().includes(q) ||
        i.title.toLowerCase().includes(q) ||
        i.short_description.toLowerCase().includes(q) ||
        i.website_name.toLowerCase().includes(q) ||
        i.source_pseudonym.toLowerCase().includes(q) ||
        i.attack_types.some((t) => t.toLowerCase().includes(q)),
    );
  }

  const total = items.length;
  const offset = Math.max(0, filters?.offset ?? 0);
  const limit = Math.max(1, Math.min(200, filters?.limit ?? 50));
  return {
    items: items.slice(offset, offset + limit),
    total,
  };
}

export async function getIncidentDetail(
  incidentId: string,
): Promise<IncidentDetailPayload | null> {
  const rows = await db
    .select()
    .from(incidents)
    .where(eq(incidents.id, incidentId))
    .limit(1);
  const row = rows[0];
  if (!row) return null;

  const [links, noteRows, expRows, baitRows, replayRows] = await Promise.all([
    db
      .select()
      .from(incidentEvents)
      .where(eq(incidentEvents.incidentId, incidentId)),
    db
      .select()
      .from(investigationNotes)
      .where(eq(investigationNotes.incidentId, incidentId))
      .orderBy(desc(investigationNotes.createdAt)),
    db
      .select()
      .from(aiExplanations)
      .where(eq(aiExplanations.incidentId, incidentId))
      .orderBy(desc(aiExplanations.generatedAt)),
    db
      .select()
      .from(baitInteractions)
      .where(eq(baitInteractions.incidentId, incidentId))
      .orderBy(desc(baitInteractions.triggeredAt)),
    db
      .select({
        eventId: replayEvents.eventId,
        sessionId: replayEvents.sessionId,
      })
      .from(replayEvents)
      .where(eq(replayEvents.incidentId, incidentId)),
  ]);

  const reasonByEvent = new Map(links.map((l) => [l.eventId, l.linkedReason]));
  const sessionByEvent = new Map(
    replayRows
      .filter((r) => r.eventId)
      .map((r) => [r.eventId as string, r.sessionId]),
  );
  const baitByEvent = new Map(
    baitRows
      .filter((b) => b.eventId)
      .map((b) => [b.eventId as string, b.baitName]),
  );

  let eventDetails: IncidentEventDetail[] = [];
  if (links.length > 0) {
    const evRows = await db
      .select()
      .from(events)
      .where(inArray(events.eventId, links.map((l) => l.eventId)))
      .orderBy(asc(events.eventTime));

    eventDetails = evRows.map((ev) => {
      const meta = extractEventMeta(ev);
      const baitName = baitByEvent.get(ev.eventId) ?? null;
      return {
        event_id: ev.eventId,
        event_time: ev.eventTime.toISOString(),
        website_id: ev.websiteId,
        website_name: ev.websiteName,
        source_label: ev.sourceLabel,
        source_pseudonym: ev.sourcePseudonym,
        decoy_id: ev.decoyId,
        target_service: ev.targetService,
        event_type: ev.eventType,
        linked_reason: reasonByEvent.get(ev.eventId) ?? 'same_website_and_visitor_window',
        session_id: sessionByEvent.get(ev.eventId) ?? null,
        path: meta.path,
        method: meta.method,
        is_bait_hit: Boolean(baitName) || meta.isCanaryPath,
        bait_name: baitName,
        redacted_features: meta.redactedFeatures,
      };
    });
  }

  const incident = rowToIncident(row);
  let linkedIncidents: IncidentDetailPayload['linked_incidents'] = [];
  if (incident.linked_incident_ids.length > 0) {
    const linkedRows = await db
      .select({
        id: incidents.id,
        title: incidents.title,
        severity: incidents.severity,
        status: incidents.status,
        websiteName: incidents.websiteName,
        sourcePseudonym: incidents.sourcePseudonym,
      })
      .from(incidents)
      .where(inArray(incidents.id, incident.linked_incident_ids));
    linkedIncidents = linkedRows.map((l) => ({
      id: l.id,
      title: l.title,
      severity: l.severity as IncidentSeverity,
      status: l.status as IncidentStatus,
      website_name: l.websiteName,
      source_pseudonym: l.sourcePseudonym,
    }));
  }

  const explanationHistory = expRows.map(rowToExplanation);
  const baitInteractionRecords: BaitInteractionRecord[] = baitRows.map((b) => ({
    id: b.id,
    bait_asset_id: b.baitAssetId,
    bait_name: b.baitName,
    asset_type: b.assetType,
    tracking_token: b.trackingToken,
    website_id: b.websiteId,
    website_name: b.websiteName,
    incident_id: b.incidentId,
    session_id: b.sessionId,
    event_id: b.eventId,
    source_pseudonym: b.sourcePseudonym,
    request_path: b.requestPath,
    request_method: b.requestMethod,
    request_category: b.requestCategory,
    redacted_summary: b.redactedSummary,
    triggered_at: b.triggeredAt.toISOString(),
  }));

  return {
    incident,
    events: eventDetails,
    bait_interactions: baitInteractionRecords,
    notes: noteRows.map(rowToNote),
    explanation: explanationHistory[0] ?? null,
    explanation_history: explanationHistory,
    linked_incidents: linkedIncidents,
  };
}

export async function updateIncident(
  incidentId: string,
  patch: {
    status?: IncidentStatus;
    linkIncidentId?: string;
    unlinkIncidentId?: string;
    reason?: string;
    actorEmail: string;
    actorRole: string;
  },
): Promise<IncidentRecord | null> {
  const existingRows = await db
    .select()
    .from(incidents)
    .where(eq(incidents.id, incidentId))
    .limit(1);
  const existing = existingRows[0];
  if (!existing) return null;

  let nextStatus = existing.status as IncidentStatus;
  if (
    patch.status &&
    ['new', 'investigating', 'resolved', 'dismissed'].includes(patch.status)
  ) {
    nextStatus = patch.status;
    if (nextStatus !== existing.status) {
      await db.insert(investigationNotes).values({
        id: `note_${crypto.randomUUID().slice(0, 10)}`,
        incidentId,
        authorEmail: patch.actorEmail,
        authorRole: patch.actorRole,
        body: `Status changed from ${existing.status} to ${nextStatus}.`,
        noteType: 'status_change',
      });
    }
  }

  let linkedIds = new Set<string>((existing.linkedIncidentIds as string[]) ?? []);
  if (patch.linkIncidentId && patch.linkIncidentId !== incidentId) {
    const targetRows = await db
      .select({ id: incidents.id })
      .from(incidents)
      .where(eq(incidents.id, patch.linkIncidentId))
      .limit(1);
    if (!targetRows[0]) {
      throw new Error(`Incident ${patch.linkIncidentId} does not exist.`);
    }
    if (!linkedIds.has(patch.linkIncidentId)) {
      linkedIds.add(patch.linkIncidentId);
      await db.insert(investigationNotes).values({
        id: `note_${crypto.randomUUID().slice(0, 10)}`,
        incidentId,
        authorEmail: patch.actorEmail,
        authorRole: patch.actorRole,
        body: `Manually linked to ${patch.linkIncidentId}${patch.reason ? ` — Reason: ${redactText(patch.reason, 220)}` : ' (analyst review).' }`,
        noteType: 'manual_link',
      });
    }
  }
  if (patch.unlinkIncidentId) {
    linkedIds.delete(patch.unlinkIncidentId);
  }

  const [updated] = await db
    .update(incidents)
    .set({
      status: nextStatus,
      linkedIncidentIds: Array.from(linkedIds),
      updatedAt: new Date(),
    })
    .where(eq(incidents.id, incidentId))
    .returning();

  return updated ? rowToIncident(updated) : null;
}

export async function addInvestigationNote(params: {
  incidentId: string;
  authorEmail: string;
  authorRole: string;
  body: string;
}): Promise<InvestigationNote> {
  const cleanBody = redactText(params.body.trim(), 1200);
  if (!cleanBody) {
    throw new Error('Note body cannot be empty.');
  }
  const [created] = await db
    .insert(investigationNotes)
    .values({
      id: `note_${crypto.randomUUID().slice(0, 10)}`,
      incidentId: params.incidentId,
      authorEmail: params.authorEmail,
      authorRole: params.authorRole,
      body: cleanBody,
      noteType: 'comment',
    })
    .returning();
  return rowToNote(created);
}

export async function generateAndSaveIncidentExplanation(params: {
  incidentId: string;
  mode: 'ai' | 'rules';
}): Promise<{ explanation: IncidentExplanation; fallbackReason?: string }> {
  const detail = await getIncidentDetail(params.incidentId);
  if (!detail) {
    throw new Error('Incident not found.');
  }

  const { incident, events: evList } = detail;

  if (params.mode === 'ai') {
    const geminiRes = await generateGeminiAttackStory({
      incident_id: incident.id,
      website_name: incident.website_name,
      severity: incident.severity,
      primary_stage: incident.primary_stage,
      source_pseudonym: incident.source_pseudonym,
      event_count: incident.event_count,
      bait_interaction_count: incident.bait_interaction_count,
      attack_types: incident.attack_types,
      recommended_decoy: incident.recommended_decoy,
      first_seen_at: incident.first_seen_at,
      last_seen_at: incident.last_seen_at,
      observed_events: evList.slice(0, 25).map((e) => ({
        event_id: e.event_id,
        timestamp: e.event_time,
        method: e.method,
        path: redactText(e.path, 120),
        event_type: e.event_type,
        is_bait_hit: e.is_bait_hit,
        bait_name: e.bait_name,
      })),
      baseline_missing: incident.rule_summary.unknown_missing,
    });

    if (geminiRes.ok) {
      const [created] = await db
        .insert(aiExplanations)
        .values({
          id: `exp_${crypto.randomUUID().slice(0, 10)}`,
          incidentId: incident.id,
          source: 'gemini_ai',
          modelVersion: geminiRes.modelVersion,
          narrative: geminiRes.output.narrative,
          observedFacts: geminiRes.output.observed_facts,
          inferredInterpretations: geminiRes.output.inferred_interpretations,
          unknownMissing: geminiRes.output.unknown_missing,
          assessment: geminiRes.output.assessment,
          recommendations: geminiRes.output.recommendations,
          evidenceEventIds: geminiRes.output.evidence_event_ids,
        })
        .returning();
      return { explanation: rowToExplanation(created) };
    }

    // Transparent rules-based fallback when Gemini is unavailable
    const [fallback] = await db
      .insert(aiExplanations)
      .values({
        id: `exp_${crypto.randomUUID().slice(0, 10)}`,
        incidentId: incident.id,
        source: 'rules_fallback',
        modelVersion: 'rules-engine-v2.0',
        narrative: incident.rule_summary.narrative,
        observedFacts: incident.rule_summary.observed_facts,
        inferredInterpretations: incident.rule_summary.inferred_interpretations,
        unknownMissing: incident.rule_summary.unknown_missing,
        assessment: incident.rule_summary.assessment,
        recommendations: incident.rule_summary.recommendations,
        evidenceEventIds: incident.rule_summary.evidence_event_ids,
      })
      .returning();

    return {
      explanation: rowToExplanation(fallback),
      fallbackReason: geminiRes.reason,
    };
  }

  const [created] = await db
    .insert(aiExplanations)
    .values({
      id: `exp_${crypto.randomUUID().slice(0, 10)}`,
      incidentId: incident.id,
      source: 'rules_fallback',
      modelVersion: 'rules-engine-v2.0',
      narrative: incident.rule_summary.narrative,
      observedFacts: incident.rule_summary.observed_facts,
      inferredInterpretations: incident.rule_summary.inferred_interpretations,
      unknownMissing: incident.rule_summary.unknown_missing,
      assessment: incident.rule_summary.assessment,
      recommendations: incident.rule_summary.recommendations,
      evidenceEventIds: incident.rule_summary.evidence_event_ids,
    })
    .returning();

  return { explanation: rowToExplanation(created) };
}

export async function getV2OverviewSnapshot(): Promise<V2OverviewSnapshot> {
  const [incRows, baitRows, recentHits, replayCountRes] = await Promise.all([
    db.select().from(incidents).orderBy(desc(incidents.lastSeenAt)),
    db.select().from(baitAssets),
    listBaitInteractions(6),
    db.select({ count: sql<number>`count(*)::int` }).from(sessionHistory),
  ]);

  const allIncidents = incRows.map(rowToIncident);
  const openIncidents = allIncidents.filter(
    (i) => i.status === 'new' || i.status === 'investigating',
  );
  const newIncidents = allIncidents.filter((i) => i.status === 'new');
  const highPriority = openIncidents.filter(
    (i) => i.severity === 'high' || i.severity === 'critical',
  );

  const activeBaits = baitRows.filter((b) => b.status === 'active').length;
  const triggeredBaits = baitRows.filter((b) => b.triggerCount > 0).length;
  const totalBaitHits = baitRows.reduce((sum, b) => sum + b.triggerCount, 0);

  return {
    open_incidents: openIncidents.length,
    new_incidents: newIncidents.length,
    high_priority_incidents: highPriority.length,
    total_baits: baitRows.length,
    active_baits: activeBaits,
    triggered_baits: triggeredBaits,
    total_bait_hits: totalBaitHits,
    recorded_replays: replayCountRes[0]?.count ?? 0,
    recent_incidents: allIncidents.slice(0, 5),
    recent_bait_hits: recentHits,
  };
}
