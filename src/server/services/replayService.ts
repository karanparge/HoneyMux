import { asc, desc, eq, inArray } from 'drizzle-orm';
import { db } from '../../db/index.ts';
import {
  incidents,
  replayEvents,
  replaySnapshots,
  sessionHistory,
} from '../../db/schema.ts';
import type {
  RecordingLevel,
  ReplayDetailPayload,
  ReplayEventFrame,
  ReplaySnapshotRecord,
  SanitizedSnapshotElement,
  SessionReplaySummary,
} from '../../types/v2.ts';
import { redactText } from './redaction.ts';

export function buildSafeSnapshotElements(params: {
  path: string;
  method: string;
  responseStatus: number;
  classification: string;
  attackType: string | null;
  isBaitHit: boolean;
  baitName: string | null;
  websiteName: string;
  redactedPayload: Record<string, unknown>;
}): SanitizedSnapshotElement[] {
  const elements: SanitizedSnapshotElement[] = [
    {
      kind: 'heading',
      label: 'Target Route',
      value: `${params.method} ${redactText(params.path, 120)}`,
      tone: params.isBaitHit
        ? 'warning'
        : params.classification === 'suspicious'
          ? 'danger'
          : 'neutral',
    },
    {
      kind: 'status_row',
      label: 'Recorded Response',
      value: `HTTP ${params.responseStatus} · ${params.classification.toUpperCase()}`,
      tone: params.responseStatus >= 400 ? 'danger' : 'teal',
    },
    {
      kind: 'text',
      label: 'Monitored Target',
      value: params.websiteName,
      tone: 'neutral',
    },
  ];

  if (params.isBaitHit && params.baitName) {
    elements.push({
      kind: 'bait_marker',
      label: 'Digital Bait Triggered',
      value: `Synthetic canary "${params.baitName}" served controlled decoy content.`,
      tone: 'warning',
    });
  }

  if (params.attackType) {
    elements.push({
      kind: 'banner',
      label: 'Detection Trigger',
      value: params.attackType.replace(/_/g, ' '),
      tone: 'danger',
    });
  }

  const payloadPreview = params.redactedPayload.payload_preview;
  if (typeof payloadPreview === 'string' && payloadPreview.trim()) {
    elements.push({
      kind: 'code_preview',
      label: 'Redacted Request Preview',
      value: redactText(payloadPreview, 240),
      tone: 'neutral',
    });
  }

  const authOutcome = params.redactedPayload.auth_outcome;
  if (typeof authOutcome === 'string' && authOutcome !== 'none') {
    elements.push({
      kind: 'field',
      label: 'Auth Outcome',
      value: authOutcome,
      tone: authOutcome === 'failed' ? 'danger' : 'neutral',
    });
  }

  return elements;
}

export async function listSessionReplays(filters?: {
  websiteId?: string;
  onlySuspicious?: boolean;
  onlyBait?: boolean;
  search?: string;
}): Promise<SessionReplaySummary[]> {
  const sessions = await db
    .select()
    .from(sessionHistory)
    .orderBy(desc(sessionHistory.lastEventAt))
    .limit(200);

  if (!sessions.length) return [];

  const sessionIds = sessions.map((s) => s.sessionId);

  const [eventRows, snapRows, incRows] = await Promise.all([
    db
      .select({
        sessionId: replayEvents.sessionId,
        incidentId: replayEvents.incidentId,
      })
      .from(replayEvents)
      .where(inArray(replayEvents.sessionId, sessionIds)),
    db
      .select({
        sessionId: replaySnapshots.sessionId,
      })
      .from(replaySnapshots)
      .where(inArray(replaySnapshots.sessionId, sessionIds)),
    db
      .select({
        id: incidents.id,
        title: incidents.title,
      })
      .from(incidents),
  ]);

  const incidentTitleMap = new Map(incRows.map((i) => [i.id, i.title]));
  const sessionIncidentMap = new Map<string, string>();
  for (const row of eventRows) {
    if (row.incidentId && !sessionIncidentMap.has(row.sessionId)) {
      sessionIncidentMap.set(row.sessionId, row.incidentId);
    }
  }

  const snapshotCounts = new Map<string, number>();
  for (const s of snapRows) {
    snapshotCounts.set(s.sessionId, (snapshotCounts.get(s.sessionId) || 0) + 1);
  }

  let result: SessionReplaySummary[] = sessions.map((s) => {
    const incidentId = sessionIncidentMap.get(s.sessionId) ?? null;
    const snapCount = snapshotCounts.get(s.sessionId) || 0;
    const level: RecordingLevel =
      snapCount > 0 ? 'snapshot_enabled' : (s.recordingLevel as RecordingLevel);
    return {
      session_id: s.sessionId,
      website_id: s.websiteId,
      website_name: s.websiteName,
      source_pseudonym: s.sourcePseudonym,
      started_at: s.startedAt.toISOString(),
      last_event_at: s.lastEventAt.toISOString(),
      event_count: s.eventCount,
      suspicious_count: s.suspiciousCount,
      bait_hit_count: s.baitHitCount,
      stage: s.stage,
      confidence: s.confidence,
      selected_decoy: s.selectedDecoy,
      recording_level: level,
      incident_id: incidentId,
      incident_title: incidentId ? incidentTitleMap.get(incidentId) ?? null : null,
      snapshot_count: snapCount,
    };
  });

  if (filters?.websiteId && filters.websiteId !== 'all') {
    result = result.filter((r) => r.website_id === filters.websiteId);
  }
  if (filters?.onlySuspicious) {
    result = result.filter((r) => r.suspicious_count > 0);
  }
  if (filters?.onlyBait) {
    result = result.filter((r) => r.bait_hit_count > 0);
  }
  if (filters?.search?.trim()) {
    const q = filters.search.trim().toLowerCase();
    result = result.filter(
      (r) =>
        r.session_id.toLowerCase().includes(q) ||
        r.source_pseudonym.toLowerCase().includes(q) ||
        r.website_name.toLowerCase().includes(q) ||
        (r.incident_id?.toLowerCase().includes(q) ?? false),
    );
  }

  return result;
}

export async function getReplayDetail(
  sessionId: string,
): Promise<ReplayDetailPayload | null> {
  const sessionRows = await db
    .select()
    .from(sessionHistory)
    .where(eq(sessionHistory.sessionId, sessionId))
    .limit(1);

  const s = sessionRows[0];
  if (!s) return null;

  const [frames, snaps] = await Promise.all([
    db
      .select()
      .from(replayEvents)
      .where(eq(replayEvents.sessionId, sessionId))
      .orderBy(asc(replayEvents.seqOrder), asc(replayEvents.timestamp)),
    db
      .select()
      .from(replaySnapshots)
      .where(eq(replaySnapshots.sessionId, sessionId))
      .orderBy(asc(replaySnapshots.capturedAt)),
  ]);

  const incidentId = frames.find((f) => f.incidentId)?.incidentId ?? null;
  let incidentTitle: string | null = null;
  if (incidentId) {
    const inc = await db
      .select({ title: incidents.title })
      .from(incidents)
      .where(eq(incidents.id, incidentId))
      .limit(1);
    incidentTitle = inc[0]?.title ?? null;
  }

  const level: RecordingLevel =
    snaps.length > 0 ? 'snapshot_enabled' : (s.recordingLevel as RecordingLevel);

  const missingInfo: string[] = [
    'This is an offline reconstruction from recorded metadata, not a video screen recording.',
    'Passwords, cookies, authorization headers, and sensitive tokens are redacted before storage.',
  ];
  if (snaps.length === 0) {
    missingInfo.push(
      'No sanitized visual snapshots were recorded for this session; timeline playback remains available.',
    );
  }

  const eventFrames: ReplayEventFrame[] = frames.map((f) => ({
    id: f.id,
    session_id: f.sessionId,
    incident_id: f.incidentId,
    event_id: f.eventId,
    website_id: f.websiteId,
    website_name: f.websiteName,
    source_pseudonym: f.sourcePseudonym,
    seq_order: f.seqOrder,
    timestamp: f.timestamp.toISOString(),
    method: f.method,
    path: f.path,
    response_status: f.responseStatus,
    classification: f.classification,
    attack_type: f.attackType,
    is_bait_hit: f.isBaitHit,
    bait_asset_id: f.baitAssetId,
    bait_name: f.baitName,
    page_title: f.pageTitle,
    redacted_payload: f.redactedPayload as Record<string, unknown>,
    metadata: f.metadata as Record<string, unknown>,
  }));

  const snapshotRecords: ReplaySnapshotRecord[] = snaps.map((sn) => ({
    id: sn.id,
    replay_event_id: sn.replayEventId,
    session_id: sn.sessionId,
    snapshot_title: sn.snapshotTitle,
    route_path: sn.routePath,
    sanitized_elements: sn.sanitizedElements as SanitizedSnapshotElement[],
    captured_at: sn.capturedAt.toISOString(),
  }));

  return {
    session: {
      session_id: s.sessionId,
      website_id: s.websiteId,
      website_name: s.websiteName,
      source_pseudonym: s.sourcePseudonym,
      started_at: s.startedAt.toISOString(),
      last_event_at: s.lastEventAt.toISOString(),
      event_count: s.eventCount,
      suspicious_count: s.suspiciousCount,
      bait_hit_count: s.baitHitCount,
      stage: s.stage,
      confidence: s.confidence,
      selected_decoy: s.selectedDecoy,
      recording_level: level,
      incident_id: incidentId,
      incident_title: incidentTitle,
      snapshot_count: snaps.length,
    },
    events: eventFrames,
    snapshots: snapshotRecords,
    missing_information: missingInfo,
  };
}
