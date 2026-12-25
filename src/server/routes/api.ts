import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { Router, type Response } from 'express';
import { desc, eq } from 'drizzle-orm';
import JSZip from 'jszip';
import { z } from 'zod';
import { db } from '../../db/index.ts';
import {
  aiExplanations,
  allowedOperators,
  baitAssets,
  baitInteractions,
  consistencyChecks,
  contextHistory,
  decoyInteractions,
  evaluationRuns,
  events,
  incidentEvents,
  incidents,
  investigationNotes,
  mlModels,
  policyConfigs,
  replayEvents,
  replaySnapshots,
  securityAlerts,
  selectionDecisions,
  selfAuditRuns,
  sessionHistory,
  users,
  websites,
} from '../../db/schema.ts';
import { getOwnerAdminEmail, requireAuth, requireRole, type AuthRequest } from '../../middleware/auth.ts';
import { createRateLimiter } from '../../middleware/rateLimit.ts';
import type {
  ContextSnapshot,
  PolicyConfig,
  ProfilerMode,
  TrafficTimelinePoint,
} from '../../types/deception.ts';
import { bumpContextVersion } from '../../engine/contextRegistry.ts';
import { buildSessions } from '../../engine/sessionManager.ts';
import { profileBehaviour } from '../../engine/behaviourProfiler.ts';
import { normalizeWeights, selectHoneypot, POLICY_VERSION } from '../../engine/selectionPolicy.ts';
import {
  getMLStatusSummary,
  trainAllModels,
} from '../../engine/mlModel.ts';
import { trainFromCsvDataset } from '../../engine/csvTrainer.ts';
import { generateSyntheticEvents } from '../../engine/syntheticGenerator.ts';
import { evaluateDecoyConsistency } from '../../engine/consistencyEngine.ts';
import { evaluationToCsv, runEvaluationSuite } from '../../engine/evaluator.ts';
import { REPORT_COMPLIANCE_MATRIX } from '../../engine/reportCompliance.ts';
import {
  generateIntegrationKey,
  isPseudonymSaltPersistent,
  verifyHashedKey,
} from '../crypto.ts';
import {
  appendDecisionTransactionally,
  runStoredTamperSelfTest,
  verifyStoredAuditChain,
} from '../services/auditService.ts';
import { probeDecoysLive } from '../services/healthProber.ts';
import {
  ensureSeeded,
  getDecisions,
  ingestEventAndEvaluate,
  loadActiveContext,
  loadActiveMlBundle,
  loadActivePolicy,
  loadContextHistoryList,
  loadEvents,
  persistMlBundle,
  rowToWebsite,
  runConsistencyAndPersist,
  runPipelineForAllSessions,
  runSelfAuditAndPersist,
} from '../services/pipelineService.ts';
import { getV2OverviewSnapshot } from '../services/v2PipelineService.ts';
import { v2AuthRouter, v2PublicRouter } from './v2Api.ts';

export const apiRouter = Router();

const ingestLimiter = createRateLimiter({ windowMs: 60_000, maxRequests: 90 });
const mutationLimiter = createRateLimiter({ windowMs: 60_000, maxRequests: 45 });

const websiteCreateSchema = z.object({
  name: z.string().trim().min(2).max(80),
  domain: z.string().trim().min(3).max(160),
  environment: z.enum(['production_demo', 'staging', 'local_lab']).optional(),
  assigned_decoys: z.array(z.string().trim().min(1).max(60)).min(1).max(8).optional(),
});

const ingestSiteSchema = z.object({
  path: z.string().trim().min(1).max(180).default('/'),
  method: z.string().trim().min(1).max(12).default('GET'),
  payload: z.string().max(500).optional(),
  source_ip: z.string().max(64).optional(),
  auth_outcome: z.enum(['none', 'failed', 'success']).optional(),
  command_family: z.string().max(60).optional(),
  event_type: z.string().max(100).optional(),
  origin_mismatch: z.boolean().optional(),
  csrf_valid: z.boolean().optional(),
});

const csvTrainSchema = z.object({
  csv: z.string().min(40).max(2_000_000),
  dataset_label: z.string().trim().min(1).max(80).optional(),
});

function parseProfilerMode(v: unknown): ProfilerMode {
  if (v === 'logreg_ml_v1' || v === 'rule_engine_v1') return v;
  return 'gbdt_lightgbm_v1';
}

function buildTrafficTimeline(evList: Awaited<ReturnType<typeof loadEvents>>): TrafficTimelinePoint[] {
  const now = Date.now();
  const buckets = new Map<string, { normal: number; suspicious: number; exploits: number }>();
  for (let i = 9; i >= 0; i -= 1) {
    const t = new Date(now - i * 3 * 60 * 1000);
    const label = `${String(t.getUTCHours()).padStart(2, '0')}:${String(Math.floor(t.getUTCMinutes() / 3) * 3).padStart(2, '0')}`;
    if (!buckets.has(label)) buckets.set(label, { normal: 0, suspicious: 0, exploits: 0 });
  }
  for (const ev of evList) {
    const t = new Date(ev.event_time);
    const label = `${String(t.getUTCHours()).padStart(2, '0')}:${String(Math.floor(t.getUTCMinutes() / 3) * 3).padStart(2, '0')}`;
    const entry = buckets.get(label) || { normal: 0, suspicious: 0, exploits: 0 };
    if (ev.features.exploit_indicator) {
      entry.exploits += 1;
      entry.suspicious += 1;
    } else if (
      ev.features.auth_outcome === 'failed' ||
      ev.features.command_family !== 'none' ||
      ev.features.event_stage_hint === 'reconnaissance' ||
      ev.features.path_category === 'secrets_canary'
    ) {
      entry.suspicious += 1;
    } else {
      entry.normal += 1;
    }
    buckets.set(label, entry);
  }
  return Array.from(buckets.entries())
    .slice(-10)
    .map(([label, counts]) => ({ label, ...counts }));
}

function listFilesRecursive(dirPath: string, baseDir: string): string[] {
  if (!fs.existsSync(dirPath)) return [];
  const entries = fs.readdirSync(dirPath, { withFileTypes: true });
  const files: string[] = [];
  for (const e of entries) {
    if (e.name === '__pycache__' || e.name.endsWith('.pyc')) continue;
    const full = path.join(dirPath, e.name);
    if (e.isDirectory()) {
      files.push(...listFilesRecursive(full, baseDir));
    } else {
      files.push(path.relative(baseDir, full));
    }
  }
  return files;
}

// ===========================================================================
// 1. Public Webhook Ingestion (authenticated via hashed X-Aegis-Key header)
// ===========================================================================
apiRouter.post('/ingest/site', ingestLimiter, async (req, res) => {
  try {
    await ensureSeeded();
    const headerKey = typeof req.headers['x-aegis-key'] === 'string' ? req.headers['x-aegis-key'].trim() : '';
    if (!headerKey) {
      res.status(401).json({ error: 'Missing X-Aegis-Key header.' });
      return;
    }
    const parsed = ingestSiteSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid telemetry payload.', details: parsed.error.flatten() });
      return;
    }

    const allSites = await db.select().from(websites);
    const matchedSite = allSites.find((s) => verifyHashedKey(headerKey, s.integrationKeyHash));
    if (!matchedSite) {
      res.status(401).json({ error: 'Invalid or revoked integration key.' });
      return;
    }
    if (!matchedSite.monitoringEnabled) {
      res.status(202).json({ status: 'ignored', reason: 'Monitoring paused for website.' });
      return;
    }

    const sourceIp =
      parsed.data.source_ip ||
      (typeof req.headers['x-forwarded-for'] === 'string'
        ? req.headers['x-forwarded-for'].split(',')[0].trim()
        : req.socket.remoteAddress || '127.0.0.1');

    const result = await ingestEventAndEvaluate({
      websiteId: matchedSite.id,
      websiteName: matchedSite.name,
      sourceLabel: 'aegis_middleware',
      sourceIp,
      path: parsed.data.path,
      method: parsed.data.method,
      payload: parsed.data.payload,
      authOutcome: parsed.data.auth_outcome,
      commandFamily: parsed.data.command_family,
      eventType: parsed.data.event_type,
      originMismatch: parsed.data.origin_mismatch,
      csrfValid: parsed.data.csrf_valid,
      decoyId: ((matchedSite.assignedDecoys as string[])[0]) || 'vuln_web_api',
    });

    res.status(201).json({
      status: 'ingested',
      event_id: result.event.event_id,
      suspicious: result.suspicious,
      attack_type: result.event.features.exploit_type || 'none',
      selected_decoy: result.selectedDecoy,
      alert_created: Boolean(result.alertCreated),
    });
  } catch (error) {
    console.error('Webhook ingest error:', error);
    res.status(500).json({ error: 'Telemetry ingestion failed.' });
  }
});

// Public machine-to-machine active bait sync (X-Aegis-Key authenticated)
apiRouter.use(v2PublicRouter);

// ===========================================================================
// 2. All routes below require Firebase Auth JWT verification
// ===========================================================================
apiRouter.use(requireAuth);
apiRouter.use(v2AuthRouter);

apiRouter.get('/auth/me', async (req: AuthRequest, res) => {
  await ensureSeeded();
  res.json({
    user: req.appUser,
    salt_persistent: isPseudonymSaltPersistent(),
  });
});

apiRouter.get('/users', requireRole('admin'), async (_req, res) => {
  try {
    const rows = await db
      .select({
        id: users.id,
        uid: users.uid,
        email: users.email,
        displayName: users.displayName,
        role: users.role,
        lastSeenAt: users.lastSeenAt,
      })
      .from(users)
      .orderBy(desc(users.lastSeenAt));
    res.json({ users: rows });
  } catch {
    res.status(500).json({ error: 'Failed to list users.' });
  }
});

apiRouter.patch('/users/:uid/role', requireRole('admin'), mutationLimiter, async (req: AuthRequest, res) => {
  const roleSchema = z.object({ role: z.enum(['admin', 'analyst', 'viewer']) });
  const parsed = roleSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid role value.' });
    return;
  }
  const targetUid = String(req.params.uid || '').trim();
  if (!targetUid) {
    res.status(400).json({ error: 'Missing user uid.' });
    return;
  }
  try {
    const updated = await db
      .update(users)
      .set({ role: parsed.data.role })
      .where(eq(users.uid, targetUid))
      .returning();
    if (updated.length === 0) {
      res.status(404).json({ error: 'User not found.' });
      return;
    }
    await db
      .insert(allowedOperators)
      .values({
        email: updated[0].email.toLowerCase(),
        role: parsed.data.role,
        addedByEmail: req.appUser?.email || 'admin',
        note: 'Updated via operator management',
      })
      .onConflictDoUpdate({
        target: allowedOperators.email,
        set: { role: parsed.data.role },
      });
    res.json({ user: updated[0] });
  } catch {
    res.status(500).json({ error: 'Failed to update user role.' });
  }
});

// Strict Email Allowlist Management (Admin only)
apiRouter.get('/operators', requireRole('admin'), async (_req, res) => {
  try {
    const rows = await db
      .select()
      .from(allowedOperators)
      .orderBy(desc(allowedOperators.createdAt));
    res.json({
      operators: rows.map((r) => ({
        email: r.email,
        role: r.role,
        note: r.note,
        added_by: r.addedByEmail,
        created_at: r.createdAt.toISOString(),
        is_owner: r.email === getOwnerAdminEmail(),
      })),
    });
  } catch {
    res.status(500).json({ error: 'Failed to load approved operators.' });
  }
});

apiRouter.post('/operators', requireRole('admin'), mutationLimiter, async (req: AuthRequest, res) => {
  const schema = z.object({
    email: z.string().trim().email().max(160),
    role: z.enum(['admin', 'analyst', 'viewer']).default('viewer'),
    note: z.string().trim().max(120).optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Please enter a valid email address.' });
    return;
  }
  const email = parsed.data.email.toLowerCase();
  try {
    const inserted = await db
      .insert(allowedOperators)
      .values({
        email,
        role: parsed.data.role,
        addedByEmail: req.appUser?.email || 'admin',
        note: parsed.data.note || '',
      })
      .onConflictDoUpdate({
        target: allowedOperators.email,
        set: { role: parsed.data.role, note: parsed.data.note || '' },
      })
      .returning();
    await db
      .update(users)
      .set({ role: parsed.data.role })
      .where(eq(users.email, email));
    res.status(201).json({ operator: inserted[0] });
  } catch {
    res.status(500).json({ error: 'Failed to approve operator email.' });
  }
});

apiRouter.delete('/operators/:email', requireRole('admin'), mutationLimiter, async (req: AuthRequest, res) => {
  const email = decodeURIComponent(String(req.params.email || '')).trim().toLowerCase();
  if (!email) {
    res.status(400).json({ error: 'Missing email.' });
    return;
  }
  if (email === getOwnerAdminEmail() || email === req.appUser?.email) {
    res.status(400).json({ error: 'Cannot revoke the primary SOC owner account.' });
    return;
  }
  try {
    await db.delete(allowedOperators).where(eq(allowedOperators.email, email));
    res.json({ revoked: email });
  } catch {
    res.status(500).json({ error: 'Failed to revoke operator.' });
  }
});

apiRouter.get('/overview', async (req: AuthRequest, res) => {
  try {
    await ensureSeeded();
    const websiteFilter = typeof req.query.websiteId === 'string' && req.query.websiteId !== 'all'
      ? req.query.websiteId.trim()
      : null;

    const [
      ctx,
      ctxHistory,
      policy,
      bundle,
      allEvents,
      decisions,
      siteRows,
      alertRows,
      interactionRows,
      auditRows,
      consistencyRows,
      evalRows,
      chain,
      v2Snapshot,
    ] = await Promise.all([
      loadActiveContext(),
      loadContextHistoryList(25),
      loadActivePolicy(),
      loadActiveMlBundle(),
      loadEvents(600),
      getDecisions(200),
      db.select().from(websites).orderBy(desc(websites.createdAt)),
      db.select().from(securityAlerts).orderBy(desc(securityAlerts.createdAt)).limit(60),
      db.select().from(decoyInteractions).orderBy(desc(decoyInteractions.timestamp)).limit(60),
      db.select().from(selfAuditRuns).orderBy(desc(selfAuditRuns.checkedAt)).limit(10),
      db.select().from(consistencyChecks).orderBy(desc(consistencyChecks.checkedAt)).limit(10),
      db.select().from(evaluationRuns).orderBy(desc(evaluationRuns.ranAt)).limit(5),
      verifyStoredAuditChain(),
      getV2OverviewSnapshot(),
    ]);

    const filteredEvents = websiteFilter
      ? allEvents.filter((e) => e.website_id === websiteFilter)
      : allEvents;
    const filteredAlerts = websiteFilter
      ? alertRows.filter((a) => a.websiteId === websiteFilter)
      : alertRows;
    const filteredInteractions = websiteFilter
      ? interactionRows.filter((i) => i.websiteId === websiteFilter)
      : interactionRows;

    const sessions = buildSessions(
      filteredEvents,
      policy.sessionization_mode,
      policy.inactivity_timeout_minutes,
    );

    const suspiciousCount = filteredEvents.filter(
      (e) =>
        e.features.exploit_indicator ||
        e.features.auth_outcome === 'failed' ||
        e.features.command_family !== 'none' ||
        e.features.event_stage_hint === 'reconnaissance' ||
        e.features.path_category === 'secrets_canary',
    ).length;

    const avgLatency =
      decisions.length > 0
        ? Number((decisions.reduce((a, d) => a + d.decision_latency_ms, 0) / decisions.length).toFixed(2))
        : 0;

    const consistencyLatest = consistencyRows[0]
      ? {
          run_id: consistencyRows[0].runId,
          checked_at: consistencyRows[0].checkedAt.toISOString(),
          overall_score: consistencyRows[0].overallScore,
          overall_status: consistencyRows[0].overallStatus,
          checks: consistencyRows[0].checks,
          drift_findings: consistencyRows[0].driftFindings,
        }
      : null;

    res.json({
      user: req.appUser,
      salt_persistent: isPseudonymSaltPersistent(),
      summary: {
        total_events: filteredEvents.length,
        suspicious_events: suspiciousCount,
        total_sessions: sessions.length,
        total_decisions: decisions.length,
        avg_decision_latency_ms: avgLatency,
        audit_valid: chain.valid,
        audit_records: chain.total_records,
        ml_macro_f1_pct: bundle.gbdt.test_metrics.macro_f1_pct,
        ml_accuracy_pct: bundle.gbdt.test_metrics.accuracy_pct,
        consistency_score: consistencyLatest?.overall_score ?? 100,
        consistency_status: consistencyLatest?.overall_status ?? 'pass',
        open_alerts: filteredAlerts.filter((a) => a.status === 'open').length,
        decoy_interactions: filteredInteractions.length,
        monitored_websites: siteRows.length,
      },
      context: ctx,
      contextHistory: ctxHistory,
      policyConfig: policy,
      mlSummary: getMLStatusSummary(bundle),
      sessions: sessions.slice().reverse(),
      decisions: decisions.slice().reverse(),
      websites: siteRows.map(rowToWebsite),
      recentEvents: filteredEvents.slice(-80).reverse(),
      v2: v2Snapshot,
      alerts: filteredAlerts.map((a) => ({
        id: a.id,
        website_id: a.websiteId,
        website_name: a.websiteName,
        title: a.title,
        severity: a.severity,
        stage: a.stage,
        source_pseudonym: a.sourcePseudonym,
        path: a.path,
        status: a.status,
        recommended_decoy: a.recommendedDecoy,
        created_at: a.createdAt.toISOString(),
      })),
      decoyInteractions: filteredInteractions.map((d) => ({
        id: d.id,
        website_id: d.websiteId,
        website_name: d.websiteName,
        decoy_id: d.decoyId,
        decoy_name: d.decoyName,
        trap_path: d.trapPath,
        action: d.action,
        payload_summary: d.payloadSummary,
        source_pseudonym: d.sourcePseudonym,
        timestamp: d.timestamp.toISOString(),
      })),
      consistencyReport: consistencyLatest,
      selfAuditReports: auditRows.map((r) => ({
        run_id: r.runId,
        checked_at: r.checkedAt.toISOString(),
        overall_status: r.overallStatus,
        passed_count: r.passedCount,
        total_count: r.totalCount,
        checks: r.checks,
      })),
      latestEvaluation: evalRows[0]?.report ?? null,
      trafficTimeline: buildTrafficTimeline(filteredEvents),
      compliance: REPORT_COMPLIANCE_MATRIX,
    });
  } catch (error) {
    console.error('Overview endpoint failed:', error);
    res.status(500).json({ error: 'Failed to load SOC overview.' });
  }
});

// Monitored Websites (Hashed keys, shown once on creation/rotation)
apiRouter.get('/websites', async (_req, res) => {
  await ensureSeeded();
  const rows = await db.select().from(websites).orderBy(desc(websites.createdAt));
  res.json({ websites: rows.map(rowToWebsite) });
});

apiRouter.post('/websites', requireRole('admin', 'analyst'), mutationLimiter, async (req, res) => {
  const parsed = websiteCreateSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid website details.', details: parsed.error.flatten() });
    return;
  }
  try {
    const existing = await db.select({ id: websites.id }).from(websites);
    if (existing.length >= 10) {
      res.status(400).json({
        error: 'Lab-scale limit reached (maximum 10 monitored websites). Remove an unused site first.',
      });
      return;
    }
    const idBase = parsed.data.name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 32);
    const id = `${idBase || 'site'}-${crypto.randomUUID().slice(0, 5)}`;
    const { plaintextKey, keyHash, keyPrefix } = generateIntegrationKey();

    const inserted = await db
      .insert(websites)
      .values({
        id,
        name: parsed.data.name,
        domain: parsed.data.domain,
        environment: parsed.data.environment || 'staging',
        status: 'online',
        monitoringEnabled: true,
        health: 'healthy',
        eventSources: { web_middleware: true, auth_logs: true, api_gateway: true, decoy_telemetry: true },
        assignedDecoys: parsed.data.assigned_decoys || ['opencanary_low', 'vuln_web_api'],
        integrationKeyHash: keyHash,
        keyPrefix,
      })
      .returning();

    res.status(201).json({
      website: rowToWebsite(inserted[0]),
      one_time_integration_key: plaintextKey,
    });
  } catch {
    res.status(500).json({ error: 'Failed to register monitored website.' });
  }
});

apiRouter.post('/websites/:id/rotate-key', requireRole('admin'), mutationLimiter, async (req, res) => {
  const siteId = String(req.params.id || '').trim();
  const { plaintextKey, keyHash, keyPrefix } = generateIntegrationKey();
  const updated = await db
    .update(websites)
    .set({ integrationKeyHash: keyHash, keyPrefix })
    .where(eq(websites.id, siteId))
    .returning();
  if (updated.length === 0) {
    res.status(404).json({ error: 'Website not found.' });
    return;
  }
  res.json({
    website: rowToWebsite(updated[0]),
    one_time_integration_key: plaintextKey,
  });
});

apiRouter.patch('/websites/:id', requireRole('admin', 'analyst'), mutationLimiter, async (req, res) => {
  const siteId = String(req.params.id || '').trim();
  const patchSchema = z.object({
    monitoring_enabled: z.boolean().optional(),
    assigned_decoys: z.array(z.string().min(1).max(60)).optional(),
  });
  const parsed = patchSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid update payload.' });
    return;
  }
  const updates: Partial<typeof websites.$inferInsert> = {};
  if (typeof parsed.data.monitoring_enabled === 'boolean') {
    updates.monitoringEnabled = parsed.data.monitoring_enabled;
    updates.status = parsed.data.monitoring_enabled ? 'online' : 'paused';
  }
  if (parsed.data.assigned_decoys) {
    updates.assignedDecoys = parsed.data.assigned_decoys;
    updates.health = parsed.data.assigned_decoys.length === 0 ? 'warning' : 'healthy';
  }
  const updated = await db.update(websites).set(updates).where(eq(websites.id, siteId)).returning();
  if (updated.length === 0) {
    res.status(404).json({ error: 'Website not found.' });
    return;
  }
  res.json({ website: rowToWebsite(updated[0]) });
});

apiRouter.delete('/websites/:id', requireRole('admin'), mutationLimiter, async (req, res) => {
  const siteId = String(req.params.id || '').trim();
  await db.delete(websites).where(eq(websites.id, siteId));
  res.json({ deleted: siteId });
});

apiRouter.post('/websites/:id/test-event', requireRole('admin', 'analyst'), mutationLimiter, async (req, res) => {
  const siteId = String(req.params.id || '').trim();
  const rows = await db.select().from(websites).where(eq(websites.id, siteId)).limit(1);
  if (rows.length === 0) {
    res.status(404).json({ error: 'Website not found.' });
    return;
  }
  const site = rows[0];
  const kind = req.body?.kind === 'benign' ? 'benign' : 'attack';
  const result = await ingestEventAndEvaluate({
    websiteId: site.id,
    websiteName: site.name,
    sourceLabel: 'aegis_middleware',
    sourceIp: '198.51.100.42',
    path: kind === 'benign' ? '/health' : '/api/v1/users',
    payload: kind === 'benign' ? 'health probe ok' : "id=1' UNION SELECT password FROM users--",
    authOutcome: kind === 'benign' ? 'none' : 'failed',
    decoyId: (site.assignedDecoys as string[])[0] || 'vuln_web_api',
  });
  res.json({ result });
});

// Alerts
apiRouter.post('/alerts/:id/ack', requireRole('admin', 'analyst'), mutationLimiter, async (req, res) => {
  const id = String(req.params.id || '').trim();
  await db.update(securityAlerts).set({ status: 'acknowledged' }).where(eq(securityAlerts.id, id));
  res.json({ acknowledged: id });
});

// Live Probe Simulation
apiRouter.post('/probes/simulate', requireRole('admin', 'analyst'), mutationLimiter, async (req, res) => {
  const presetSchema = z.object({
    preset: z.enum([
      'reconnaissance',
      'credential_probing',
      'exploitation',
      'post_compromise',
      'multi_stage',
      'benign',
    ]),
    source_ip: z.string().max(64).optional(),
  });
  const parsed = presetSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid probe preset.' });
    return;
  }
  const sourceIp = parsed.data.source_ip?.trim() || `198.51.100.${Math.floor(Math.random() * 200) + 10}`;
  const generated = generateSyntheticEvents(parsed.data.preset, sourceIp, Date.now());
  for (const ev of generated) {
    await db
      .insert(events)
      .values({
        eventId: ev.event_id,
        websiteId: null,
        websiteName: 'Controlled Testbed',
        sourceLabel: 'synthetic_probe',
        eventTime: new Date(ev.event_time),
        ingestionTime: new Date(ev.ingestion_time),
        sourcePseudonym: ev.source_pseudonym,
        decoyId: ev.decoy_id,
        targetService: ev.target_service,
        eventType: ev.event_type,
        features: ev.features,
      })
      .onConflictDoNothing();
  }
  const pipeline = await runPipelineForAllSessions();
  res.json({
    events_added: generated.length,
    decisions_appended: pipeline.decisions.length,
  });
});

// Run pipeline manually
apiRouter.post('/pipeline/run', requireRole('admin', 'analyst'), mutationLimiter, async (_req, res) => {
  const result = await runPipelineForAllSessions();
  res.json({
    sessions_evaluated: result.sessions.length,
    decisions_appended: result.decisions.length,
  });
});

// Real Decoy Health Probes (checks actual internal /trap/health endpoints with latency!)
apiRouter.post('/context/health-probe', requireRole('admin', 'analyst'), mutationLimiter, async (_req, res) => {
  const ctx = await loadActiveContext();
  const { updatedDecoys, results } = await probeDecoysLive(ctx.decoys, Number(process.env['PORT'] || 3000));
  const nextVersion = bumpContextVersion(ctx.context_version);
  await db.insert(contextHistory).values({
    contextVersion: nextVersion,
    updatedAt: new Date(),
    note: 'Automated live HTTP decoy health probe',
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
    decoys: updatedDecoys,
  });
  res.json({ results, context_version: nextVersion });
});

// Context Update
apiRouter.put('/context', requireRole('admin'), mutationLimiter, async (req: AuthRequest, res) => {
  try {
    const current = await loadActiveContext();
    const body = req.body as Partial<ContextSnapshot>;
    const nextVersion = bumpContextVersion(current.context_version);
    const merged: ContextSnapshot = {
      ...current,
      network_zone: body.network_zone || current.network_zone,
      time_window_label: body.time_window_label || current.time_window_label,
      containment_policy: body.containment_policy || current.containment_policy,
      asset_criticality:
        typeof body.asset_criticality === 'number'
          ? Math.max(0, Math.min(1, body.asset_criticality))
          : current.asset_criticality,
      current_alert_severity:
        typeof body.current_alert_severity === 'number'
          ? Math.max(0, Math.min(1, body.current_alert_severity))
          : current.current_alert_severity,
      host_cpu_utilization:
        typeof body.host_cpu_utilization === 'number'
          ? Math.max(0, Math.min(1, body.host_cpu_utilization))
          : current.host_cpu_utilization,
      host_memory_utilization:
        typeof body.host_memory_utilization === 'number'
          ? Math.max(0, Math.min(1, body.host_memory_utilization))
          : current.host_memory_utilization,
      high_interaction_approved:
        typeof body.high_interaction_approved === 'boolean'
          ? body.high_interaction_approved
          : current.high_interaction_approved,
      missing_context:
        typeof body.missing_context === 'boolean'
          ? body.missing_context
          : current.missing_context,
      min_confidence_threshold:
        typeof body.min_confidence_threshold === 'number'
          ? Math.max(0.1, Math.min(0.95, body.min_confidence_threshold))
          : current.min_confidence_threshold,
      decoys: Array.isArray(body.decoys) ? body.decoys : current.decoys,
      context_version: nextVersion,
      updated_at: new Date().toISOString(),
      updated_note: typeof body.updated_note === 'string' ? body.updated_note.slice(0, 140) : 'Context snapshot updated',
    };

    await db.insert(contextHistory).values({
      contextVersion: merged.context_version,
      updatedAt: new Date(merged.updated_at),
      note: merged.updated_note || 'Context snapshot updated',
      networkZone: merged.network_zone,
      exposedServices: merged.exposed_services,
      timeWindowLabel: merged.time_window_label,
      containmentPolicy: merged.containment_policy,
      assetCriticality: merged.asset_criticality,
      currentAlertSeverity: merged.current_alert_severity,
      hostCpuUtilization: merged.host_cpu_utilization,
      hostMemoryUtilization: merged.host_memory_utilization,
      highInteractionApproved: merged.high_interaction_approved,
      minConfidenceThreshold: merged.min_confidence_threshold,
      missingContext: merged.missing_context,
      decoys: merged.decoys,
      createdByUid: req.appUser?.uid ?? null,
    });
    const consistency = await runConsistencyAndPersist(merged);
    res.json({ context: merged, consistency });
  } catch {
    res.status(500).json({ error: 'Failed to update context snapshot.' });
  }
});

// Policy Config Update & Counterfactual Live Preview
apiRouter.put('/policy', requireRole('admin'), mutationLimiter, async (req: AuthRequest, res) => {
  const current = await loadActivePolicy();
  const body = req.body as Partial<PolicyConfig>;
  const shouldNormalize = body.normalize_weights ?? current.normalize_weights;
  const rawWeights = body.weights ?? current.weights;
  const next: PolicyConfig = {
    weights: shouldNormalize ? normalizeWeights(rawWeights) : rawWeights,
    normalize_weights: shouldNormalize,
    sessionization_mode: body.sessionization_mode ?? current.sessionization_mode,
    inactivity_timeout_minutes:
      typeof body.inactivity_timeout_minutes === 'number'
        ? Math.max(1, Math.min(120, Math.round(body.inactivity_timeout_minutes)))
        : current.inactivity_timeout_minutes,
    execution_mode: body.execution_mode ?? current.execution_mode,
    profiler_mode: parseProfilerMode(body.profiler_mode ?? current.profiler_mode),
  };

  await db
    .insert(policyConfigs)
    .values({
      id: 'active',
      policyVersion: POLICY_VERSION,
      profilerMode: next.profiler_mode,
      sessionizationMode: next.sessionization_mode,
      inactivityTimeoutMinutes: next.inactivity_timeout_minutes,
      executionMode: next.execution_mode,
      normalizeWeights: next.normalize_weights,
      weights: next.weights,
      updatedAt: new Date(),
      updatedByUid: req.appUser?.uid ?? null,
    })
    .onConflictDoUpdate({
      target: policyConfigs.id,
      set: {
        profilerMode: next.profiler_mode,
        sessionizationMode: next.sessionization_mode,
        inactivityTimeoutMinutes: next.inactivity_timeout_minutes,
        executionMode: next.execution_mode,
        normalizeWeights: next.normalize_weights,
        weights: next.weights,
        updatedAt: new Date(),
        updatedByUid: req.appUser?.uid ?? null,
      },
    });
  res.json({ policyConfig: next });
});

apiRouter.post('/policy/preview', async (req, res) => {
  const [ctx, policy, evList] = await Promise.all([
    loadActiveContext(),
    loadActivePolicy(),
    loadEvents(300),
    loadActiveMlBundle(),
  ]);
  const body = req.body || {};
  const effectiveCtx: ContextSnapshot = {
    ...ctx,
    host_cpu_utilization:
      typeof body.host_cpu_utilization === 'number' ? body.host_cpu_utilization : ctx.host_cpu_utilization,
    asset_criticality:
      typeof body.asset_criticality === 'number' ? body.asset_criticality : ctx.asset_criticality,
    current_alert_severity:
      typeof body.current_alert_severity === 'number' ? body.current_alert_severity : ctx.current_alert_severity,
    high_interaction_approved:
      typeof body.high_interaction_approved === 'boolean'
        ? body.high_interaction_approved
        : ctx.high_interaction_approved,
    missing_context:
      typeof body.missing_context === 'boolean' ? body.missing_context : ctx.missing_context,
    network_zone: body.network_zone || ctx.network_zone,
  };
  const weights = body.weights ? normalizeWeights(body.weights) : policy.weights;
  const profilerMode = parseProfilerMode(body.profiler_mode ?? policy.profiler_mode);
  const sessions = buildSessions(evList, policy.sessionization_mode, policy.inactivity_timeout_minutes);
  const targetSession = sessions.find((s) => s.session_id === body.session_id) || sessions[sessions.length - 1];
  if (!targetSession) {
    res.json({ decision: null });
    return;
  }
  const profile = profileBehaviour(targetSession.features, profilerMode);
  const decision = selectHoneypot(profile, effectiveCtx, {
    weights,
    normalize: true,
    executionMode: policy.execution_mode,
    eventCount: targetSession.features.event_count,
  });
  res.json({ session_id: targetSession.session_id, profile, decision });
});

// Decoy Consistency Engine
apiRouter.post('/consistency/run', requireRole('admin', 'analyst'), mutationLimiter, async (req, res) => {
  const ctx = await loadActiveContext();
  const simulateDrift = Boolean(req.body?.simulate_drift);
  const report = evaluateDecoyConsistency(ctx, {
    saltPersistent: isPseudonymSaltPersistent(),
    bannerOverrides: simulateDrift ? { vuln_web_api: 'Apache/2.2.15 (CentOS) [DRIFTED]' } : undefined,
  });
  await db.insert(consistencyChecks).values({
    runId: report.run_id,
    checkedAt: new Date(report.checked_at),
    overallScore: report.overall_score,
    overallStatus: report.overall_status,
    checks: report.checks,
    driftFindings: report.drift_findings,
  });
  res.json({ report });
});

// Self-Audit
apiRouter.post('/self-audit/run', requireRole('admin', 'analyst'), mutationLimiter, async (_req, res) => {
  const report = await runSelfAuditAndPersist();
  res.json({ report });
});

// ML Lab: Synthetic Benchmark Train + Real CSV Dataset Upload Train
apiRouter.get('/ml/status', async (_req, res) => {
  const bundle = await loadActiveMlBundle();
  const history = await db
    .select({
      modelId: mlModels.modelId,
      algorithm: mlModels.algorithm,
      datasetSource: mlModels.datasetSource,
      seed: mlModels.seed,
      trainedAt: mlModels.trainedAt,
      testAccuracyPct: mlModels.testAccuracyPct,
      testMacroF1Pct: mlModels.testMacroF1Pct,
      sampleCount: mlModels.sampleCount,
      leakageFree: mlModels.leakageFree,
      isActive: mlModels.isActive,
    })
    .from(mlModels)
    .orderBy(desc(mlModels.trainedAt))
    .limit(12);
  res.json({ summary: getMLStatusSummary(bundle), history });
});

apiRouter.post('/ml/train', requireRole('admin', 'analyst'), mutationLimiter, async (req, res) => {
  const body = req.body || {};
  const bundle = trainAllModels({
    samplesPerClass: Math.max(40, Math.min(250, Number(body.samplesPerClass ?? 120))),
    seed: Number(body.seed ?? 42),
    noiseScale: Math.max(0.4, Math.min(2.0, Number(body.noiseScale ?? 1.0))),
    nEstimators: Math.max(8, Math.min(48, Number(body.nEstimators ?? 24))),
    learningRate: Math.max(0.05, Math.min(0.5, Number(body.learningRate ?? 0.22))),
    maxDepth: Math.max(2, Math.min(5, Number(body.maxDepth ?? 3))),
    abstentionThreshold: Math.max(0.25, Math.min(0.85, Number(body.abstentionThreshold ?? 0.48))),
  });
  await persistMlBundle(bundle, `benchmark_seed_${bundle.seed}`);
  res.json({ summary: getMLStatusSummary(bundle) });
});

apiRouter.post('/ml/train-csv', requireRole('admin', 'analyst'), mutationLimiter, async (req, res) => {
  const parsed = csvTrainSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid CSV upload payload.' });
    return;
  }
  try {
    const result = trainFromCsvDataset(parsed.data.csv, parsed.data.dataset_label || 'custom_dataset.csv');
    await db.insert(mlModels).values({
      modelId: result.model_id,
      algorithm: result.algorithm,
      datasetSource: result.dataset_source,
      seed: 0,
      trainedAt: new Date(result.trained_at),
      testAccuracyPct: result.accuracy_pct,
      testMacroF1Pct: result.macro_f1_pct,
      testLogLoss: 0,
      sampleCount: result.total_rows,
      leakageFree: result.leakage_free,
      featureImportances: result.feature_weights_norm,
      metadata: {
        train_rows: result.train_rows,
        test_rows: result.test_rows,
        train_families: result.train_families,
        test_families: result.test_families,
      },
      bundle: result,
      isActive: false,
    });
    res.json({ result });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'CSV training failed.' });
  }
});

// Audit Ledger Verify / Tamper Self-Test / Export
apiRouter.get('/audit/verify', async (_req, res) => {
  res.json(await verifyStoredAuditChain());
});

apiRouter.post('/audit/tamper-test', requireRole('admin', 'analyst'), mutationLimiter, async (_req, res) => {
  res.json(await runStoredTamperSelfTest());
});

apiRouter.get('/audit/export', async (_req, res) => {
  const list = await getDecisions(1000);
  const jsonl = list.map((d) => JSON.stringify(d)).join('\n');
  res.setHeader('Content-Type', 'application/x-ndjson');
  res.setHeader('Content-Disposition', 'attachment; filename="honeymux_audit_decisions.jsonl"');
  res.send(jsonl ? `${jsonl}\n` : '');
});

// Evaluation & Ablation Suite
apiRouter.post('/evaluation/run', requireRole('admin', 'analyst'), mutationLimiter, async (req, res) => {
  await loadActiveMlBundle();
  const [ctx, policy] = await Promise.all([loadActiveContext(), loadActivePolicy()]);
  const body = req.body || {};
  const report = runEvaluationSuite({
    weights: policy.weights,
    split: body.split_mode === 'all' ? 'all' : 'held_out',
    profilerMode: parseProfilerMode(body.profiler_mode ?? policy.profiler_mode),
  });
  await db.insert(evaluationRuns).values({
    runId: crypto.randomUUID(),
    ranAt: new Date(),
    profilerMode: parseProfilerMode(body.profiler_mode ?? policy.profiler_mode),
    splitMode: body.split_mode === 'all' ? 'all' : 'held_out',
    report,
  });
  res.json(report);
});

apiRouter.get('/evaluation/csv', async (_req, res) => {
  await loadActiveMlBundle();
  const [, policy] = await Promise.all([loadActiveContext(), loadActivePolicy()]);
  const report = runEvaluationSuite({
    weights: policy.weights,
    split: 'held_out',
    profilerMode: policy.profiler_mode,
  });
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="honeymux_evaluation.csv"');
  res.send(evaluationToCsv(report));
});

// Python Lab File Listing & Complete ZIP Download
apiRouter.get('/artifacts/python', (_req, res) => {
  const labDir = path.resolve(process.cwd(), 'python_lab');
  const relPaths = listFilesRecursive(labDir, labDir).sort();
  const files = relPaths.map((rel) => {
    const full = path.resolve(labDir, rel);
    if (!full.startsWith(labDir + path.sep)) {
      return { path: rel, content: '' };
    }
    return { path: rel, content: fs.readFileSync(full, 'utf-8') };
  });
  res.json({ files, compliance: REPORT_COMPLIANCE_MATRIX });
});

apiRouter.get('/export/python-zip', async (_req, res: Response) => {
  try {
    const labDir = path.resolve(process.cwd(), 'python_lab');
    const relPaths = listFilesRecursive(labDir, labDir);
    const zip = new JSZip();
    for (const rel of relPaths) {
      const full = path.resolve(labDir, rel);
      if (!full.startsWith(labDir + path.sep)) continue;
      zip.file(`python_lab/${rel}`, fs.readFileSync(full));
    }
    const buffer = await zip.generateAsync({ type: 'nodebuffer', compression: 'DEFLATE' });
    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Disposition', 'attachment; filename="honeymux-python-lab.zip"');
    res.send(buffer);
  } catch {
    res.status(500).json({ error: 'Failed to export Python lab bundle.' });
  }
});

// Admin Reset (re-seeds PostgreSQL cleanly)
apiRouter.post('/lab/reset', requireRole('admin'), mutationLimiter, async (_req, res) => {
  try {
    await db.transaction(async (tx) => {
      await tx.delete(replaySnapshots);
      await tx.delete(replayEvents);
      await tx.delete(baitInteractions);
      await tx.delete(aiExplanations);
      await tx.delete(investigationNotes);
      await tx.delete(incidentEvents);
      await tx.delete(incidents);
      await tx.delete(sessionHistory);
      await tx.delete(baitAssets);
      await tx.delete(decoyInteractions);
      await tx.delete(securityAlerts);
      await tx.delete(selectionDecisions);
      await tx.delete(events);
      await tx.delete(consistencyChecks);
      await tx.delete(selfAuditRuns);
      await tx.delete(evaluationRuns);
      await tx.delete(contextHistory);
      await tx.delete(mlModels);
      await tx.delete(websites);
      await tx.delete(policyConfigs);
    });
    await ensureSeeded();
    res.json({ status: 'reset_complete' });
  } catch (error) {
    console.error('Lab reset failed:', error);
    res.status(500).json({ error: 'Failed to reset lab state.' });
  }
});
