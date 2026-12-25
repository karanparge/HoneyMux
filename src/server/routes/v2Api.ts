import { Router } from 'express';
import { z } from 'zod';
import { db } from '../../db/index.ts';
import { websites } from '../../db/schema.ts';
import { requireRole, type AuthRequest } from '../../middleware/auth.ts';
import { createRateLimiter } from '../../middleware/rateLimit.ts';
import { verifyHashedKey } from '../crypto.ts';
import {
  BAIT_TEMPLATES,
  createBaitAsset,
  getBaitDetail,
  listActiveBaitsForWebsite,
  listBaitAssets,
  listBaitInteractions,
  retireBaitAsset,
  updateBaitAsset,
} from '../services/baitService.ts';
import { ensureSeeded, ingestEventAndEvaluate } from '../services/pipelineService.ts';
import { getReplayDetail, listSessionReplays } from '../services/replayService.ts';
import { formatIncidentMarkdownReport } from '../services/storyEngine.ts';
import {
  addInvestigationNote,
  ensureV2Seeded,
  generateAndSaveIncidentExplanation,
  getIncidentDetail,
  getV2OverviewSnapshot,
  listIncidents,
  updateIncident,
} from '../services/v2PipelineService.ts';

export const v2PublicRouter = Router();
export const v2AuthRouter = Router();

const v2MutationLimiter = createRateLimiter({ windowMs: 60_000, maxRequests: 50 });

/* -------------------------------------------------------------------------- */
/*     Public Machine-to-Machine Bait Sync (authenticated via X-Aegis-Key)    */
/* -------------------------------------------------------------------------- */

v2PublicRouter.get('/baits/active', async (req, res) => {
  try {
    await ensureSeeded();
    await ensureV2Seeded();

    const headerKey =
      typeof req.headers['x-aegis-key'] === 'string'
        ? req.headers['x-aegis-key'].trim()
        : '';
    if (!headerKey) {
      res.status(401).json({ error: 'Missing X-Aegis-Key header.' });
      return;
    }

    const allSites = await db.select().from(websites);
    const matchedSite = allSites.find((s) =>
      verifyHashedKey(headerKey, s.integrationKeyHash),
    );
    if (!matchedSite) {
      res.status(401).json({ error: 'Invalid or revoked integration key.' });
      return;
    }

    const activeBaits = await listActiveBaitsForWebsite(matchedSite.id);
    res.json({
      website_id: matchedSite.id,
      website_name: matchedSite.name,
      synced_at: new Date().toISOString(),
      baits: activeBaits.map((b) => ({
        id: b.id,
        slug: b.slug,
        name: b.name,
        asset_type: b.asset_type,
        resource_path: b.resource_path,
        hosted_trap_url: b.hosted_trap_url,
        tracking_token: b.tracking_token,
        response_format: b.content_template.response_format,
        synthetic_notice: b.content_template.synthetic_notice,
        fields: b.content_template.fields,
      })),
    });
  } catch (err) {
    console.error('Active bait sync error:', err);
    res.status(500).json({ error: 'Failed to sync active baits.' });
  }
});

/* -------------------------------------------------------------------------- */
/*                    Authenticated HoneyMux 2.0 Summary                      */
/* -------------------------------------------------------------------------- */

v2AuthRouter.get('/v2/overview', async (_req, res) => {
  try {
    await ensureSeeded();
    await ensureV2Seeded();
    res.json(await getV2OverviewSnapshot());
  } catch (err) {
    console.error('v2 overview error:', err);
    res.status(500).json({ error: 'Failed to load HoneyMux 2.0 summary.' });
  }
});

/* -------------------------------------------------------------------------- */
/*                      Attack Stories (Incidents API)                        */
/* -------------------------------------------------------------------------- */

v2AuthRouter.get('/incidents', async (req, res) => {
  try {
    await ensureSeeded();
    await ensureV2Seeded();
    const result = await listIncidents({
      search: typeof req.query.search === 'string' ? req.query.search : undefined,
      websiteId: typeof req.query.websiteId === 'string' ? req.query.websiteId : undefined,
      severity: typeof req.query.severity === 'string' ? req.query.severity : undefined,
      status: typeof req.query.status === 'string' ? req.query.status : undefined,
      attackType: typeof req.query.attackType === 'string' ? req.query.attackType : undefined,
      dateFrom: typeof req.query.dateFrom === 'string' ? req.query.dateFrom : undefined,
      dateTo: typeof req.query.dateTo === 'string' ? req.query.dateTo : undefined,
      limit: req.query.limit ? Number(req.query.limit) : 50,
      offset: req.query.offset ? Number(req.query.offset) : 0,
    });
    res.json(result);
  } catch (err) {
    console.error('List incidents error:', err);
    res.status(500).json({ error: 'Failed to load attack stories.' });
  }
});

v2AuthRouter.get('/incidents/:id', async (req, res) => {
  try {
    await ensureSeeded();
    await ensureV2Seeded();
    const detail = await getIncidentDetail(String(req.params.id));
    if (!detail) {
      res.status(404).json({ error: 'Incident not found.' });
      return;
    }
    res.json(detail);
  } catch (err) {
    console.error('Incident detail error:', err);
    res.status(500).json({ error: 'Failed to load incident details.' });
  }
});

v2AuthRouter.get('/incidents/:id/events', async (req, res) => {
  try {
    const detail = await getIncidentDetail(String(req.params.id));
    if (!detail) {
      res.status(404).json({ error: 'Incident not found.' });
      return;
    }
    res.json({ incident_id: detail.incident.id, events: detail.events });
  } catch {
    res.status(500).json({ error: 'Failed to load incident events.' });
  }
});

const patchIncidentSchema = z.object({
  status: z.enum(['new', 'investigating', 'resolved', 'dismissed']).optional(),
  link_incident_id: z.string().trim().min(2).max(40).optional(),
  unlink_incident_id: z.string().trim().min(2).max(40).optional(),
  reason: z.string().trim().max(240).optional(),
});

v2AuthRouter.patch(
  '/incidents/:id',
  requireRole('admin', 'analyst'),
  v2MutationLimiter,
  async (req: AuthRequest, res) => {
    const parsed = patchIncidentSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid incident update payload.' });
      return;
    }
    try {
      const updated = await updateIncident(String(req.params.id), {
        status: parsed.data.status,
        linkIncidentId: parsed.data.link_incident_id,
        unlinkIncidentId: parsed.data.unlink_incident_id,
        reason: parsed.data.reason,
        actorEmail: req.appUser?.email || 'analyst',
        actorRole: req.appUser?.role || 'analyst',
      });
      if (!updated) {
        res.status(404).json({ error: 'Incident not found.' });
        return;
      }
      res.json({ incident: updated });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed to update incident.',
      });
    }
  },
);

const noteSchema = z.object({
  body: z.string().trim().min(1).max(1200),
});

v2AuthRouter.post(
  '/incidents/:id/notes',
  requireRole('admin', 'analyst'),
  v2MutationLimiter,
  async (req: AuthRequest, res) => {
    const parsed = noteSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Note text is required (max 1200 chars).' });
      return;
    }
    try {
      const detail = await getIncidentDetail(String(req.params.id));
      if (!detail) {
        res.status(404).json({ error: 'Incident not found.' });
        return;
      }
      const note = await addInvestigationNote({
        incidentId: detail.incident.id,
        authorEmail: req.appUser?.email || 'analyst',
        authorRole: req.appUser?.role || 'analyst',
        body: parsed.data.body,
      });
      res.status(201).json({ note });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed to save note.',
      });
    }
  },
);

const explainSchema = z.object({
  mode: z.enum(['ai', 'rules']).default('ai'),
});

v2AuthRouter.post(
  '/incidents/:id/explain',
  requireRole('admin', 'analyst'),
  v2MutationLimiter,
  async (req, res) => {
    const parsed = explainSchema.safeParse(req.body || {});
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid explanation mode.' });
      return;
    }
    try {
      const result = await generateAndSaveIncidentExplanation({
        incidentId: String(req.params.id),
        mode: parsed.data.mode,
      });
      res.json(result);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed to generate explanation.',
      });
    }
  },
);

v2AuthRouter.get('/incidents/:id/report', async (req, res) => {
  try {
    const detail = await getIncidentDetail(String(req.params.id));
    if (!detail) {
      res.status(404).json({ error: 'Incident not found.' });
      return;
    }
    const format = req.query.format === 'json' ? 'json' : 'md';
    if (format === 'json') {
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader(
        'Content-Disposition',
        `attachment; filename="${detail.incident.id.toLowerCase()}-report.json"`,
      );
      res.send(JSON.stringify(detail, null, 2));
      return;
    }
    const md = formatIncidentMarkdownReport(detail);
    res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
    res.setHeader(
      'Content-Disposition',
      `attachment; filename="${detail.incident.id.toLowerCase()}-report.md"`,
    );
    res.send(md);
  } catch {
    res.status(500).json({ error: 'Failed to export incident report.' });
  }
});

/* -------------------------------------------------------------------------- */
/*                         Digital Bait Studio API                            */
/* -------------------------------------------------------------------------- */

v2AuthRouter.get('/baits/templates', (_req, res) => {
  res.json({ templates: BAIT_TEMPLATES });
});

v2AuthRouter.get('/baits/interactions', async (req, res) => {
  try {
    await ensureSeeded();
    await ensureV2Seeded();
    const limit = req.query.limit ? Number(req.query.limit) : 100;
    res.json({ interactions: await listBaitInteractions(limit) });
  } catch {
    res.status(500).json({ error: 'Failed to load bait interaction history.' });
  }
});

v2AuthRouter.get('/baits', async (req, res) => {
  try {
    await ensureSeeded();
    await ensureV2Seeded();
    const assets = await listBaitAssets({
      websiteId: typeof req.query.websiteId === 'string' ? req.query.websiteId : undefined,
      status: typeof req.query.status === 'string' ? req.query.status : undefined,
      assetType: typeof req.query.assetType === 'string' ? req.query.assetType : undefined,
      search: typeof req.query.search === 'string' ? req.query.search : undefined,
    });
    res.json({ baits: assets });
  } catch {
    res.status(500).json({ error: 'Failed to load bait assets.' });
  }
});

const createBaitSchema = z.object({
  template_id: z.string().trim().max(60).optional(),
  name: z.string().trim().min(2).max(80),
  asset_type: z.enum([
    'fake_config',
    'fake_database',
    'fake_admin_portal',
    'fake_credentials',
    'fake_cloud_resource',
    'fake_document',
  ]),
  description: z.string().trim().max(280).optional(),
  website_id: z.string().trim().max(80).nullable().optional(),
  resource_path: z.string().trim().min(2).max(96),
  status: z.enum(['active', 'inactive']).optional(),
  response_format: z.enum(['text', 'json', 'html_mock']).optional(),
  fields: z.record(z.string(), z.string()).optional(),
});

v2AuthRouter.post(
  '/baits',
  requireRole('admin', 'analyst'),
  v2MutationLimiter,
  async (req: AuthRequest, res) => {
    const parsed = createBaitSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error: 'Invalid bait configuration.',
        details: parsed.error.flatten(),
      });
      return;
    }
    try {
      const created = await createBaitAsset({
        templateId: parsed.data.template_id,
        name: parsed.data.name,
        assetType: parsed.data.asset_type,
        description: parsed.data.description,
        websiteId: parsed.data.website_id,
        resourcePath: parsed.data.resource_path,
        status: parsed.data.status,
        responseFormat: parsed.data.response_format,
        fields: parsed.data.fields,
        createdByEmail: req.appUser?.email || 'analyst',
      });
      res.status(201).json({ bait: created });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed to create bait asset.',
      });
    }
  },
);

v2AuthRouter.get('/baits/:id', async (req, res) => {
  try {
    const detail = await getBaitDetail(String(req.params.id));
    if (!detail) {
      res.status(404).json({ error: 'Bait asset not found.' });
      return;
    }
    res.json(detail);
  } catch {
    res.status(500).json({ error: 'Failed to load bait asset details.' });
  }
});

v2AuthRouter.get('/baits/:id/interactions', async (req, res) => {
  try {
    const detail = await getBaitDetail(String(req.params.id));
    if (!detail) {
      res.status(404).json({ error: 'Bait asset not found.' });
      return;
    }
    res.json({
      bait_id: detail.asset.id,
      unique_visitors: detail.unique_visitors,
      interactions: detail.interactions,
    });
  } catch {
    res.status(500).json({ error: 'Failed to load bait interactions.' });
  }
});

const patchBaitSchema = z.object({
  name: z.string().trim().min(2).max(80).optional(),
  description: z.string().trim().max(280).optional(),
  status: z.enum(['active', 'inactive', 'retired']).optional(),
  resource_path: z.string().trim().min(2).max(96).optional(),
  fields: z.record(z.string(), z.string()).optional(),
});

v2AuthRouter.patch(
  '/baits/:id',
  requireRole('admin', 'analyst'),
  v2MutationLimiter,
  async (req, res) => {
    const parsed = patchBaitSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid bait update payload.' });
      return;
    }
    try {
      const updated = await updateBaitAsset(String(req.params.id), {
        name: parsed.data.name,
        description: parsed.data.description,
        status: parsed.data.status,
        resourcePath: parsed.data.resource_path,
        fields: parsed.data.fields,
      });
      if (!updated) {
        res.status(404).json({ error: 'Bait asset not found.' });
        return;
      }
      res.json({ bait: updated });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed to update bait asset.',
      });
    }
  },
);

// Admin-only retire (soft-delete preserves all historical interactions and linked stories!)
v2AuthRouter.delete(
  '/baits/:id',
  requireRole('admin'),
  v2MutationLimiter,
  async (req, res) => {
    try {
      const retired = await retireBaitAsset(String(req.params.id));
      if (!retired) {
        res.status(404).json({ error: 'Bait asset not found.' });
        return;
      }
      res.json({ bait: retired, preserved_history: true });
    } catch {
      res.status(500).json({ error: 'Failed to retire bait asset.' });
    }
  },
);

// Safe in-app demo trigger (runs the real event pipeline!)
v2AuthRouter.post(
  '/baits/:id/test-hit',
  requireRole('admin', 'analyst'),
  v2MutationLimiter,
  async (req, res) => {
    try {
      const detail = await getBaitDetail(String(req.params.id));
      if (!detail) {
        res.status(404).json({ error: 'Bait asset not found.' });
        return;
      }
      if (detail.asset.status !== 'active') {
        res.status(409).json({
          error: `Bait asset is currently "${detail.asset.status}". Activate it before running a test hit.`,
        });
        return;
      }
      const result = await ingestEventAndEvaluate({
        websiteId: detail.asset.website_id || 'live_trap_gateway',
        websiteName: detail.asset.website_name || 'Live Canary Trap Gateway',
        sourceLabel: 'decoy_trap',
        sourceIp: `203.0.113.${Math.floor(Math.random() * 40) + 10}`,
        path: detail.asset.hosted_trap_url,
        method: 'GET',
        payload: `GET ${detail.asset.resource_path} (bait token ${detail.asset.tracking_token})`,
        decoyId: detail.asset.asset_type === 'fake_admin_portal' ? 'opencanary_low' : 'vuln_web_api',
        targetService: 'http_api',
        eventType: 'bait_asset_interaction',
        matchedBait: detail.asset,
      });

      res.status(201).json({
        status: 'triggered',
        event_id: result.event.event_id,
        selected_decoy: result.selectedDecoy,
        incident_id: result.incidentId ?? null,
        session_id: result.sessionId ?? null,
      });
    } catch (err) {
      console.error('Bait test hit failed:', err);
      res.status(500).json({ error: 'Failed to record bait test interaction.' });
    }
  },
);

/* -------------------------------------------------------------------------- */
/*                           Attack Replay API                                */
/* -------------------------------------------------------------------------- */

v2AuthRouter.get('/replays', async (req, res) => {
  try {
    await ensureSeeded();
    await ensureV2Seeded();
    const replays = await listSessionReplays({
      websiteId: typeof req.query.websiteId === 'string' ? req.query.websiteId : undefined,
      onlySuspicious: req.query.onlySuspicious === 'true',
      onlyBait: req.query.onlyBait === 'true',
      search: typeof req.query.search === 'string' ? req.query.search : undefined,
    });
    res.json({ replays });
  } catch (err) {
    console.error('List replays error:', err);
    res.status(500).json({ error: 'Failed to load recorded sessions.' });
  }
});

v2AuthRouter.get('/replays/:sessionId', async (req, res) => {
  try {
    await ensureSeeded();
    await ensureV2Seeded();
    const detail = await getReplayDetail(String(req.params.sessionId));
    if (!detail) {
      res.status(404).json({ error: 'Replay session not found.' });
      return;
    }
    res.json(detail);
  } catch {
    res.status(500).json({ error: 'Failed to load replay details.' });
  }
});

v2AuthRouter.get('/replays/:sessionId/events', async (req, res) => {
  try {
    const detail = await getReplayDetail(String(req.params.sessionId));
    if (!detail) {
      res.status(404).json({ error: 'Replay session not found.' });
      return;
    }
    res.json({ session_id: detail.session.session_id, events: detail.events });
  } catch {
    res.status(500).json({ error: 'Failed to load replay events.' });
  }
});

v2AuthRouter.get('/replays/:sessionId/snapshots', async (req, res) => {
  try {
    const detail = await getReplayDetail(String(req.params.sessionId));
    if (!detail) {
      res.status(404).json({ error: 'Replay session not found.' });
      return;
    }
    res.json({
      session_id: detail.session.session_id,
      recording_level: detail.session.recording_level,
      snapshots: detail.snapshots,
    });
  } catch {
    res.status(500).json({ error: 'Failed to load replay snapshots.' });
  }
});
