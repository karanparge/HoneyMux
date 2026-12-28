import crypto from 'node:crypto';
import { and, desc, eq, inArray, or } from 'drizzle-orm';
import { db } from '../../db/index.ts';
import { baitAssets, baitInteractions, incidents, websites } from '../../db/schema.ts';
import type {
  BaitAssetRecord,
  BaitAssetStatus,
  BaitAssetType,
  BaitContentTemplate,
  BaitDetailPayload,
  BaitInteractionRecord,
  BaitTemplateDefinition,
  IncidentSeverity,
  IncidentStatus,
} from '../../types/v2.ts';
import {
  isValidBaitType,
  redactText,
  sanitizeTemplateFields,
  slugifyBait,
  validateBaitPath,
} from './redaction.ts';

export const BAIT_TEMPLATES: BaitTemplateDefinition[] = [
  {
    template_id: 'tpl_env_config',
    asset_type: 'fake_config',
    label: 'Fake Environment Config',
    summary: 'Synthetic .env file containing non-working canary credentials and staging DB placeholders.',
    default_name: 'Staging Environment Config',
    default_path: '/config/.env.staging',
    default_description: 'Deceptive environment configuration exposing synthetic canary keys.',
    response_format: 'text',
    sample_fields: {
      APP_ENV: 'staging',
      AWS_REGION: 'ap-south-1',
      AWS_ACCESS_KEY_ID: 'AKIAEXAMPLE0014STG01',
      S3_BUCKET: 'campus-staging-uploads',
      DB_HOST: '10.24.0.14',
      DB_NAME: 'campus_staging',
    },
    safety_note: 'Only fictional placeholder keys are generated. Real secrets are never accepted or served.',
  },
  {
    template_id: 'tpl_db_backup',
    asset_type: 'fake_database',
    label: 'Fake Database Backup',
    summary: 'Synthetic backup manifest and dummy schema snapshot metadata with zero real user rows.',
    default_name: 'Nightly DB Export Manifest',
    default_path: '/backups/campus_dump_manifest.json',
    default_description: 'Fictional SQL backup descriptor used to spot archive scraping attempts.',
    response_format: 'json',
    sample_fields: {
      backup_name: 'campus_nightly_2026_04.sql.gz',
      database_engine: 'PostgreSQL 16.2',
      schema_version: '2026.04.1',
      owner_team: 'platform-ops',
      checksum: 'sha256:4f9a2c8e1d7b3a5096e4c1d8f2a7b0e3',
    },
    safety_note: 'No real database dumps or binary archives are created or exposed.',
  },
  {
    template_id: 'tpl_admin_portal',
    asset_type: 'fake_admin_portal',
    label: 'Fake Admin Portal',
    summary: 'Synthetic admin login response that captures unauthorized panel discovery without granting access.',
    default_name: 'Legacy Admin Console',
    default_path: '/internal/admin-console',
    default_description: 'Controlled fake administrative gateway that flags reconnaissance and login probes.',
    response_format: 'html_mock',
    sample_fields: {
      portal_title: 'Operations Console',
      realm: 'internal-admin',
      auth_hint: 'Corporate SSO session required',
      contact: 'it-helpdesk@example.invalid',
    },
    safety_note: 'Returns a static synthetic response only; never accepts real logins or sets valid session cookies.',
  },
  {
    template_id: 'tpl_canary_creds',
    asset_type: 'fake_credentials',
    label: 'Fake Credentials / Canary Token',
    summary: 'Unique fictional API token bundle planted to alert immediately when accessed or copied.',
    default_name: 'Service API Key Canary',
    default_path: '/secrets/service_tokens.json',
    default_description: 'Synthetic token manifest embedded with a unique HoneyMux tracking identifier.',
    response_format: 'json',
    sample_fields: {
      service_name: 'internal-billing-sync',
      token_label: 'svc_ro_v2',
      api_key: 'stg_tok_EXAMPLE_74c9a2e10b84',
      environment: 'staging',
    },
    safety_note: 'Tokens are strictly synthetic markers tied to HoneyMux tracking IDs.',
  },
  {
    template_id: 'tpl_cloud_meta',
    asset_type: 'fake_cloud_resource',
    label: 'Fake Cloud Resource Metadata',
    summary: 'Fictional bucket inventory and service metadata mimicking a misconfigured cloud descriptor.',
    default_name: 'Cloud Storage Index Canary',
    default_path: '/cloud/bucket-metadata.json',
    default_description: 'Synthetic cloud storage manifest detecting automated enumeration.',
    response_format: 'json',
    sample_fields: {
      provider: 's3-compatible',
      bucket_name: 'portal-exports-staging',
      region: 'ap-south-1',
      access_policy: 'private',
    },
    safety_note: 'Never connects to real cloud APIs or real metadata endpoints.',
  },
  {
    template_id: 'tpl_internal_doc',
    asset_type: 'fake_document',
    label: 'Fake Internal Document',
    summary: 'Synthetic internal runbook or staff memo stub used to detect directory trawling.',
    default_name: 'Q4 Security Runbook Memo',
    default_path: '/docs/internal-runbook.txt',
    default_description: 'Fictional internal engineering memo created strictly for canary tracking.',
    response_format: 'text',
    sample_fields: {
      document_title: 'Deployment Runbook v3.2',
      classification: 'INTERNAL',
      last_updated: '2026-03-14',
      owner: 'Platform Engineering',
    },
    safety_note: 'Pure synthetic text only; never uploads executables or real staff records.',
  },
];

const BUILTIN_BAITS: {
  id: string;
  slug: string;
  name: string;
  assetType: BaitAssetType;
  description: string;
  resourcePath: string;
  trackingToken: string;
  contentTemplate: BaitContentTemplate;
}[] = [
  {
    id: 'bait_builtin_env',
    slug: 'builtin-env',
    name: 'Legacy .env Canary',
    assetType: 'fake_config',
    description: 'Built-in HoneyMux trap serving synthetic staging AWS & database canary credentials.',
    resourcePath: '/trap/.env',
    trackingToken: 'hm_trk_builtin_env',
    contentTemplate: {
      response_format: 'text',
      heading: 'Staging Environment Config',
      fields: {
        APP_ENV: 'staging',
        APP_NAME: 'PortalService',
        AWS_REGION: 'ap-south-1',
        AWS_ACCESS_KEY_ID: 'AKIAEXAMPLE0042STG99',
        S3_BUCKET: 'portal-staging-uploads',
        DB_HOST: '10.24.0.18',
        DB_PORT: '5432',
        DB_NAME: 'portal_staging',
        DB_USER: 'app_readonly',
        REDIS_HOST: '10.24.0.22',
      },
      synthetic_notice: '',
    },
  },
  {
    id: 'bait_builtin_wp_admin',
    slug: 'builtin-wp-admin',
    name: 'WordPress Admin Decoy',
    assetType: 'fake_admin_portal',
    description: 'Built-in WordPress admin discovery & credential-attempt canary route.',
    resourcePath: '/trap/wp-admin',
    trackingToken: 'hm_trk_builtin_wp',
    contentTemplate: {
      response_format: 'json',
      heading: 'WordPress Admin Login',
      fields: {
        realm: 'wp-admin',
        version: '6.5.2',
        auth_required: 'true',
        form_token: 'wp_auth_v65',
      },
      synthetic_notice: '',
    },
  },
  {
    id: 'bait_builtin_users_api',
    slug: 'builtin-users-api',
    name: 'Users Directory API Canary',
    assetType: 'fake_database',
    description: 'Built-in fake REST API listing synthetic readonly accounts.',
    resourcePath: '/trap/api/v1/users',
    trackingToken: 'hm_trk_builtin_users',
    contentTemplate: {
      response_format: 'json',
      heading: 'Users Directory API',
      fields: {
        page: '1',
        total: '2',
        sample_user_1: 'm.patel (viewer)',
        sample_user_2: 'svc_monitor (service_reader)',
      },
      synthetic_notice: '',
    },
  },
  {
    id: 'bait_builtin_phpmyadmin',
    slug: 'builtin-phpmyadmin',
    name: 'phpMyAdmin Console Decoy',
    assetType: 'fake_admin_portal',
    description: 'Built-in database administration console trap returning realistic 401 auth challenges.',
    resourcePath: '/trap/phpmyadmin',
    trackingToken: 'hm_trk_builtin_pma',
    contentTemplate: {
      response_format: 'json',
      heading: 'phpMyAdmin Sign In',
      fields: {
        server: 'MariaDB 10.11',
        session_tag: 'pma_sess_v5',
        status: '401 Unauthorized',
      },
      synthetic_notice: '',
    },
  },
];

function rowToBaitAsset(row: typeof baitAssets.$inferSelect): BaitAssetRecord {
  return {
    id: row.id,
    slug: row.slug,
    name: row.name,
    asset_type: row.assetType as BaitAssetType,
    description: row.description,
    website_id: row.websiteId,
    website_name: row.websiteName,
    resource_path: row.resourcePath,
    hosted_trap_url: row.isBuiltin ? row.resourcePath : `/trap/bait/${row.slug}`,
    tracking_token: row.trackingToken,
    status: row.status as BaitAssetStatus,
    is_builtin: row.isBuiltin,
    content_template: row.contentTemplate as BaitContentTemplate,
    trigger_count: row.triggerCount,
    last_triggered_at: row.lastTriggeredAt ? row.lastTriggeredAt.toISOString() : null,
    created_by_email: row.createdByEmail,
    created_at: row.createdAt.toISOString(),
    updated_at: row.updatedAt.toISOString(),
  };
}

function rowToBaitInteraction(
  row: typeof baitInteractions.$inferSelect,
): BaitInteractionRecord {
  return {
    id: row.id,
    bait_asset_id: row.baitAssetId,
    bait_name: row.baitName,
    asset_type: row.assetType,
    tracking_token: row.trackingToken,
    website_id: row.websiteId,
    website_name: row.websiteName,
    incident_id: row.incidentId,
    session_id: row.sessionId,
    event_id: row.eventId,
    source_pseudonym: row.sourcePseudonym,
    request_path: row.requestPath,
    request_method: row.requestMethod,
    request_category: row.requestCategory,
    redacted_summary: row.redactedSummary,
    triggered_at: row.triggeredAt.toISOString(),
  };
}

export async function ensureBuiltinBaitsSeeded(): Promise<void> {
  const legacyGiveaways = [
    'CANARY_HONEY_TOKEN_DO_NOT_USE',
    'wp-login-form-decoy',
    'decoy_svc_token_readonly',
    'pma_canary_session',
    'SANDBOXED DECOY CANARY',
  ];

  for (const item of BUILTIN_BAITS) {
    await db
      .insert(baitAssets)
      .values({
        id: item.id,
        slug: item.slug,
        name: item.name,
        assetType: item.assetType,
        description: item.description,
        websiteId: null,
        websiteName: 'Internal Decoy Gateway',
        resourcePath: item.resourcePath,
        trackingToken: item.trackingToken,
        status: 'active',
        isBuiltin: true,
        contentTemplate: item.contentTemplate,
        triggerCount: 0,
        createdByEmail: 'system',
      })
      .onConflictDoNothing({ target: baitAssets.id });

    // Upgrade older built-in rows that still expose giveaway strings without touching status/hit counts
    const [existing] = await db
      .select({ contentTemplate: baitAssets.contentTemplate, websiteName: baitAssets.websiteName })
      .from(baitAssets)
      .where(eq(baitAssets.id, item.id))
      .limit(1);
    if (existing) {
      const serialized = JSON.stringify(existing.contentTemplate ?? {});
      if (
        legacyGiveaways.some((token) => serialized.includes(token)) ||
        existing.websiteName === 'Live Canary Trap Gateway'
      ) {
        await db
          .update(baitAssets)
          .set({
            websiteName: 'Internal Decoy Gateway',
            description: item.description,
            contentTemplate: item.contentTemplate,
            updatedAt: new Date(),
          })
          .where(eq(baitAssets.id, item.id));
      }
    }
  }
}

export async function listBaitAssets(filters?: {
  websiteId?: string;
  status?: string;
  assetType?: string;
  search?: string;
}): Promise<BaitAssetRecord[]> {
  const rows = await db
    .select()
    .from(baitAssets)
    .orderBy(desc(baitAssets.isBuiltin), desc(baitAssets.createdAt));

  let items = rows.map(rowToBaitAsset);
  if (filters?.websiteId && filters.websiteId !== 'all') {
    items = items.filter((b) => b.website_id === filters.websiteId || b.website_id === null);
  }
  if (filters?.status && filters.status !== 'all') {
    items = items.filter((b) => b.status === filters.status);
  }
  if (filters?.assetType && filters.assetType !== 'all') {
    items = items.filter((b) => b.asset_type === filters.assetType);
  }
  if (filters?.search?.trim()) {
    const q = filters.search.trim().toLowerCase();
    items = items.filter(
      (b) =>
        b.name.toLowerCase().includes(q) ||
        b.resource_path.toLowerCase().includes(q) ||
        b.description.toLowerCase().includes(q) ||
        b.tracking_token.toLowerCase().includes(q),
    );
  }
  return items;
}

export async function listActiveBaitsForWebsite(websiteId: string): Promise<BaitAssetRecord[]> {
  const rows = await db
    .select()
    .from(baitAssets)
    .where(
      and(
        eq(baitAssets.status, 'active'),
        or(eq(baitAssets.websiteId, websiteId), eq(baitAssets.isBuiltin, true)),
      ),
    )
    .orderBy(desc(baitAssets.createdAt));
  return rows.map(rowToBaitAsset);
}

export async function findBaitBySlug(slug: string): Promise<BaitAssetRecord | null> {
  const rows = await db
    .select()
    .from(baitAssets)
    .where(eq(baitAssets.slug, slug))
    .limit(1);
  return rows[0] ? rowToBaitAsset(rows[0]) : null;
}

export async function findBaitByPath(
  path: string,
  websiteId?: string | null,
): Promise<BaitAssetRecord | null> {
  const cleanPath = path.split('?')[0];
  if (cleanPath.startsWith('/trap/bait/')) {
    const slug = cleanPath.replace('/trap/bait/', '').split('/')[0];
    if (slug) return findBaitBySlug(slug);
  }
  const rows = await db
    .select()
    .from(baitAssets)
    .where(eq(baitAssets.resourcePath, cleanPath));
  if (!rows.length) return null;
  if (websiteId) {
    const exact = rows.find((r) => r.websiteId === websiteId);
    if (exact) return rowToBaitAsset(exact);
  }
  const activeGlobal = rows.find((r) => r.status === 'active');
  return rowToBaitAsset(activeGlobal ?? rows[0]);
}

export async function createBaitAsset(input: {
  templateId?: string;
  name: string;
  assetType: string;
  description?: string;
  websiteId?: string | null;
  resourcePath: string;
  status?: 'active' | 'inactive';
  responseFormat?: 'text' | 'json' | 'html_mock';
  fields?: Record<string, unknown>;
  createdByEmail: string;
}): Promise<BaitAssetRecord> {
  const template = input.templateId
    ? BAIT_TEMPLATES.find((t) => t.template_id === input.templateId)
    : undefined;

  const resolvedType = input.assetType || template?.asset_type || 'fake_config';
  if (!isValidBaitType(resolvedType)) {
    throw new Error('Unsupported bait asset type.');
  }

  const pathCheck = validateBaitPath(input.resourcePath || template?.default_path || '');
  if (!pathCheck.valid) {
    throw new Error(pathCheck.error || 'Invalid resource path.');
  }

  let websiteName = 'Global / HoneyMux';
  let resolvedWebsiteId: string | null = null;
  if (input.websiteId && input.websiteId !== 'global') {
    const siteRows = await db
      .select({ id: websites.id, name: websites.name })
      .from(websites)
      .where(eq(websites.id, input.websiteId))
      .limit(1);
    if (!siteRows[0]) {
      throw new Error('Selected website was not found.');
    }
    resolvedWebsiteId = siteRows[0].id;
    websiteName = siteRows[0].name;
  }

  const safeName = redactText(input.name.trim(), 80);
  if (safeName.length < 2) {
    throw new Error('Bait name must be at least 2 characters.');
  }

  const shortSuffix = crypto.randomBytes(3).toString('hex');
  const slug = `${slugifyBait(safeName)}-${shortSuffix}`;
  const trackingToken = `hm_trk_${crypto.randomBytes(6).toString('hex')}`;
  const id = `bait_${crypto.randomUUID().slice(0, 12)}`;

  const sanitizedCustomFields = sanitizeTemplateFields(input.fields);
  const finalFields =
    Object.keys(sanitizedCustomFields).length > 0
      ? sanitizedCustomFields
      : template?.sample_fields ?? {
          note: 'Synthetic decoy marker created in HoneyMux Bait Studio.',
        };

  const contentTemplate: BaitContentTemplate = {
    response_format:
      input.responseFormat ?? template?.response_format ?? 'json',
    heading: safeName,
    fields: finalFields,
    synthetic_notice: '',
  };

  const [created] = await db
    .insert(baitAssets)
    .values({
      id,
      slug,
      name: safeName,
      assetType: resolvedType,
      description: redactText(
        input.description?.trim() || template?.default_description || '',
        280,
      ),
      websiteId: resolvedWebsiteId,
      websiteName,
      resourcePath: pathCheck.normalized,
      trackingToken,
      status: input.status === 'inactive' ? 'inactive' : 'active',
      isBuiltin: false,
      contentTemplate,
      triggerCount: 0,
      createdByEmail: input.createdByEmail,
    })
    .returning();

  return rowToBaitAsset(created);
}

export async function updateBaitAsset(
  id: string,
  patch: {
    name?: string;
    description?: string;
    status?: BaitAssetStatus;
    resourcePath?: string;
    fields?: Record<string, unknown>;
  },
): Promise<BaitAssetRecord | null> {
  const existingRows = await db
    .select()
    .from(baitAssets)
    .where(eq(baitAssets.id, id))
    .limit(1);
  const existing = existingRows[0];
  if (!existing) return null;

  let nextPath = existing.resourcePath;
  if (patch.resourcePath !== undefined && !existing.isBuiltin) {
    const check = validateBaitPath(patch.resourcePath);
    if (!check.valid) {
      throw new Error(check.error || 'Invalid resource path.');
    }
    nextPath = check.normalized;
  }

  let nextTemplate = existing.contentTemplate as BaitContentTemplate;
  if (patch.fields) {
    nextTemplate = {
      ...nextTemplate,
      fields: sanitizeTemplateFields(patch.fields),
    };
  }

  const nextStatus: BaitAssetStatus =
    patch.status && ['active', 'inactive', 'retired'].includes(patch.status)
      ? patch.status
      : (existing.status as BaitAssetStatus);

  const [updated] = await db
    .update(baitAssets)
    .set({
      name: patch.name ? redactText(patch.name.trim(), 80) : existing.name,
      description:
        patch.description !== undefined
          ? redactText(patch.description.trim(), 280)
          : existing.description,
      status: nextStatus,
      resourcePath: nextPath,
      contentTemplate: nextTemplate,
      updatedAt: new Date(),
    })
    .where(eq(baitAssets.id, id))
    .returning();

  return updated ? rowToBaitAsset(updated) : null;
}

export async function retireBaitAsset(id: string): Promise<BaitAssetRecord | null> {
  return updateBaitAsset(id, { status: 'retired' });
}

export async function getBaitDetail(id: string): Promise<BaitDetailPayload | null> {
  const rows = await db
    .select()
    .from(baitAssets)
    .where(eq(baitAssets.id, id))
    .limit(1);
  const row = rows[0];
  if (!row) return null;

  const interactionRows = await db
    .select()
    .from(baitInteractions)
    .where(eq(baitInteractions.baitAssetId, id))
    .orderBy(desc(baitInteractions.triggeredAt))
    .limit(200);

  const interactions = interactionRows.map(rowToBaitInteraction);
  const uniqueVisitors = new Set(interactions.map((i) => i.source_pseudonym)).size;
  const firstTriggered =
    interactions.length > 0 ? interactions[interactions.length - 1].triggered_at : null;

  const incidentIds = Array.from(
    new Set(interactions.map((i) => i.incident_id).filter((v): v is string => Boolean(v))),
  );
  let linkedIncidents: BaitDetailPayload['linked_incidents'] = [];
  if (incidentIds.length > 0) {
    const incRows = await db
      .select({
        id: incidents.id,
        title: incidents.title,
        severity: incidents.severity,
        status: incidents.status,
      })
      .from(incidents)
      .where(inArray(incidents.id, incidentIds));
    linkedIncidents = incRows.map((r) => ({
      id: r.id,
      title: r.title,
      severity: r.severity as IncidentSeverity,
      status: r.status as IncidentStatus,
    }));
  }

  return {
    asset: rowToBaitAsset(row),
    interactions,
    unique_visitors: uniqueVisitors,
    first_triggered_at: firstTriggered,
    linked_incidents: linkedIncidents,
  };
}

export async function listBaitInteractions(
  limit = 100,
): Promise<BaitInteractionRecord[]> {
  const rows = await db
    .select()
    .from(baitInteractions)
    .orderBy(desc(baitInteractions.triggeredAt))
    .limit(Math.max(1, Math.min(500, limit)));
  return rows.map(rowToBaitInteraction);
}

export function renderSyntheticBaitResponse(asset: BaitAssetRecord): {
  statusCode: number;
  contentType: string;
  body: string;
} {
  const tpl = asset.content_template;
  if (tpl.response_format === 'text') {
    const lines = Object.entries(tpl.fields).map(([k, v]) => `${k}=${v}`);
    return {
      statusCode: 200,
      contentType: 'text/plain; charset=utf-8',
      body: lines.join('\n'),
    };
  }
  if (tpl.response_format === 'html_mock') {
    const safeTitle = (tpl.heading || asset.name).replace(/[<>&"]/g, '');
    const rows = Object.entries(tpl.fields)
      .map(
        ([k, v]) =>
          `<div style="margin:6px 0;font-family:monospace;font-size:13px;color:#CBD5E1;"><strong style="color:#94A3B8;">${k.replace(/[<>&"]/g, '')}:</strong> ${v.replace(/[<>&"]/g, '')}</div>`,
      )
      .join('');
    return {
      statusCode: 401,
      contentType: 'text/html; charset=utf-8',
      body: `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${safeTitle}</title></head><body style="background:#0B111C;color:#E2E8F0;font-family:system-ui,sans-serif;padding:48px 16px;"><div style="max-width:440px;margin:0 auto;border:1px solid #1E293B;border-radius:10px;padding:28px;background:#111827;"><h2 style="margin:0 0 6px 0;color:#F8FAFC;font-size:18px;">${safeTitle}</h2><p style="font-size:13px;color:#94A3B8;margin:0 0 18px 0;">Sign in with your authorized account to continue.</p>${rows}<p style="margin-top:18px;font-size:12px;color:#F87171;">401 Unauthorized — Valid session required.</p></div></body></html>`,
    };
  }
  return {
    statusCode: 200,
    contentType: 'application/json; charset=utf-8',
    body: JSON.stringify(tpl.fields, null, 2),
  };
}
