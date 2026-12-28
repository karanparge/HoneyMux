import { Router } from 'express';
import { createRateLimiter } from '../../middleware/rateLimit.ts';
import {
  findBaitByPath,
  findBaitBySlug,
  renderSyntheticBaitResponse,
} from '../services/baitService.ts';
import { ensureSeeded, ingestEventAndEvaluate } from '../services/pipelineService.ts';

export const trapRouter = Router();

const trapLimiter = createRateLimiter({
  windowMs: 60_000,
  maxRequests: 60,
});

function extractClientIp(req: { headers: Record<string, unknown>; socket: { remoteAddress?: string } }): string {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) return fwd.split(',')[0].trim();
  return req.socket.remoteAddress || '127.0.0.1';
}

// Health check target for real internal decoy probes (does NOT create threat alerts)
trapRouter.get('/health', (req, res) => {
  const decoy = typeof req.query.decoy === 'string' ? req.query.decoy : 'vuln_web_api';
  res.setHeader('Server', 'nginx/1.24.0 (Ubuntu)');
  res.json({
    status: 'healthy',
    decoy,
    banner: 'nginx/1.24.0 (Ubuntu)',
    egress_policy: 'strict_egress_deny',
    timestamp: new Date().toISOString(),
  });
});

// Dynamic HoneyMux 2.0 Digital Bait route (returns 404 when inactive/retired)
trapRouter.all('/bait/:slug', trapLimiter, async (req, res) => {
  try {
    await ensureSeeded();
    const slug = String(req.params.slug || '').trim();
    const asset = await findBaitBySlug(slug);
    if (!asset || asset.status !== 'active') {
      res.status(404).json({ error: 'Not found' });
      return;
    }

    await ingestEventAndEvaluate({
      websiteId: asset.website_id || 'live_trap_gateway',
      websiteName: asset.website_name || 'Live Canary Trap Gateway',
      sourceLabel: 'decoy_trap',
      sourceIp: extractClientIp(req),
      path: `/trap/bait/${asset.slug}`,
      method: req.method,
      payload: `${req.method} ${asset.resource_path} [token=${asset.tracking_token}]`,
      decoyId: asset.asset_type === 'fake_admin_portal' ? 'opencanary_low' : 'vuln_web_api',
      targetService: 'http_api',
      eventType: 'bait_asset_interaction',
      matchedBait: asset,
    });

    const rendered = renderSyntheticBaitResponse(asset);
    res.setHeader('Server', 'nginx/1.24.0 (Ubuntu)');
    res.setHeader('Content-Type', rendered.contentType);
    res.status(rendered.statusCode).send(rendered.body);
  } catch (err) {
    console.error('Dynamic bait route error:', err);
    res.status(500).json({ error: 'Bait endpoint unavailable.' });
  }
});

trapRouter.all('/.env', trapLimiter, async (req, res) => {
  const isHealthProbe = req.headers['x-aegis-health-probe'] === '1';
  if (!isHealthProbe) {
    try {
      await ensureSeeded();
      const bait = await findBaitByPath('/trap/.env');
      if (bait && bait.status !== 'active') {
        res.status(404).send('Not found');
        return;
      }
      await ingestEventAndEvaluate({
        websiteId: 'live_trap_gateway',
        websiteName: 'Live Canary Trap Gateway',
        sourceLabel: 'decoy_trap',
        sourceIp: extractClientIp(req),
        path: '/trap/.env',
        method: req.method,
        payload: `${req.method} /trap/.env`,
        decoyId: 'vuln_web_api',
        targetService: 'http_api',
        eventType: 'canary_env_probe',
        matchedBait: bait,
      });
    } catch (err) {
      console.error('Trap /.env logging failed:', err);
    }
  }
  res.setHeader('Server', 'nginx/1.24.0 (Ubuntu)');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.send(
    [
      'APP_ENV=staging',
      'APP_NAME=PortalService',
      'AWS_REGION=ap-south-1',
      'AWS_ACCESS_KEY_ID=AKIAEXAMPLE0042STG99',
      'S3_BUCKET=portal-staging-uploads',
      'DB_HOST=10.24.0.18',
      'DB_PORT=5432',
      'DB_NAME=portal_staging',
      'DB_USER=app_readonly',
      'REDIS_HOST=10.24.0.22',
    ].join('\n'),
  );
});

trapRouter.all('/wp-admin', trapLimiter, async (req, res) => {
  try {
    await ensureSeeded();
    const bait = await findBaitByPath('/trap/wp-admin');
    if (bait && bait.status !== 'active') {
      res.status(404).json({ error: 'Not found' });
      return;
    }
    await ingestEventAndEvaluate({
      websiteId: 'live_trap_gateway',
      websiteName: 'Live Canary Trap Gateway',
      sourceLabel: 'decoy_trap',
      sourceIp: extractClientIp(req),
      path: '/trap/wp-admin',
      method: req.method,
      authOutcome: req.method === 'POST' ? 'failed' : 'none',
      payload: req.method === 'POST' ? 'wp-login credential attempt' : 'wp-admin discovery probe',
      decoyId: 'opencanary_low',
      targetService: 'http',
      eventType: req.method === 'POST' ? 'wp_login_failed' : 'wp_admin_probe',
      matchedBait: bait,
    });
  } catch (err) {
    console.error('Trap /wp-admin logging failed:', err);
  }
  res.setHeader('Server', 'Apache/2.4.58 (Ubuntu)');
  res.setHeader('Cache-Control', 'no-store');
  if (req.method === 'POST') {
    res.status(401).json({
      error: 'Invalid username or password.',
      code: 'invalid_credentials',
      realm: 'wp-admin',
      form_token: 'wp_auth_v65',
    });
    return;
  }
  res.status(200).json({
    realm: 'wp-admin',
    version: '6.5.2',
    auth_required: true,
    form_token: 'wp_auth_v65',
  });
});

trapRouter.all('/api/v1/users', trapLimiter, async (req, res) => {
  const rawQuery = typeof req.originalUrl === 'string' ? req.originalUrl : '/trap/api/v1/users';
  try {
    await ensureSeeded();
    const bait = await findBaitByPath('/trap/api/v1/users');
    if (bait && bait.status !== 'active') {
      res.status(404).json({ error: 'Not found' });
      return;
    }
    await ingestEventAndEvaluate({
      websiteId: 'live_trap_gateway',
      websiteName: 'Live Canary Trap Gateway',
      sourceLabel: 'decoy_trap',
      sourceIp: extractClientIp(req),
      path: '/trap/api/v1/users',
      method: req.method,
      payload: rawQuery,
      decoyId: 'vuln_web_api',
      targetService: 'http_api',
      eventType: 'api_users_canary_probe',
      matchedBait: bait,
    });
  } catch (err) {
    console.error('Trap /api/v1/users logging failed:', err);
  }
  res.setHeader('Server', 'nginx/1.24.0 (Ubuntu)');
  res.setHeader('Cache-Control', 'no-store');
  res.json({
    page: 1,
    limit: 25,
    total: 2,
    data: [
      { id: 1001, username: 'm.patel', email: 'm.patel@staging.local', role: 'viewer' },
      { id: 1002, username: 'svc_monitor', email: 'svc.monitor@staging.local', role: 'service_reader' },
    ],
  });
});

trapRouter.all(['/admin/login', '/phpmyadmin'], trapLimiter, async (req, res) => {
  const path = req.path.includes('phpmyadmin') ? '/trap/phpmyadmin' : '/trap/admin/login';
  try {
    await ensureSeeded();
    const bait = await findBaitByPath('/trap/phpmyadmin');
    if (path === '/trap/phpmyadmin' && bait && bait.status !== 'active') {
      res.status(404).json({ error: 'Not found' });
      return;
    }
    await ingestEventAndEvaluate({
      websiteId: 'live_trap_gateway',
      websiteName: 'Live Canary Trap Gateway',
      sourceLabel: 'decoy_trap',
      sourceIp: extractClientIp(req),
      path,
      method: req.method,
      authOutcome: 'failed',
      payload: `${req.method} ${path} canary auth probe`,
      decoyId: 'opencanary_low',
      targetService: 'http',
      eventType: 'admin_canary_probe',
      matchedBait: path === '/trap/phpmyadmin' ? bait : null,
    });
  } catch (err) {
    console.error('Trap admin logging failed:', err);
  }
  res.setHeader('Server', 'Apache/2.4.58 (Ubuntu)');
  res.setHeader('WWW-Authenticate', 'Basic realm="phpMyAdmin"');
  res.setHeader('Cache-Control', 'no-store');
  res.status(401).json({
    error: 'Access denied for user',
    code: 1045,
    server: 'MariaDB 10.11',
    session_tag: 'pma_sess_v5',
  });
});
