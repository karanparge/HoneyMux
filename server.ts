import 'dotenv/config';
import express from 'express';
import path from 'node:path';
import { createServer as createViteServer } from 'vite';
import { securityHeaders } from './src/middleware/rateLimit.ts';
import { trapRouter } from './src/server/routes/traps.ts';
import { apiRouter } from './src/server/routes/api.ts';
import { novacampusPreviewRouter } from './src/server/routes/novacampusPreview.ts';

async function startServer() {
  const app = express();
  const port = Number(process.env['PORT'] || 3000);
  const isProd = process.env['NODE_ENV'] === 'production';

  app.disable('x-powered-by');
  app.set('trust proxy', 1);
  app.use(securityHeaders);
  app.use(express.json({ limit: '2mb' }));

  // Public downloadable documentation/notes (supports ?dl=1 for forced attachment download)
  app.use('/downloads', (req, res, next) => {
    if (req.query.dl === '1') {
      const safeName = path.basename(req.path || 'download');
      if (safeName && safeName !== '/') {
        res.setHeader('Content-Disposition', `attachment; filename="${safeName}"`);
      }
    }
    next();
  }, express.static(path.resolve(process.cwd(), 'public', 'downloads')));

  // Public sandboxed canary trap routes capturing real requests directly into PostgreSQL
  app.use('/trap', trapRouter);

  // Live preview of the standalone NovaCampus University website (telemetry wired into HoneyMux)
  app.use('/novacampus', novacampusPreviewRouter);

  // Modular REST API (Firebase Auth RBAC + PostgreSQL persistence)
  app.use('/api', apiRouter);

  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const server = app.listen(port, '0.0.0.0', () => {
    console.log(`HoneyMux server listening on http://0.0.0.0:${port}`);
  });
  server.on('error', (err) => {
    console.error('HTTP server error:', err);
    process.exit(1);
  });
}

startServer().catch((err) => {
  console.error('Server startup failed:', err);
  process.exit(1);
});
