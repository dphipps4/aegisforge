// The console: Express in front, our own sign-in, our own /api, and AdminJS behind the sign-in.
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import pg from 'pg';
import { loadConfig } from './config.js';
import { createAuth } from './auth.js';
import { createApi } from './api.js';
import { createAdmin } from './admin.js';

const here = path.dirname(fileURLToPath(import.meta.url));

export function createPool(config) {
  return new pg.Pool({
    connectionString: config.databaseUrl,
    max: 5,
    ...(config.databasePasswordFile
      ? { password: async () => (await import('node:fs/promises')).readFile(config.databasePasswordFile, 'utf8').then((s) => s.trim()) }
      : {}),
  });
}

export async function createApp({ config, pool, withAdmin = true }) {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);
  app.use((_req, res, next) => {
    res.set({
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'same-origin',
      'X-Frame-Options': 'DENY',
    });
    next();
  });

  app.get('/healthz', (_req, res) => res.json({ ok: true }));
  const geistDir = path.join(here, '..', 'node_modules', 'geist', 'dist', 'fonts', 'geist-sans');
  app.use('/static/fonts', express.static(geistDir, { maxAge: '30d' }));
  app.use('/static', express.static(path.join(here, '..', 'public'), { maxAge: '1h' }));

  const auth = createAuth({ config, pool });
  app.use(auth.router);
  app.get('/', (_req, res) => res.redirect('/admin'));
  app.use('/api', auth.requireSession, createApi({ pool, config }));
  if (withAdmin) {
    const { router } = await createAdmin({ config, pool });
    app.use('/admin', auth.requireSession, router);
  }
  return app;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const config = loadConfig();
  const pool = createPool(config);
  const app = await createApp({ config, pool });
  app.listen(config.port, config.host, () => {
    console.log(`AegisForge console on http://${config.host}:${config.port}${config.devLogin ? ' (development sign-in is ON)' : ''}`);
  });
}
