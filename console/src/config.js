// Settings come from the environment. A secret is read from a file, never from a variable.
import { readFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { devLoginAllowed } from './lib/guard.js';

function readSecretFile(path) {
  return path ? readFileSync(path, 'utf8').trim() : '';
}

export function loadConfig(env = process.env) {
  const host = env.HOST || '127.0.0.1';
  const nodeEnv = env.NODE_ENV || 'development';
  const dev = env.AEGIS_DEV_LOGIN === '1';
  if (dev && !devLoginAllowed({ flag: env.AEGIS_DEV_LOGIN, nodeEnv, host })) {
    throw new Error('AEGIS_DEV_LOGIN=1 is refused: it needs NODE_ENV other than production and HOST=127.0.0.1.');
  }
  const consoleUrl = (env.CONSOLE_URL || `http://127.0.0.1:${env.PORT || 3000}`).replace(/\/$/, '');
  const config = {
    host,
    port: Number(env.PORT || 3000),
    nodeEnv,
    consoleUrl,
    secureCookies: consoleUrl.startsWith('https://'),
    devLogin: dev,
    devEmail: 'dev@example.test',
    googleClientId: env.GOOGLE_CLIENT_ID || '',
    googleClientSecret: readSecretFile(env.GOOGLE_CLIENT_SECRET_FILE),
    allowedDomain: (env.ALLOWED_DOMAIN || '').trim().toLowerCase(),
    wazuhDashboardUrl: (env.WAZUH_DASHBOARD_URL || '').trim(),
    sessionSecret: readSecretFile(env.SESSION_SECRET_FILE) || randomBytes(32).toString('hex'),
    databaseUrl: env.DATABASE_URL || '',
    databasePasswordFile: env.DATABASE_PASSWORD_FILE || '',
    databaseSchema: 'aegis',
  };
  if (!dev && (!config.googleClientId || !config.googleClientSecret)) {
    throw new Error('Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET_FILE, or run in development with AEGIS_DEV_LOGIN=1.');
  }
  if (!config.databaseUrl) throw new Error('Set DATABASE_URL.');
  return config;
}

/** The connection string with the password file's content filled in. */
export function databaseUrlWithPassword(config) {
  if (!config.databasePasswordFile) return config.databaseUrl;
  const url = new URL(config.databaseUrl);
  url.password = readSecretFile(config.databasePasswordFile);
  return url.toString();
}
