// Shared by the browser test and the screenshot script: start the console against a local Postgres
// loaded with db/schema.sql, db/roles.sql and the demo seed, in development sign-in mode.
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import pg from 'pg';

const here = path.dirname(fileURLToPath(import.meta.url));
export const consoleDir = path.join(here, '..', '..');
export const PORT = Number(process.env.AEGIS_TEST_PORT || 3199);
export const BASE = `http://127.0.0.1:${PORT}`;
const ADMIN_URL = process.env.AEGIS_TEST_ADMIN_URL || 'postgres://postgres:throwaway@127.0.0.1:54329/postgres';
const CONSOLE_URL = process.env.AEGIS_TEST_DATABASE_URL || 'postgres://svc_console:dev@127.0.0.1:54329/postgres';

export async function seed(extra = []) {
  const admin = new pg.Client({ connectionString: ADMIN_URL });
  await admin.connect();
  try {
    await admin.query(readFileSync(path.join(consoleDir, 'dev', 'seed_demo.sql'), 'utf8'));
    for (const file of extra) await admin.query(readFileSync(path.join(consoleDir, 'dev', file), 'utf8'));
  } finally {
    await admin.end();
  }
}

export async function adminQuery(sql, params) {
  const admin = new pg.Client({ connectionString: ADMIN_URL });
  await admin.connect();
  try { return await admin.query(sql, params); } finally { await admin.end(); }
}

export async function startConsole() {
  const child = spawn(process.execPath, ['src/server.js'], {
    cwd: consoleDir,
    env: { ...process.env, DATABASE_URL: CONSOLE_URL, AEGIS_DEV_LOGIN: '1', HOST: '127.0.0.1', PORT: String(PORT), CONSOLE_URL: BASE, NODE_ENV: 'development', WAZUH_DASHBOARD_URL: process.env.WAZUH_DASHBOARD_URL ?? '' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let out = '';
  child.stdout.on('data', (d) => { out += d; });
  child.stderr.on('data', (d) => { out += d; });
  for (let i = 0; i < 240; i++) {
    try {
      const res = await fetch(`${BASE}/healthz`);
      const page = await fetch(`${BASE}/admin/frontend/assets/app.bundle.js`, { redirect: 'manual' }).catch(() => null);
      if (res.ok && page) return { child, stop: () => child.kill() };
    } catch { /* not up yet */ }
    if (child.exitCode !== null) throw new Error(`the console exited: ${out}`);
    await new Promise((r) => setTimeout(r, 1000));
  }
  child.kill();
  throw new Error(`the console did not start: ${out}`);
}
