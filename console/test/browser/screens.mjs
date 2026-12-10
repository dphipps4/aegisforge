// Takes the screenshots in console/docs/screens: every screen at 1280x800 with the demo seed loaded,
// plus the calm empty states. Run with a local Postgres up: node test/browser/screens.mjs
import path from 'node:path';
import { chromium } from 'playwright';
import { BASE, consoleDir, seed, adminQuery, startConsole } from './harness.mjs';

const out = path.join(consoleDir, 'docs', 'screens');
const server = await startConsole();
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
await page.goto(`${BASE}/auth/dev`);

const shot = async (name, url, ready) => {
  await page.goto(`${BASE}${url}`);
  if (ready) await ready();
  await page.waitForTimeout(600);
  await page.screenshot({ path: path.join(out, `${name}.png`) });
  console.log('saved', name);
};

try {
  // The empty database first: nothing but the settings the schema itself loads.
  await seed();
  for (const t of ['tuning_sample', 'falco_tuning', 'crowdsec_tuning', 'wazuh_tuning', 'alert', 'drill_result', 'ladder_event', 'tuning_run', 'ladder_request']) {
    await adminQuery(`DELETE FROM aegis.${t}`);
  }
  await adminQuery("UPDATE aegis.channel SET enabled = (name = 'ntfy'), last_test_at = NULL, last_test_ok = NULL, ladder_only = (name = 'email')");
  await shot('empty-home', '/admin', () => page.getByText('All quiet.').waitFor());
  await shot('empty-alerts', '/admin/pages/Alerts', () => page.getByText('No alerts yet.').waitFor());
  await shot('empty-tuning', '/admin/pages/Tuning', () => page.getByText('No lessons here yet.').waitFor());
  await shot('empty-recovery', '/admin/pages/Recovery', () => page.getByText('No recovery drill has run yet.').waitFor());

  // The demo seed.
  await seed();
  await adminQuery("DELETE FROM aegis.tuning_run WHERE asked_by <> 'demo-seed'");
  await shot('1-home', '/admin', () => page.getByText('All quiet.').waitFor());
  await shot('2-alerts', '/admin/pages/Alerts', () => page.locator('.af-row').first().waitFor());

  await page.goto(`${BASE}/admin/pages/Alerts`);
  await page.locator('.af-row', { hasText: 'A deploy rewrote 14 files with the same content' }).first().getByRole('button', { name: 'This is normal' }).click();
  await page.getByTestId('still-alerts').waitFor();
  await page.getByRole('button', { name: 'Make it cover every file in this folder' }).click();
  await page.getByText('changes to any file in').waitFor();
  await page.getByPlaceholder(/our deploy copies/).fill('Our deploy copies every file each time.');
  await page.waitForTimeout(400);
  await page.screenshot({ path: path.join(out, '3-this-is-normal.png') });
  console.log('saved 3-this-is-normal');

  await shot('4-tuning', '/admin/pages/Tuning', () => page.getByText('The database health check is normal').waitFor());
  await page.getByRole('tab', { name: /Files and sign-ins/ }).click();
  await page.getByText('This is a floor.').waitFor();
  await page.waitForTimeout(400);
  await page.screenshot({ path: path.join(out, '4b-tuning-floor.png') });
  console.log('saved 4b-tuning-floor');

  await shot('5-ladder-quiet', '/admin/pages/Ladder', () => page.getByText('The ladder is ready.').waitFor());
  await seed(['seed_incident.sql']);
  await shot('5b-ladder-incident', '/admin/pages/Ladder', () => page.getByText(/^Contained\./).waitFor());
  await adminQuery("DELETE FROM aegis.ladder_event WHERE actor = 'demo-incident'");
  await shot('6-recovery', '/admin/pages/Recovery', () => page.getByText(/You can be back in/).waitFor());
  await shot('7-channels', '/admin/pages/Channels', () => page.getByText('Phone push (ntfy)').waitFor());
} finally {
  await browser.close();
  server.stop();
}
