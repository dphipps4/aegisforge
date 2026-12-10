// Two flows, in a real browser, against a local Postgres with the demo seed:
//  1. Alerts, This is normal, the two sentences, a reason, Apply, "waiting for the tuning script",
//     then the tuning script's answer (played by the test) and the dialog reports success.
//  2. A floor lesson's switch is locked.
import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { chromium } from 'playwright';
import { BASE, seed, adminQuery, startConsole } from './harness.mjs';

let server; let browser; let page;

before(async () => {
  await seed();
  await adminQuery("DELETE FROM aegis.tuning_sample WHERE tuning_id IN (SELECT id FROM aegis.falco_tuning WHERE created_by = 'dev@example.test')");
  await adminQuery("DELETE FROM aegis.falco_tuning WHERE created_by = 'dev@example.test'");
  await adminQuery("DELETE FROM aegis.tuning_run WHERE asked_by <> 'demo-seed'");
  server = await startConsole();
  browser = await chromium.launch();
  page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
  await page.goto(`${BASE}/auth/dev`);
});

after(async () => {
  await browser?.close();
  server?.stop();
});

test('This is normal: two sentences, a reason, Apply, waiting, then installed', async () => {
  await page.goto(`${BASE}/admin/pages/Alerts`);
  const row = page.locator('.af-row', { hasText: 'The database health check read a protected file' }).first();
  await row.getByRole('button', { name: 'This is normal' }).click();

  const dialog = page.getByRole('dialog');
  await dialog.getByText('Stop alerting on this?').waitFor();
  const quiet = await dialog.getByTestId('goes-quiet').innerText();
  const still = await dialog.getByTestId('still-alerts').innerText();
  assert.match(quiet, /^This goes quiet: the program "pg_isready"/);
  assert.match(still, /^This still alerts: .*Checked against a real example from/);

  // The reason is required.
  await dialog.getByRole('button', { name: 'Apply' }).click();
  await dialog.getByText('Say why this is normal').waitFor();

  await dialog.getByPlaceholder(/our deploy copies/).fill('The container health check runs every ten seconds.');
  await dialog.getByRole('button', { name: 'Apply' }).click();
  await dialog.getByText('Waiting for the tuning script').waitFor();

  const rows = (await adminQuery("SELECT id, state, preview, asked_by FROM aegis.tuning_run WHERE asked_by = 'dev@example.test'")).rows;
  assert.equal(rows.length, 1);
  assert.equal(rows[0].state, 'asked');
  assert.equal(rows[0].preview, false);
  assert.equal(rows[0].asked_by, 'dev@example.test');
  const lessons = (await adminQuery("SELECT count(*)::int AS n FROM aegis.falco_tuning WHERE origin = 'console' AND created_by = 'dev@example.test'")).rows[0].n;
  assert.equal(lessons, 1);
  const samples = (await adminQuery("SELECT kind FROM aegis.tuning_sample WHERE tuning_id = (SELECT id FROM aegis.falco_tuning WHERE created_by = 'dev@example.test') ORDER BY kind")).rows.map((r) => r.kind);
  assert.deepEqual(samples, ['neighbor', 'ours']);

  // The tuning script, which is not running here, answers by writing the row.
  await adminQuery(
    "UPDATE aegis.tuning_run SET state = 'installed', finished_at = now(), checks = $1 WHERE id = $2",
    [JSON.stringify([{ name: 'Falco loads the rules', ok: true, detail: 'no warnings' }, { name: 'Every example behaves', ok: true, detail: '2 of 2' }]), rows[0].id],
  );
  await dialog.getByText('Done. It is installed').waitFor({ timeout: 15000 });
  await dialog.getByText('Falco loads the rules').waitFor();
  await dialog.getByText('Every example behaves').waitFor();
});

test('A floor lesson has a locked switch and the server refuses to change it', async () => {
  await page.goto(`${BASE}/admin/pages/Tuning`);
  await page.getByRole('tab', { name: /Files and sign-ins/ }).click();
  const row = page.locator('.af-row', { hasText: 'A change to the SSH keys or the secrets folder trips the ladder' });
  await row.waitFor();
  const sw = row.getByRole('switch');
  assert.equal(await sw.isDisabled(), true);
  await row.getByText('locked').waitFor();

  const id = (await adminQuery("SELECT id FROM aegis.wazuh_tuning WHERE floor")).rows[0].id;
  const res = await page.evaluate(async (lessonId) => {
    const r = await fetch(`/api/lessons/wazuh/${lessonId}`, { method: 'PATCH', headers: { 'content-type': 'application/json', 'x-requested-with': 'aegis' }, body: '{"enabled":false}' });
    return { status: r.status, body: await r.json() };
  }, id);
  assert.equal(res.status, 403);
  assert.equal((await adminQuery("SELECT enabled FROM aegis.wazuh_tuning WHERE floor")).rows[0].enabled, true);
});
