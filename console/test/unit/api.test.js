import test from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { createApi, matchFromHand } from '../../src/api.js';

/** A pool that answers from a script and records every statement. */
function fakePool(answer) {
  const log = [];
  const run = async (sql, params = []) => {
    log.push({ sql: sql.replace(/\s+/g, ' ').trim(), params });
    return answer(sql, params) ?? { rows: [], rowCount: 0 };
  };
  return { log, query: run, connect: async () => ({ query: run, release() {} }) };
}

async function serve(pool) {
  const app = express();
  app.use((req, _res, next) => { req.operator = 'tester@example.test'; next(); });
  app.use('/api', createApi({ pool, config: { wazuhDashboardUrl: '', devLogin: true } }));
  const server = await new Promise((resolve) => { const s = app.listen(0, '127.0.0.1', () => resolve(s)); });
  const base = `http://127.0.0.1:${server.address().port}/api`;
  const send = async (method, path, body) => {
    const res = await fetch(base + path, { method, headers: { 'content-type': 'application/json', 'x-requested-with': 'aegis' }, body: body === undefined ? undefined : JSON.stringify(body) });
    return { status: res.status, body: await res.json() };
  };
  return { send, close: () => server.close(), base };
}

const ID = '11111111-1111-1111-1111-111111111111';
const writes = (log) => log.filter((l) => /^(INSERT|UPDATE|DELETE)/.test(l.sql) && !/change_log/.test(l.sql));

test('a floor lesson cannot be switched off from the page, and nothing is written', async () => {
  const pool = fakePool((sql) => (/FOR UPDATE/.test(sql) ? { rows: [{ id: ID, slug: 'ssh', floor: true, enabled: true }] } : null));
  const { send, close } = await serve(pool);
  try {
    const res = await send('PATCH', `/lessons/wazuh/${ID}`, { enabled: false });
    assert.equal(res.status, 403);
    assert.match(res.body.error, /floor/);
    assert.equal(writes(pool.log).length, 0);
    assert.ok(pool.log.some((l) => l.sql === 'ROLLBACK'));
  } finally { close(); }
});

test('a normal lesson is switched, and the change is logged with the signed-in address', async () => {
  const pool = fakePool((sql) => (/FOR UPDATE/.test(sql) ? { rows: [{ id: ID, slug: 'deploy', floor: false, enabled: true }] } : null));
  const { send, close } = await serve(pool);
  try {
    const res = await send('PATCH', `/lessons/falco/${ID}`, { enabled: false });
    assert.equal(res.status, 200);
    const update = pool.log.find((l) => /^UPDATE aegis\.falco_tuning SET enabled/.test(l.sql));
    assert.deepEqual(update.params, [ID, false]);
    const log = pool.log.find((l) => /INSERT INTO aegis.change_log/.test(l.sql));
    assert.equal(log.params[0], 'tester@example.test');
    assert.equal(log.params[1], 'lesson switched off');
    assert.ok(pool.log.some((l) => l.sql === 'COMMIT'));
  } finally { close(); }
});

test('an unknown detector never reaches the database as a table name', async () => {
  const pool = fakePool();
  const { send, close } = await serve(pool);
  try {
    const res = await send('PATCH', `/lessons/alert;drop/${ID}`, { enabled: true });
    assert.equal(res.status, 404);
    assert.equal(pool.log.length, 0);
  } finally { close(); }
});

const falcoAlertRow = {
  id: ID, at: new Date().toISOString(), detector: 'falco', rule_id: 'r1', rule_name: 'Rule one', server: 'web', level: 5, summary: 'A thing happened',
  dedupe_key: 'k', raw: { output_fields: { 'proc.name': 'ls', 'proc.cmdline': 'ls /srv/10.0.0.7' } },
};

test('This is normal is refused on the server when the match holds an address', async () => {
  const pool = fakePool((sql) => {
    if (/FROM aegis.alert WHERE id/.test(sql)) return { rows: [falcoAlertRow] };
    if (/FROM aegis.alert WHERE detector/.test(sql)) return { rows: [{ ...falcoAlertRow, id: '22222222-2222-2222-2222-222222222222', raw: { output_fields: { 'proc.name': 'cat' } } }] };
    return null;
  });
  const { send, close } = await serve(pool);
  try {
    const res = await send('POST', '/lessons/from-alert', { alertId: ID, reason: 'because it is ours' });
    assert.equal(res.status, 400);
    assert.match(res.body.error, /address/);
    assert.equal(writes(pool.log).length, 0);
  } finally { close(); }
});

test('This is normal needs a reason, and says so in plain words', async () => {
  const pool = fakePool();
  const { send, close } = await serve(pool);
  try {
    const res = await send('POST', '/lessons/from-alert', { alertId: ID, reason: '  ' });
    assert.equal(res.status, 400);
    assert.match(res.body.error, /Say why/);
    assert.equal(pool.log.length, 0);
  } finally { close(); }
});

test('This is normal with no neighbor asks for a pasted one, and writes nothing until it has one', async () => {
  const clean = { ...falcoAlertRow, raw: { output_fields: { 'proc.name': 'ls' } } };
  const pool = fakePool((sql) => (/FROM aegis.alert WHERE id/.test(sql) ? { rows: [clean] } : null));
  const { send, close } = await serve(pool);
  try {
    const res = await send('POST', '/lessons/from-alert', { alertId: ID, reason: 'ours' });
    assert.equal(res.status, 400);
    assert.match(res.body.error, /Paste one real example/);
    assert.equal(writes(pool.log).length, 0);
  } finally { close(); }
});

test('This is normal writes a lesson, its two samples, a log row and an asked run, and nothing else', async () => {
  const clean = { ...falcoAlertRow, raw: { output_fields: { 'proc.name': 'ls' } } };
  const neighbor = { ...clean, id: '33333333-3333-3333-3333-333333333333', raw: { output_fields: { 'proc.name': 'cat' } } };
  const pool = fakePool((sql) => {
    if (/FROM aegis.alert WHERE id/.test(sql)) return { rows: [clean] };
    if (/FROM aegis.alert WHERE detector/.test(sql)) return { rows: [neighbor] };
    if (/INSERT INTO aegis.falco_tuning/.test(sql)) return { rows: [{ id: 'lesson-id' }] };
    if (/INSERT INTO aegis.tuning_run/.test(sql)) return { rows: [{ id: 'run-id', state: 'asked', preview: false }] };
    return null;
  });
  const { send, close } = await serve(pool);
  try {
    const res = await send('POST', '/lessons/from-alert', { alertId: ID, reason: 'ours' });
    assert.equal(res.status, 200);
    assert.equal(res.body.run.id, 'run-id');
    const tables = writes(pool.log).map((l) => l.sql.match(/INTO aegis\.(\w+)/)[1]);
    assert.deepEqual(tables, ['falco_tuning', 'tuning_sample', 'tuning_run']);
    const samples = pool.log.find((l) => /INSERT INTO aegis.tuning_sample/.test(l.sql));
    assert.ok(samples.params.includes(JSON.stringify(clean.raw)), 'ours is the alert raw line');
    assert.ok(samples.params.includes(JSON.stringify(neighbor.raw)), 'neighbor is the uncovered alert');
    const run = pool.log.find((l) => /INSERT INTO aegis.tuning_run/.test(l.sql));
    assert.deepEqual(run.params, ['tester@example.test', false]);
  } finally { close(); }
});

test('a write from a page on another site is refused without the console header', async () => {
  const pool = fakePool();
  const { base, close } = await serve(pool);
  try {
    const res = await fetch(`${base}/runs`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
    assert.equal(res.status, 400);
    assert.equal(pool.log.length, 0);
  } finally { close(); }
});

test('ladder buttons insert a request row and cannot ask for anything else', async () => {
  const pool = fakePool((sql) => (/INSERT INTO aegis.ladder_request/.test(sql) ? { rows: [{ id: 'req', action: 'release', state: 'asked', result: '' }] } : null));
  const { send, close } = await serve(pool);
  try {
    assert.equal((await send('POST', '/ladder/requests', { action: 'release' })).status, 200);
    assert.equal((await send('POST', '/ladder/requests', { action: 'rm -rf /' })).status, 400);
    assert.equal(pool.log.filter((l) => /INSERT INTO aegis.ladder_request/.test(l.sql)).length, 1);
  } finally { close(); }
});

test('matchFromHand keeps only known fields, anchors a Wazuh pattern, and numbers the status codes', () => {
  assert.deepEqual(matchFromHand('falco', { proc: ' ls ', evil: 'x' }), { proc: 'ls' });
  assert.deepEqual(matchFromHand('wazuh', { parent_rule: '550', pattern: '/opt/app/a.js' }), { parent_rule: '550', pattern: '^/opt/app/a.js$', field: 'file' });
  assert.deepEqual(matchFromHand('crowdsec', { path: '/healthz', status: '204, 200', method: 'get' }), { path: '/healthz', status: [204, 200], method: 'GET' });
  assert.throws(() => matchFromHand('falco', {}), /at least one/);
  assert.throws(() => matchFromHand('crowdsec', { status: '99' }), /answer code/);
});

test('a lesson added by hand with an address in its match is refused', async () => {
  const pool = fakePool();
  const { send, close } = await serve(pool);
  try {
    const res = await send('POST', '/lessons', { detector: 'falco', title: 'A thing is normal', reason: 'ours', fields: { cmdline: 'nc 10.0.0.9 22' }, oursLine: 'a', neighborLine: 'b' });
    assert.equal(res.status, 400);
    assert.match(res.body.error, /address/);
    assert.equal(writes(pool.log).length, 0);
  } finally { close(); }
});
