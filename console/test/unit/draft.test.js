import test from 'node:test';
import assert from 'node:assert/strict';
import { draftLesson, draftMatch, pickNeighbor, covers, fieldsOf, goesQuiet, stillAlerts } from '../../src/lib/draft.js';

const at = (daysAgo) => new Date(Date.now() - daysAgo * 86400000).toISOString();

const falcoAlert = (over = {}, fields = {}) => ({
  id: 'a1000000-0000-0000-0000-000000000001', at: at(0), detector: 'falco', rule_id: 'read_sensitive_file', rule_name: 'Read sensitive file',
  server: 'data', level: 5, summary: 'The database health check read a protected file', dedupe_key: 'falco:read:data', state: 'recorded',
  raw: { output_fields: { 'container.name': 'db', 'proc.name': 'pg_isready', 'proc.pname': 'sh', 'user.name': 'postgres', 'proc.cwd': '/', 'proc.cmdline': 'pg_isready -q', 'proc.tty': 0, ...fields } },
  ...over,
});

const crowdAlert = (over = {}, request = {}) => ({
  id: 'b1000000-0000-0000-0000-000000000001', at: at(0), detector: 'crowdsec', rule_id: 'http-probing', rule_name: 'Probing', server: 'web', level: 5,
  summary: 'The health check keeps calling /healthz', dedupe_key: 'crowdsec:probe:web',
  raw: { scenario: 'http-probing', source: { ip: '203.0.113.9' }, request: { path: '/healthz', method: 'GET', status: 404, ...request } }, ...over,
});

const wazuhAlert = (over = {}, syscheck = {}) => ({
  id: 'c1000000-0000-0000-0000-000000000001', at: at(0), detector: 'wazuh', rule_id: '550', rule_name: 'Integrity checksum changed', server: 'web', level: 7,
  summary: 'A deploy rewrote 14 files with the same content', dedupe_key: 'wazuh:550:web',
  raw: { rule: { id: '550' }, syscheck: { path: '/opt/app/releases/current/a.js', changed_attributes: ['mtime'], ...syscheck } }, ...over,
});

test('falco: the draft uses every field the event carries, and nothing about an address', () => {
  const m = draftMatch(falcoAlert());
  assert.deepEqual(m, { rule: 'Read sensitive file', container: 'db', proc: 'pg_isready', parent: 'sh', user: 'postgres', cwd: '/', cmdline: 'pg_isready -q', tty: false });
});

test('falco: a terminal is recorded as tty true', () => {
  assert.equal(draftMatch(falcoAlert({}, { 'proc.tty': 34816 })).tty, true);
});

test('crowdsec: path, method and status, and the address stays out', () => {
  const m = draftMatch(crowdAlert());
  assert.deepEqual(m, { path: '/healthz', method: 'GET', status: [404] });
  assert.ok(!JSON.stringify(m).includes('203.0.113'));
});

test('crowdsec: a request path makes it a trust lesson', () => {
  const d = draftLesson(crowdAlert(), []);
  assert.equal(d.kind, 'trust');
  assert.deepEqual(d.action, { do: 'trust' });
});

test('wazuh: parent rule, the file field, an anchored pattern, the changed attribute and the server role', () => {
  const m = draftMatch(wazuhAlert());
  assert.equal(m.parent_rule, '550');
  assert.equal(m.field, 'file');
  assert.equal(m.pattern, '^/opt/app/releases/current/a\\.js$');
  assert.equal(m.changed, '^(?:mtime)$');
  assert.equal(m.server, 'web');
  assert.ok(new RegExp(m.pattern).test('/opt/app/releases/current/a.js'));
  assert.ok(!new RegExp(m.pattern).test('/opt/app/releases/current/a.jsx'));
});

test('wazuh: with no file, the draft anchors on the whole log line', () => {
  const a = wazuhAlert({ rule_id: '5710', raw: { full_log: 'sshd: Failed password for invalid user x (a+b)' } });
  const m = draftMatch(a);
  assert.equal(m.field, 'full_log');
  assert.ok(new RegExp(m.pattern).test('sshd: Failed password for invalid user x (a+b)'));
});

test('the draft covers the alert it came from, for every detector', () => {
  for (const a of [falcoAlert(), crowdAlert(), wazuhAlert()]) {
    assert.equal(covers(a.detector, draftMatch(a), a), true, a.detector);
  }
});

test('neighbor: the most recent alert from the same rule that the match does NOT cover', () => {
  const ours = falcoAlert();
  const same = falcoAlert({ id: 'a2', at: at(0.1) });
  const other = falcoAlert({ id: 'a3', at: at(3), summary: 'older, different program' }, { 'proc.name': 'cat' });
  const newer = falcoAlert({ id: 'a4', at: at(1), summary: 'newer, different user' }, { 'user.name': 'root' });
  const otherRule = falcoAlert({ id: 'a5', at: at(0.5), rule_id: 'other' }, { 'proc.name': 'cat' });
  const picked = pickNeighbor(ours, draftMatch(ours), [same, other, newer, otherRule]);
  assert.equal(picked.id, 'a4');
});

test('neighbor: none when every sibling is covered', () => {
  const ours = falcoAlert();
  assert.equal(pickNeighbor(ours, draftMatch(ours), [falcoAlert({ id: 'x' }), falcoAlert({ id: 'y' })]), null);
  const d = draftLesson(ours, [falcoAlert({ id: 'x' })]);
  assert.equal(d.neighbor, null);
  assert.match(d.needsNeighbor, /Paste one real example/);
});

test('wazuh neighbor: a different file or a different kind of change is not covered', () => {
  const ours = wazuhAlert();
  const content = wazuhAlert({ id: 'w2', at: at(2) }, { path: '/opt/app/releases/current/a.js', changed_attributes: ['sha256'] });
  assert.equal(pickNeighbor(ours, draftMatch(ours), [content]).id, 'w2');
});

test('two sentences, the first starting "This goes quiet:" and the second "This still alerts:"', () => {
  const ours = falcoAlert();
  const neighbor = falcoAlert({ id: 'n', at: '2026-11-14T12:00:00Z' }, { 'proc.name': 'cat' });
  const d = draftLesson(ours, [neighbor]);
  assert.match(d.quiet, /^This goes quiet: the program "pg_isready"/);
  assert.match(d.quiet, /inside the "db" container/);
  assert.match(d.still, /^This still alerts: the same rule when it sees a different program/);
  assert.match(d.still, /Checked against a real example from November 14\.$/);
  for (const s of [d.quiet, d.still]) assert.equal((s.match(/\. /g) || []).length <= 1, true);
});

test('the sentences name no em dash and no address', () => {
  const d = draftLesson(crowdAlert(), [crowdAlert({ id: 'z', at: at(5) }, { path: '/login', status: 401 })]);
  assert.ok(!d.quiet.includes('—') && !d.still.includes('—'));
  assert.ok(!/\d+\.\d+\.\d+\.\d+/.test(d.quiet + d.still));
});

test('the ours sample is the alert raw line; the neighbor sample carries its rule and level', () => {
  const ours = falcoAlert();
  const neighbor = falcoAlert({ id: 'n', level: 9 }, { 'proc.name': 'cat' });
  const d = draftLesson(ours, [neighbor]);
  assert.equal(d.ours.line, JSON.stringify(ours.raw));
  assert.deepEqual(d.ours.expect, { quiet: true });
  assert.deepEqual(d.neighbor.expect, { rule: 'read_sensitive_file', level: 9 });
});

test('a match that carries an address is flagged as a problem on the draft', () => {
  const d = draftLesson(falcoAlert({}, { 'proc.cmdline': 'curl http://10.0.0.5/x' }), []);
  assert.match(d.problem, /address/);
});

test('seen count and period come from the alerts that share the dedupe key', () => {
  const ours = falcoAlert({ at: at(0) });
  const d = draftLesson(ours, [falcoAlert({ id: 'o1', at: at(14.6) }), falcoAlert({ id: 'o2', at: at(3) }), falcoAlert({ id: 'o3', dedupe_key: 'something else', at: at(40) })]);
  assert.equal(d.seen_count, 3);
  assert.equal(d.seen_period, 'in 15 days');
});

test('fieldsOf reads Falco fields from the event, with a flat fallback', () => {
  assert.equal(fieldsOf({ detector: 'falco', raw: { proc: 'ls' } }).proc, 'ls');
});

test('goesQuiet and stillAlerts handle a match with no fields', () => {
  assert.match(goesQuiet({ detector: 'falco', server: 'web' }, {}), /every event from this rule/);
  assert.match(stillAlerts({ detector: 'falco' }, {}, null), /anything/);
});

test('wazuh: widening covers every file in the folder, and a content change in the folder still alerts', () => {
  const ours = wazuhAlert();
  const m = draftMatch(ours, { widen: true });
  assert.equal(m.pattern, '^/opt/app/releases/current/');
  const sibling = wazuhAlert({ id: 'w3' }, { path: '/opt/app/releases/current/b.js' });
  assert.equal(covers('wazuh', m, sibling), true);
  const content = wazuhAlert({ id: 'w4', at: at(2) }, { path: '/opt/app/releases/current/b.js', changed_attributes: ['sha256'] });
  assert.equal(covers('wazuh', m, content), false);
  const d = draftLesson(ours, [sibling, content], new Date(), { widen: true });
  assert.match(d.quiet, /changes to any file in \/opt\/app\/releases\/current\/, when only mtime changed/);
  assert.equal(d.neighbor.alertId, 'w4');
  assert.equal(d.canWiden, true);
});
