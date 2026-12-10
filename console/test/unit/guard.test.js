import test from 'node:test';
import assert from 'node:assert/strict';
import { textHasAddress, matchHasAddress, reasonProblem, floorProblem, decideEntry, devLoginAllowed, tableFor } from '../../src/lib/guard.js';
import { advancedWriteProblem } from '../../src/advanced.js';
import { loadConfig } from '../../src/config.js';

test('an IPv4 address, a range, or an IPv6 address is refused anywhere in a match', () => {
  for (const bad of ['10.0.0.1', 'from 203.0.113.40 now', '192.168.0.0/16', '2001:db8::1', 'fe80::1ff:fe23:4567:890a', '2001:0db8:0000:0000:0000:0000:0000:0001']) {
    assert.equal(textHasAddress(bad), true, bad);
  }
  assert.equal(matchHasAddress({ cmdline: 'curl http://10.1.2.3/x' }), true);
  assert.equal(matchHasAddress({ nested: { deeper: ['ok', '172.16.0.9'] } }), true);
});

test('an address-shaped key is refused even with an innocent value', () => {
  assert.equal(matchHasAddress({ source_ip: 'anything' }), true);
  assert.equal(matchHasAddress({ cidr: 'x' }), true);
});

test('ordinary text, times and versions of three parts are fine', () => {
  for (const ok of ['/opt/app/releases/current', 'at 12:30:45', 'python 3.12.1', 'std::vector', '/healthz', 'pg_isready -q']) {
    assert.equal(textHasAddress(ok), false, ok);
  }
  assert.equal(matchHasAddress({ proc: 'ls', status: [204], tty: false }), false);
});

test('the reason is required', () => {
  assert.ok(reasonProblem(''));
  assert.ok(reasonProblem('  '));
  assert.ok(reasonProblem(undefined));
  assert.equal(reasonProblem('Our deploy copies every file'), null);
});

test('a floor is refused and a normal lesson is not', () => {
  assert.match(floorProblem({ floor: true }), /floor/);
  assert.equal(floorProblem({ floor: false }), null);
  assert.equal(floorProblem(null), null);
});

test('lesson tables map from detectors, and nothing else', () => {
  assert.equal(tableFor('falco'), 'falco_tuning');
  assert.equal(tableFor('x; drop table alert'), null);
  assert.equal(tableFor('constructor'), null);
});

test('operator allow-list: only a verified lowercase address that is on the list enters', () => {
  assert.deepEqual(decideEntry({ email: 'A@Example.org', emailVerified: true, isOperator: true }), { ok: true, email: 'a@example.org' });
  assert.equal(decideEntry({ email: 'a@example.org', emailVerified: true, isOperator: false }).ok, false);
  assert.equal(decideEntry({ email: 'a@example.org', emailVerified: false, isOperator: true }).ok, false);
  assert.equal(decideEntry({ email: '', isOperator: true }).ok, false);
  assert.equal(decideEntry({ email: 'a@other.org', emailVerified: true, allowedDomain: 'example.org', isOperator: true }).ok, false);
  assert.equal(decideEntry({ email: 'a@example.org', emailVerified: true, allowedDomain: 'example.org', isOperator: true }).ok, true);
});

test('the development sign-in needs the flag, a non-production environment, and the loopback address', () => {
  assert.equal(devLoginAllowed({ flag: '1', nodeEnv: 'development', host: '127.0.0.1' }), true);
  assert.equal(devLoginAllowed({ flag: '1', nodeEnv: 'production', host: '127.0.0.1' }), false);
  assert.equal(devLoginAllowed({ flag: '1', nodeEnv: 'development', host: '0.0.0.0' }), false);
  assert.equal(devLoginAllowed({ flag: '0', nodeEnv: 'development', host: '127.0.0.1' }), false);
});

test('the server refuses to start with the development sign-in on a public listener', () => {
  const base = { DATABASE_URL: 'postgres://x@127.0.0.1/db', AEGIS_DEV_LOGIN: '1' };
  assert.throws(() => loadConfig({ ...base, NODE_ENV: 'production', HOST: '127.0.0.1' }), /refused/);
  assert.throws(() => loadConfig({ ...base, HOST: '0.0.0.0' }), /refused/);
  assert.equal(loadConfig({ ...base, HOST: '127.0.0.1' }).devLogin, true);
});

test('production needs Google settings', () => {
  assert.throws(() => loadConfig({ DATABASE_URL: 'postgres://x@h/db', NODE_ENV: 'production' }), /GOOGLE_CLIENT_ID/);
});

test('Advanced: a floor lesson cannot be edited or deleted, a normal one can', () => {
  for (const action of ['edit', 'delete']) {
    assert.match(advancedWriteProblem({ table: 'falco_tuning', action, existing: { floor: true }, payload: { title: 'x' } }), /floor/);
  }
  assert.equal(advancedWriteProblem({ table: 'falco_tuning', action: 'edit', existing: { floor: false }, payload: { title: 'x', match: { proc: 'ls' } } }), null);
});

test('Advanced: an address in a match is refused, and a floor cannot be created from there', () => {
  assert.match(advancedWriteProblem({ table: 'wazuh_tuning', action: 'edit', existing: { floor: false }, payload: { match: { pattern: '^10.0.0.1$' } } }), /address/);
  assert.match(advancedWriteProblem({ table: 'falco_tuning', action: 'new', existing: null, payload: { floor: true } }), /floor/);
});

test('Advanced: the examples of a floor lesson are locked too', () => {
  assert.match(advancedWriteProblem({ table: 'tuning_sample', action: 'delete', existing: {}, floorOfSampleLesson: true }), /floor/);
  assert.equal(advancedWriteProblem({ table: 'tuning_sample', action: 'delete', existing: {}, floorOfSampleLesson: false }), null);
});
