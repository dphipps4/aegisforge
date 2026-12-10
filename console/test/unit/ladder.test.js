import test from 'node:test';
import assert from 'node:assert/strict';
import { ladderState, duration, levelWords } from '../../src/lib/ladder.js';
import { sign, verify, parseCookies } from '../../src/lib/session.js';

const settings = [1, 2, 3, 4].map((rung) => ({ rung, release_minutes: 30 }));
const ev = (minAgo, rung, action, detail = {}) => ({ at: new Date(Date.now() - minAgo * 60000).toISOString(), rung, action, detail });

test('a quiet day: no events, or a trip that was released', () => {
  assert.equal(ladderState([], settings).incident, false);
  assert.equal(ladderState([ev(50, 0, 'trip'), ev(20, 0, 'auto_release')], settings).incident, false);
});

test('an incident: the rungs that are on, and the minutes left before it releases itself', () => {
  const s = ladderState([ev(6, 0, 'trip', { summary: 'A key changed' }), ev(6, 1, 'trip'), ev(6, 2, 'trip')], settings);
  assert.equal(s.incident, true);
  assert.deepEqual(Object.keys(s.rungsOn).sort(), ['1', '2']);
  assert.equal(s.minutesLeft, 24);
  assert.equal(s.held, false);
  assert.equal(s.detail.summary, 'A key changed');
});

test('held means no countdown', () => {
  const s = ladderState([ev(6, 0, 'trip'), ev(2, 0, 'hold')], settings);
  assert.equal(s.held, true);
  assert.equal(s.minutesLeft, null);
});

test('a new trip after a release is a new incident', () => {
  const s = ladderState([ev(90, 0, 'trip'), ev(60, 0, 'release'), ev(3, 0, 'trip')], settings);
  assert.equal(s.incident, true);
  assert.equal(s.minutesLeft, 27);
});

test('a larger release time in a hand-edited row never counts for more than thirty minutes', () => {
  const s = ladderState([ev(1, 0, 'trip')], [{ rung: 1, release_minutes: 500 }]);
  assert.ok(s.minutesLeft <= 30);
});

test('durations and level words', () => {
  assert.equal(duration(252), '4 min 12 s');
  assert.equal(duration(48), '48 s');
  assert.equal(levelWords(10), 'Serious');
  assert.equal(levelWords(11), 'Serious');
});

test('a signed cookie verifies, expires, and cannot be altered', () => {
  const t = sign({ email: 'a@example.test' }, 'secret', 60);
  assert.equal(verify(t, 'secret').email, 'a@example.test');
  assert.equal(verify(t, 'other'), null);
  assert.equal(verify(t, 'secret', Date.now() + 120000), null);
  const [body, mac] = t.split('.');
  const forged = Buffer.from(JSON.stringify({ email: 'evil@example.test', exp: 9999999999 })).toString('base64url');
  assert.equal(verify(`${forged}.${mac}`, 'secret'), null);
  assert.equal(verify(`${body}.`, 'secret'), null);
  assert.equal(verify('garbage', 'secret'), null);
});

test('cookies parse', () => {
  assert.deepEqual(parseCookies('a=1; b=two%20words'), { a: '1', b: 'two words' });
});
