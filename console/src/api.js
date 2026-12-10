// The console's own endpoints. They read rows and write rows; nothing here runs a command or calls a server.
import express from 'express';
import { draftLesson } from './lib/draft.js';
import {
  matchHasAddress, ADDRESS_REFUSAL, reasonProblem, floorProblem, tableFor, DETECTORS, LESSON_TABLES,
} from './lib/guard.js';
import { ladderState, levelWords } from './lib/ladder.js';

export const PAGE_SIZE = 20;

// The fields a person may fill in by hand, per detector. The server builds the match from these and nothing else.
export const HAND_FIELDS = {
  falco: ['rule', 'proc', 'parent', 'container', 'user', 'cwd', 'cmdline'],
  crowdsec: ['path', 'path_prefix', 'method', 'status'],
  wazuh: ['parent_rule', 'pattern', 'server'],
};

class Plain extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

async function withTx(pool, fn) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const out = await fn(client);
    await client.query('COMMIT');
    return out;
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    client.release();
  }
}

const logChange = (q, actor, what, target = '', detail = {}) =>
  q.query('INSERT INTO aegis.change_log (actor, what, target, detail) VALUES ($1, $2, $3, $4)', [actor, what, target, JSON.stringify(detail)]);

const askRun = async (q, actor, preview) =>
  (await q.query('INSERT INTO aegis.tuning_run (asked_by, preview) VALUES ($1, $2) RETURNING id, state, preview', [actor, !!preview])).rows[0];

/** Build the stored match from the hand-filled fields. */
export function matchFromHand(detector, fields) {
  const out = {};
  for (const key of HAND_FIELDS[detector]) {
    const v = typeof fields?.[key] === 'string' ? fields[key].trim() : '';
    if (v) out[key] = v;
  }
  if (detector === 'crowdsec' && out.status) {
    const codes = out.status.split(/[,\s]+/).filter(Boolean).map(Number);
    if (codes.some((n) => !Number.isInteger(n) || n < 100 || n > 599)) throw new Plain(400, 'An answer code is a number from 100 to 599.');
    out.status = codes;
  }
  if (detector === 'crowdsec' && out.method) out.method = out.method.toUpperCase();
  if (detector === 'wazuh' && out.pattern) {
    if (!out.pattern.startsWith('^')) out.pattern = '^' + out.pattern;
    if (!out.pattern.endsWith('$')) out.pattern += '$';
    try { new RegExp(out.pattern); } catch { throw new Plain(400, 'That file pattern is not valid.'); }
    out.field = 'file';
  }
  if (Object.keys(out).length === 0) throw new Plain(400, 'Fill in at least one thing to match, so the lesson is as narrow as it can be.');
  return out;
}

export function createApi({ pool, config }) {
  const router = express.Router();
  router.use(express.json({ limit: '256kb' }));

  // A browser must send this header on writes, so a page on another site cannot post here.
  router.use((req, res, next) => {
    if (req.method !== 'GET' && req.get('x-requested-with') !== 'aegis') {
      return res.status(400).json({ error: 'That request did not come from the console.' });
    }
    next();
  });

  const route = (fn) => async (req, res) => {
    try {
      res.json(await fn(req, res));
    } catch (e) {
      if (e instanceof Plain) return res.status(e.status).json({ error: e.message });
      console.error(e);
      res.status(500).json({ error: 'Something went wrong on our side. Nothing was changed.' });
    }
  };
  const who = (req) => req.operator;

  router.get('/me', route((req) => ({ email: who(req), dashboardUrl: config.wazuhDashboardUrl || null, devMode: config.devLogin })));

  // ---- Home ------------------------------------------------------------------------------------
  router.get('/home', route(async () => {
    const one = async (sql) => (await pool.query(sql)).rows[0];
    const counts = await one(`
      SELECT
        count(*) FILTER (WHERE state = 'blocked' AND at >= date_trunc('month', now()))::int AS blocked_month,
        count(*) FILTER (WHERE detector = 'crowdsec' AND state = 'blocked' AND at >= date_trunc('day', now()))::int AS door_today,
        count(*) FILTER (WHERE detector = 'falco' AND at >= date_trunc('day', now()))::int AS inside_today,
        count(*) FILTER (WHERE detector = 'wazuh' AND at >= date_trunc('day', now()))::int AS files_today,
        count(*) FILTER (WHERE detector = 'wazuh' AND state = 'told' AND at >= date_trunc('day', now()))::int AS files_told_today,
        count(*) FILTER (WHERE state = 'told' AND at >= now() - interval '24 hours')::int AS told_day
      FROM aegis.alert`);
    const settings = (await pool.query('SELECT * FROM aegis.ladder_setting ORDER BY rung')).rows;
    const events = (await pool.query("SELECT * FROM aegis.ladder_event WHERE at >= now() - interval '2 days' ORDER BY at")).rows;
    const drill = (await pool.query("SELECT * FROM aegis.drill_result WHERE kind = 'recovery' ORDER BY at DESC LIMIT 1")).rows[0] || null;
    return { counts, settings, ladder: ladderState(events, settings), drill, dashboardUrl: config.wazuhDashboardUrl || null, now: new Date().toISOString() };
  }));

  // ---- Alerts ----------------------------------------------------------------------------------
  router.get('/alerts', route(async (req) => {
    const page = Math.max(1, parseInt(req.query.page, 10) || 1);
    const total = (await pool.query('SELECT count(*)::int AS n FROM aegis.alert')).rows[0].n;
    const rows = (await pool.query(
      `SELECT a.*, (SELECT count(*)::int FROM aegis.alert b WHERE b.dedupe_key = a.dedupe_key AND b.at >= now() - interval '7 days') AS week_count
         FROM aegis.alert a ORDER BY a.at DESC LIMIT $1 OFFSET $2`,
      [PAGE_SIZE, (page - 1) * PAGE_SIZE])).rows;
    return { alerts: rows, page, pageSize: PAGE_SIZE, total, pages: Math.max(1, Math.ceil(total / PAGE_SIZE)) };
  }));

  async function loadDraft(q, alertId, widen = false) {
    const alert = (await q.query('SELECT * FROM aegis.alert WHERE id = $1', [alertId])).rows[0];
    if (!alert) throw new Plain(404, 'That alert is gone.');
    const siblings = (await q.query(
      'SELECT * FROM aegis.alert WHERE detector = $1 AND rule_id = $2 AND id <> $3 ORDER BY at DESC LIMIT 300',
      [alert.detector, alert.rule_id, alert.id])).rows;
    return { alert, draft: draftLesson(alert, siblings, new Date(), { widen }) };
  }

  router.get('/alerts/:id/draft', route(async (req) => {
    if (!/^[0-9a-f-]{36}$/i.test(req.params.id)) throw new Plain(404, 'That alert is gone.');
    const { alert, draft } = await loadDraft(pool, req.params.id, req.query.widen === '1');
    return { alert: { id: alert.id, summary: alert.summary, detector: alert.detector, server: alert.server }, draft };
  }));

  router.post('/lessons/from-alert', route(async (req) => {
    const { alertId, reason, neighborLine, preview, widen } = req.body || {};
    if (!/^[0-9a-f-]{36}$/i.test(String(alertId))) throw new Plain(404, 'That alert is gone.');
    const bad = reasonProblem(reason);
    if (bad) throw new Plain(400, bad);
    return withTx(pool, async (tx) => {
      const { alert, draft } = await loadDraft(tx, alertId, widen === true);
      if (draft.problem || matchHasAddress(draft.match)) throw new Plain(400, ADDRESS_REFUSAL);
      const table = tableFor(alert.detector);
      let neighbor = draft.neighbor;
      if (!neighbor) {
        const pasted = typeof neighborLine === 'string' ? neighborLine.trim() : '';
        if (!pasted) throw new Plain(400, draft.needsNeighbor);
        neighbor = { line: pasted, expect: { rule: String(alert.rule_id), level: alert.level } };
      }
      const existing = (await tx.query(`SELECT id FROM aegis.${table} WHERE source_alert = $1 AND origin = 'console'`, [alert.id])).rows[0];
      let lessonId = existing?.id;
      if (!lessonId) {
        lessonId = (await tx.query(
          `INSERT INTO aegis.${table} (slug, title, kind, match, action, reason, seen_count, seen_period, source_alert, origin, created_by)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'console', $10) RETURNING id`,
          [draft.slug, draft.title, draft.kind, JSON.stringify(draft.match), JSON.stringify(draft.action), reason.trim(),
            draft.seen_count, draft.seen_period, alert.id, who(req)])).rows[0].id;
        await tx.query(
          `INSERT INTO aegis.tuning_sample (detector, tuning_id, kind, line, expect, note) VALUES
             ($1, $2, 'ours', $3, $4, 'the alert this lesson came from'),
             ($1, $2, 'neighbor', $5, $6, 'a real alert that must still alarm')`,
          [alert.detector, lessonId, draft.ours.line, JSON.stringify(draft.ours.expect), neighbor.line, JSON.stringify(neighbor.expect)]);
        await logChange(tx, who(req), 'lesson added', `${table}:${draft.slug}`, { from_alert: alert.id, reason: reason.trim() });
      }
      const run = await askRun(tx, who(req), preview);
      await logChange(tx, who(req), preview ? 'rule preview asked' : 'tuning applied', `run:${run.id}`);
      return { lessonId, run };
    });
  }));

  // ---- Tuning ----------------------------------------------------------------------------------
  router.get('/lessons', route(async (req) => {
    const detector = DETECTORS.includes(req.query.detector) ? req.query.detector : 'falco';
    const table = tableFor(detector);
    const lessons = (await pool.query(
      `SELECT t.*, (SELECT count(*)::int FROM aegis.tuning_sample s WHERE s.detector = $1 AND s.tuning_id = t.id AND s.kind = 'ours') AS ours,
                   (SELECT count(*)::int FROM aegis.tuning_sample s WHERE s.detector = $1 AND s.tuning_id = t.id AND s.kind = 'neighbor') AS neighbors
         FROM aegis.${table} t ORDER BY t.floor DESC, t.created_at`, [detector])).rows;
    const lastRun = (await pool.query('SELECT id, state, preview, asked_at, finished_at, checks, error FROM aegis.tuning_run ORDER BY asked_at DESC LIMIT 1')).rows[0] || null;
    const lastInstalled = (await pool.query("SELECT finished_at FROM aegis.tuning_run WHERE state = 'installed' AND NOT preview ORDER BY finished_at DESC LIMIT 1")).rows[0];
    const since = lastInstalled?.finished_at || new Date(0);
    let pending = 0;
    for (const t of Object.values(LESSON_TABLES)) {
      pending += (await pool.query(`SELECT count(*)::int AS n FROM aegis.${t} WHERE updated_at > $1`, [since])).rows[0].n;
    }
    const counts = {};
    for (const d of DETECTORS) counts[d] = (await pool.query(`SELECT count(*)::int AS n FROM aegis.${tableFor(d)}`)).rows[0].n;
    return { detector, lessons, lastRun, lastInstalledAt: lastInstalled?.finished_at || null, pending, counts, fields: HAND_FIELDS };
  }));

  router.patch('/lessons/:detector/:id', route(async (req) => {
    const table = tableFor(req.params.detector);
    if (!table || !/^[0-9a-f-]{36}$/i.test(req.params.id)) throw new Plain(404, 'That lesson is gone.');
    if (typeof req.body?.enabled !== 'boolean') throw new Plain(400, 'Say whether the lesson should be on or off.');
    return withTx(pool, async (tx) => {
      const lesson = (await tx.query(`SELECT * FROM aegis.${table} WHERE id = $1 FOR UPDATE`, [req.params.id])).rows[0];
      if (!lesson) throw new Plain(404, 'That lesson is gone.');
      const locked = floorProblem(lesson);
      if (locked) throw new Plain(403, locked);
      await tx.query(`UPDATE aegis.${table} SET enabled = $2, updated_at = now() WHERE id = $1`, [lesson.id, req.body.enabled]);
      await logChange(tx, who(req), req.body.enabled ? 'lesson switched on' : 'lesson switched off', `${table}:${lesson.slug}`);
      return { id: lesson.id, enabled: req.body.enabled };
    });
  }));

  router.post('/lessons', route(async (req) => {
    const { detector, title, reason, fields, oursLine, neighborLine } = req.body || {};
    const table = tableFor(detector);
    if (!table) throw new Plain(400, 'Pick which detector this lesson is for.');
    if (typeof title !== 'string' || title.trim().length < 3) throw new Plain(400, 'Give the lesson a plain title, as a sentence a person would say.');
    const bad = reasonProblem(reason);
    if (bad) throw new Plain(400, bad);
    const match = matchFromHand(detector, fields);
    if (matchHasAddress(match)) throw new Plain(400, ADDRESS_REFUSAL);
    if (typeof oursLine !== 'string' || !oursLine.trim()) throw new Plain(400, 'Paste a real line that must stay quiet.');
    if (typeof neighborLine !== 'string' || !neighborLine.trim()) throw new Plain(400, 'Paste a real line that must still alert.');
    const kind = detector === 'crowdsec' && match.path ? 'trust' : 'quiet';
    const action = { do: kind === 'trust' ? 'trust' : 'quiet' };
    const slug = `console-${detector}-${title.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 36)}-${Date.now().toString(36)}`;
    return withTx(pool, async (tx) => {
      const id = (await tx.query(
        `INSERT INTO aegis.${table} (slug, title, kind, match, action, reason, origin, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, 'manual', $7) RETURNING id`,
        [slug, title.trim(), kind, JSON.stringify(match), JSON.stringify(action), reason.trim(), who(req)])).rows[0].id;
      await tx.query(
        `INSERT INTO aegis.tuning_sample (detector, tuning_id, kind, line, expect, note) VALUES
           ($1, $2, 'ours', $3, '{"quiet": true}', 'added by hand'), ($1, $2, 'neighbor', $4, '{}', 'added by hand')`,
        [detector, id, oursLine.trim(), neighborLine.trim()]);
      await logChange(tx, who(req), 'lesson added', `${table}:${slug}`, { by_hand: true, match });
      return { id };
    });
  }));

  router.post('/runs', route(async (req) => {
    const run = await withTx(pool, async (tx) => {
      const r = await askRun(tx, who(req), req.body?.preview === true);
      await logChange(tx, who(req), req.body?.preview === true ? 'rule preview asked' : 'tuning applied', `run:${r.id}`);
      return r;
    });
    return { run };
  }));

  router.get('/runs/:id', route(async (req) => {
    if (!/^[0-9a-f-]{36}$/i.test(req.params.id)) throw new Plain(404, 'That run is gone.');
    const run = (await pool.query('SELECT * FROM aegis.tuning_run WHERE id = $1', [req.params.id])).rows[0];
    if (!run) throw new Plain(404, 'That run is gone.');
    return { run };
  }));

  router.get('/history', route(async () => ({
    runs: (await pool.query('SELECT id, state, preview, asked_by, asked_at, finished_at, checks, error FROM aegis.tuning_run ORDER BY asked_at DESC LIMIT 20')).rows,
  })));

  // ---- Ladder ----------------------------------------------------------------------------------
  router.get('/ladder', route(async () => {
    const settings = (await pool.query('SELECT * FROM aegis.ladder_setting ORDER BY rung')).rows;
    const events = (await pool.query("SELECT * FROM aegis.ladder_event WHERE at >= now() - interval '2 days' ORDER BY at")).rows;
    const recent = (await pool.query('SELECT * FROM aegis.ladder_event ORDER BY at DESC LIMIT 10')).rows;
    return { settings, state: ladderState(events, settings), recent, now: new Date().toISOString() };
  }));

  router.patch('/ladder/:rung', route(async (req) => {
    const rung = parseInt(req.params.rung, 10);
    const mode = req.body?.mode;
    if (![1, 2, 3, 4].includes(rung) || !['automatic', 'ask'].includes(mode)) throw new Plain(400, 'Pick a rung from 1 to 4 and either automatic or ask first.');
    return withTx(pool, async (tx) => {
      const r = await tx.query('UPDATE aegis.ladder_setting SET mode = $2 WHERE rung = $1 RETURNING rung, mode', [rung, mode]);
      if (!r.rows[0]) throw new Plain(404, 'That rung does not exist.');
      await logChange(tx, who(req), 'ladder setting changed', `rung ${rung}`, { mode });
      return r.rows[0];
    });
  }));

  const REQUESTABLE = ['release', 'hold', 'rotate', 'failover', 'failback', 'window_open', 'drill'];
  router.post('/ladder/requests', route(async (req) => {
    const action = req.body?.action;
    if (!REQUESTABLE.includes(action)) throw new Plain(400, 'That is not something the ladder can be asked to do.');
    const detail = req.body?.detail && typeof req.body.detail === 'object' ? req.body.detail : {};
    return withTx(pool, async (tx) => {
      const row = (await tx.query(
        'INSERT INTO aegis.ladder_request (action, detail, asked_by) VALUES ($1, $2, $3) RETURNING id, action, state, result',
        [action, JSON.stringify(detail), who(req)])).rows[0];
      await logChange(tx, who(req), `ladder asked: ${action}`, `request:${row.id}`, detail);
      return { request: row };
    });
  }));

  router.get('/ladder/requests/:id', route(async (req) => {
    if (!/^[0-9a-f-]{36}$/i.test(req.params.id)) throw new Plain(404, 'That request is gone.');
    const row = (await pool.query('SELECT id, action, state, result, asked_at FROM aegis.ladder_request WHERE id = $1', [req.params.id])).rows[0];
    if (!row) throw new Plain(404, 'That request is gone.');
    return { request: row };
  }));

  // ---- Recovery --------------------------------------------------------------------------------
  router.get('/recovery', route(async () => ({
    drills: (await pool.query("SELECT * FROM aegis.drill_result WHERE kind = 'recovery' ORDER BY at DESC LIMIT 20")).rows,
    now: new Date().toISOString(),
  })));

  // ---- Channels --------------------------------------------------------------------------------
  router.get('/channels', route(async () => ({
    channels: (await pool.query("SELECT * FROM aegis.channel ORDER BY array_position(ARRAY['ntfy','slack','betterstack','email'], name)")).rows
      .map((c) => ({ ...c, words: levelWords(c.min_level) })),
  })));

  router.patch('/channels/:name', route(async (req) => {
    const b = req.body || {};
    const sets = []; const vals = [req.params.name];
    if (typeof b.enabled === 'boolean') { vals.push(b.enabled); sets.push(`enabled = $${vals.length}`); }
    if (b.min_level !== undefined) {
      if (!Number.isInteger(b.min_level) || b.min_level < 0 || b.min_level > 15) throw new Plain(400, 'Pick one of the levels in the list.');
      vals.push(b.min_level); sets.push(`min_level = $${vals.length}`);
    }
    if (typeof b.ladder_only === 'boolean') { vals.push(b.ladder_only); sets.push(`ladder_only = $${vals.length}`); }
    if (!sets.length) throw new Plain(400, 'Nothing to change.');
    return withTx(pool, async (tx) => {
      const r = await tx.query(`UPDATE aegis.channel SET ${sets.join(', ')} WHERE name = $1 RETURNING *`, vals);
      if (!r.rows[0]) throw new Plain(404, 'That channel does not exist.');
      await logChange(tx, who(req), 'channel changed', req.params.name, b);
      return { channel: r.rows[0] };
    });
  }));

  router.post('/channels/:name/test', route(async (req) => {
    const name = req.params.name;
    if (!['ntfy', 'slack', 'betterstack', 'email'].includes(name)) throw new Plain(404, 'That channel does not exist.');
    return withTx(pool, async (tx) => {
      const row = (await tx.query(
        "INSERT INTO aegis.ladder_request (action, detail, asked_by) VALUES ('drill', $1, $2) RETURNING id, action, state, result",
        [JSON.stringify({ kind: 'channel_test', channel: name }), who(req)])).rows[0];
      await logChange(tx, who(req), 'channel test asked', name, { request: row.id });
      return { request: row };
    });
  }));

  return router;
}
