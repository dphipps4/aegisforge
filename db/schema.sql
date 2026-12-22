-- AegisForge: the aegis schema. Every setting a person may change is a row here.
-- Postgres 14 or newer (loaded twice on 14 and on 16 by tests/check_schema.sh). Idempotent: safe to run again.
--
-- The shape that matters: a LESSON is a row in one of three tuning tables (one per detector), it
-- carries its reason, and it cannot be applied without real example lines in tuning_sample.
-- tune/aegis_tune.py turns the rows into the detectors' own files, proves them, and installs them.

CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE SCHEMA IF NOT EXISTS aegis;
SET search_path = aegis;

-- ---------------------------------------------------------------------------------------------
-- Alerts: every event from all three detectors, in one shape.
-- ---------------------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS alert (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    at            timestamptz NOT NULL DEFAULT now(),
    detector      text NOT NULL CHECK (detector IN ('falco', 'crowdsec', 'wazuh')),
    rule_id       text NOT NULL,                 -- the detector's own id or rule name
    rule_name     text NOT NULL DEFAULT '',
    server        text NOT NULL DEFAULT '',      -- a role name: web, data, security
    level         integer NOT NULL DEFAULT 0,    -- 0 to 15, Wazuh's scale; the others are mapped onto it
    summary       text NOT NULL,                 -- one plain sentence, shown in the console
    raw           jsonb NOT NULL DEFAULT '{}',   -- the event as the detector sent it
    state         text NOT NULL DEFAULT 'recorded' CHECK (state IN ('told', 'recorded', 'blocked')),
    told_channels text[] NOT NULL DEFAULT '{}',  -- which channels delivered it
    dedupe_key    text NOT NULL DEFAULT ''       -- detector:rule:server, for cooldowns and counts
);
CREATE INDEX IF NOT EXISTS alert_at_idx ON alert (at DESC);
CREATE INDEX IF NOT EXISTS alert_rule_idx ON alert (detector, rule_id, at DESC);

-- ---------------------------------------------------------------------------------------------
-- Lessons: one table per detector, the same spine in each.
--
-- kind:
--   quiet      this exact thing is our own work; do not alarm
--   level      alarm louder or softer than the stock rule
--   threshold  how many, in how long, before a person is told
--   switch     a whole rule or scenario on or off
--   trust      a request path software calls by itself; it must never earn a ban (CrowdSec)
--
-- match   structured fields, never free text and never a network address:
--   falco     {"rule": "...", "container": "...", "proc": "...", "parent": "...", "user": "...",
--              "cwd": "...", "cmdline": "...", "tty": false}
--   crowdsec  {"path": "...", "path_prefix": "...", "method": "...", "status": [204],
--              "scenario": "..."}
--   wazuh     {"parent_rule": "550", "field": "file", "pattern": "^/opt/...", "changed": "^mtime$",
--              "server": "data", "text": "..."}
-- action  what to do on a match:
--   {"do": "quiet"} | {"do": "level", "level": 3} | {"do": "priority", "priority": "CRITICAL"} |
--   {"do": "threshold", "count": 30, "seconds": 600, "cooldown": 1800} |
--   {"do": "enable"} | {"do": "disable"} | {"do": "trust"}
-- floor   a lesson the product needs to stay safe. It cannot be disabled or deleted from the
--         console, and the tuning script refuses any other lesson that would quiet what it guards.
-- ---------------------------------------------------------------------------------------------
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['falco_tuning', 'crowdsec_tuning', 'wazuh_tuning'] LOOP
    EXECUTE format($f$
      CREATE TABLE IF NOT EXISTS aegis.%I (
        id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        slug          text NOT NULL UNIQUE,            -- stable name, used in generated file and rule names
        title         text NOT NULL,                   -- a plain sentence a person would say
        kind          text NOT NULL CHECK (kind IN ('quiet', 'level', 'threshold', 'switch', 'trust')),
        match         jsonb NOT NULL DEFAULT '{}',
        action        jsonb NOT NULL DEFAULT '{}',
        reason        text NOT NULL CHECK (length(reason) > 0),
        seen_count    integer,                         -- how often it fired before it was quieted
        seen_period   text NOT NULL DEFAULT '',        -- "in 15 days"
        source_alert  uuid REFERENCES aegis.alert (id) ON DELETE SET NULL,
        origin        text NOT NULL DEFAULT 'console' CHECK (origin IN ('starter', 'console', 'manual', 'consumer')),
        floor         boolean NOT NULL DEFAULT false,
        enabled       boolean NOT NULL DEFAULT true,
        created_by    text NOT NULL,
        created_at    timestamptz NOT NULL DEFAULT now(),
        updated_at    timestamptz NOT NULL DEFAULT now()
      )$f$, t);
  END LOOP;
END $$;

-- A lesson's origin: the starter set, the console, a hand-written row, or the consumer's own folder
-- (lessons/*.yaml, kept equal by slug by the tuning script). Tables made before the folder existed
-- get the wider check here.
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['falco_tuning', 'crowdsec_tuning', 'wazuh_tuning'] LOOP
    EXECUTE format('ALTER TABLE aegis.%I DROP CONSTRAINT IF EXISTS %I', t, t || '_origin_check');
    EXECUTE format($f$ALTER TABLE aegis.%I ADD CONSTRAINT %I CHECK (origin IN ('starter', 'console', 'manual', 'consumer'))$f$,
                   t, t || '_origin_check');
  END LOOP;
END $$;

-- A real line attached to a lesson. A quiet or trust lesson needs at least one 'ours' and one
-- 'neighbor' before the tuning script will apply it.
CREATE TABLE IF NOT EXISTS tuning_sample (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    detector    text NOT NULL CHECK (detector IN ('falco', 'crowdsec', 'wazuh')),
    tuning_id   uuid NOT NULL,                   -- the lesson, in that detector's table
    kind        text NOT NULL CHECK (kind IN ('ours', 'neighbor')),
    line        text NOT NULL,                   -- the raw log line or event, as the detector reads it
    expect      jsonb NOT NULL DEFAULT '{}',     -- ours: {"quiet": true} ; neighbor: {"rule": "5712", "level": 10}
    note        text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS tuning_sample_lesson_idx ON tuning_sample (detector, tuning_id);

-- The consumer's own lessons (the folder's lessons/*.yaml) are made equal in the tables by this one
-- function, which the tuning script may call and which touches ONLY rows whose origin is 'consumer':
-- it never writes a floor, never changes a starter, console or manual lesson, and reports a slug that
-- belongs to one of those as refused. The script itself still has no write on the lesson tables.
CREATE OR REPLACE FUNCTION sync_consumer_lessons(p_detector text, p_lessons jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = aegis, pg_temp AS $fn$
DECLARE
  tbl text;
  item jsonb;
  sample jsonb;
  ident uuid;
  found_origin text;
  written integer := 0;
  removed integer := 0;
  refused jsonb := '[]'::jsonb;
BEGIN
  IF p_detector NOT IN ('falco', 'crowdsec', 'wazuh') THEN
    RAISE EXCEPTION 'unknown detector %', p_detector;
  END IF;
  tbl := p_detector || '_tuning';
  FOR ident IN EXECUTE format($q$SELECT id FROM aegis.%I WHERE origin = 'consumer'
                                 AND slug NOT IN (SELECT x->>'slug' FROM jsonb_array_elements($1) x)$q$, tbl) USING p_lessons LOOP
    DELETE FROM aegis.tuning_sample WHERE detector = p_detector AND tuning_id = ident;
    EXECUTE format('DELETE FROM aegis.%I WHERE id = $1', tbl) USING ident;
    removed := removed + 1;
  END LOOP;
  FOR item IN SELECT * FROM jsonb_array_elements(p_lessons) LOOP
    ident := NULL;
    found_origin := NULL;
    EXECUTE format('SELECT id, origin FROM aegis.%I WHERE slug = $1', tbl) INTO ident, found_origin USING item->>'slug';
    IF ident IS NOT NULL AND found_origin <> 'consumer' THEN
      refused := refused || to_jsonb(item->>'slug');
      CONTINUE;
    END IF;
    IF ident IS NULL THEN
      EXECUTE format($q$INSERT INTO aegis.%I (slug, title, kind, match, action, reason, seen_count, seen_period, enabled,
                                              floor, origin, created_by)
                        VALUES ($1->>'slug', $1->>'title', $1->>'kind', coalesce($1->'match', '{}'), coalesce($1->'action', '{}'),
                                $1->>'reason', ($1->>'seen_count')::integer, coalesce($1->>'seen_period', ''),
                                coalesce(($1->>'enabled')::boolean, true), false, 'consumer', 'consumer folder')
                        RETURNING id$q$, tbl) INTO ident USING item;
    ELSE
      EXECUTE format($q$UPDATE aegis.%I SET title = $1->>'title', kind = $1->>'kind', match = coalesce($1->'match', '{}'),
                               action = coalesce($1->'action', '{}'), reason = $1->>'reason',
                               seen_count = ($1->>'seen_count')::integer, seen_period = coalesce($1->>'seen_period', ''),
                               enabled = coalesce(($1->>'enabled')::boolean, true), floor = false, updated_at = now()
                        WHERE id = $2$q$, tbl) USING item, ident;
    END IF;
    DELETE FROM aegis.tuning_sample WHERE detector = p_detector AND tuning_id = ident;
    FOR sample IN SELECT * FROM jsonb_array_elements(coalesce(item->'samples', '[]'::jsonb)) LOOP
      INSERT INTO aegis.tuning_sample (detector, tuning_id, kind, line, expect, note)
      VALUES (p_detector, ident, sample->>'kind', sample->>'line', coalesce(sample->'expect', '{}'), coalesce(sample->>'note', ''));
    END LOOP;
    written := written + 1;
  END LOOP;
  RETURN jsonb_build_object('written', written, 'removed', removed, 'refused', refused);
END $fn$;
REVOKE ALL ON FUNCTION sync_consumer_lessons(text, jsonb) FROM PUBLIC;

-- One row each time the tuning script is asked to run. The console inserts state 'asked';
-- the script on the security server picks it up and writes everything else.
CREATE TABLE IF NOT EXISTS tuning_run (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    state        text NOT NULL DEFAULT 'asked'
                 CHECK (state IN ('asked', 'running', 'refused', 'failed', 'installed')),
    preview      boolean NOT NULL DEFAULT false, -- true: render and prove, install nothing
    asked_by     text NOT NULL,
    asked_at     timestamptz NOT NULL DEFAULT now(),
    started_at   timestamptz,
    finished_at  timestamptz,
    changes      jsonb NOT NULL DEFAULT '[]',    -- the lessons that differ from the last installed run
    files        jsonb NOT NULL DEFAULT '{}',    -- path -> sha256 of each rendered file
    checks       jsonb NOT NULL DEFAULT '[]',    -- [{"name": "...", "ok": true, "detail": "..."}]
    error        text NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS tuning_run_asked_idx ON tuning_run (asked_at DESC);

-- ---------------------------------------------------------------------------------------------
-- Channels: where alerts go. A row names a Vault path for its token and never holds one.
-- ---------------------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS channel (
    name          text PRIMARY KEY CHECK (name IN ('ntfy', 'slack', 'betterstack', 'email')),
    enabled       boolean NOT NULL DEFAULT false,
    min_level     integer NOT NULL DEFAULT 10,   -- alerts at or above this level are sent
    ladder_only   boolean NOT NULL DEFAULT false,-- true: only when the response ladder trips
    vault_path    text NOT NULL DEFAULT '',      -- for example secret/aegis/channels/slack
    settings      jsonb NOT NULL DEFAULT '{}',   -- topic, channel name, cooldown seconds: never a token
    last_test_at  timestamptz,
    last_test_ok  boolean
);
INSERT INTO channel (name, enabled, min_level, ladder_only, vault_path, settings) VALUES
  ('ntfy',        true,  10, false, 'secret/aegis/channels/ntfy',        '{"topic": "alerts", "urgent_level": 12}'),
  ('slack',       false, 10, false, 'secret/aegis/channels/slack',       '{"weekly_summary": true}'),
  ('betterstack', false, 10, false, 'secret/aegis/channels/betterstack', '{"cooldown_seconds": 900, "call_on_ladder": true}'),
  ('email',       false, 12, true,  'secret/aegis/channels/email',       '{}')
ON CONFLICT (name) DO NOTHING;

-- ---------------------------------------------------------------------------------------------
-- The response ladder.
-- ---------------------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ladder_setting (
    rung             integer PRIMARY KEY CHECK (rung BETWEEN 1 AND 4),
    name             text NOT NULL,
    mode             text NOT NULL CHECK (mode IN ('automatic', 'ask')),
    -- How long a rung may hold by itself. 30 is the ceiling in code as well: a larger value
    -- written by hand is treated as 30.
    release_minutes  integer NOT NULL DEFAULT 30 CHECK (release_minutes BETWEEN 1 AND 30),
    settings         jsonb NOT NULL DEFAULT '{}'
);
INSERT INTO ladder_setting (rung, name, mode) VALUES
  (1, 'Block',     'automatic'),
  (2, 'Read-only', 'automatic'),
  (3, 'Rotate',    'ask'),
  (4, 'Fail over', 'ask')
ON CONFLICT (rung) DO NOTHING;

CREATE TABLE IF NOT EXISTS ladder_event (
    id      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    at      timestamptz NOT NULL DEFAULT now(),
    rung    integer NOT NULL CHECK (rung BETWEEN 0 AND 4),   -- 0: the ladder as a whole
    action  text NOT NULL CHECK (action IN ('trip', 'hold', 'release', 'auto_release', 'rotate',
                                            'failover', 'failback', 'window_open', 'window_close', 'drill')),
    actor   text NOT NULL DEFAULT 'automatic',               -- a signed-in address, or 'automatic'
    detail  jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS ladder_event_at_idx ON ladder_event (at DESC);

-- A person's request to act on the ladder. The console inserts; the ladder agent on the data
-- server reads and acts. The console itself can run nothing.
CREATE TABLE IF NOT EXISTS ladder_request (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    action     text NOT NULL CHECK (action IN ('release', 'hold', 'rotate', 'failover', 'failback',
                                               'window_open', 'drill')),
    detail     jsonb NOT NULL DEFAULT '{}',
    asked_by   text NOT NULL,
    asked_at   timestamptz NOT NULL DEFAULT now(),
    state      text NOT NULL DEFAULT 'asked' CHECK (state IN ('asked', 'done', 'failed')),
    result     text NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS drill_result (
    id       uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    at       timestamptz NOT NULL DEFAULT now(),
    kind     text NOT NULL CHECK (kind IN ('recovery', 'block', 'read_only', 'rotate',
                                           'quiet_builds', 'staged_attack', 'channel_test')),
    passed   boolean NOT NULL,
    seconds  numeric,
    stages   jsonb NOT NULL DEFAULT '[]',        -- [{"name": "new server", "seconds": 48}]
    note     text NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS drill_result_at_idx ON drill_result (kind, at DESC);

-- Who may sign in to the console. Google proves the address; this table says whether it may enter.
CREATE TABLE IF NOT EXISTS operator (
    email     text PRIMARY KEY CHECK (email = lower(email)),
    added_by  text NOT NULL,
    added_at  timestamptz NOT NULL DEFAULT now()
);

-- Every change a person makes from the console, for the record.
CREATE TABLE IF NOT EXISTS change_log (
    id      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    at      timestamptz NOT NULL DEFAULT now(),
    actor   text NOT NULL,
    what    text NOT NULL,                       -- 'lesson added', 'lesson switched off', ...
    target  text NOT NULL DEFAULT '',
    detail  jsonb NOT NULL DEFAULT '{}'
);
