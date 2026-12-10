-- DEMONSTRATION DATA. For looking at the console on your own machine. Never load this in production.
-- Every row says so: alerts carry "demo": true in the raw event and "demo:" in the rule name,
-- everything else is created by or acted by 'demo-seed'. Safe to run again: it clears its own rows first.

SET search_path = aegis;

DELETE FROM tuning_sample WHERE note LIKE 'demo:%';
DELETE FROM falco_tuning WHERE created_by = 'demo-seed';
DELETE FROM crowdsec_tuning WHERE created_by = 'demo-seed';
DELETE FROM wazuh_tuning WHERE created_by = 'demo-seed';
DELETE FROM alert WHERE raw ->> 'demo' = 'true';
DELETE FROM drill_result WHERE note LIKE 'demo data%';
DELETE FROM ladder_event WHERE actor = 'demo-seed';
DELETE FROM change_log WHERE actor = 'demo-seed';
DELETE FROM tuning_run WHERE asked_by = 'demo-seed';
INSERT INTO operator (email, added_by) VALUES ('dev@example.test', 'demo-seed') ON CONFLICT DO NOTHING;

-- A shell opened inside the web container: told you.
INSERT INTO alert (at, detector, rule_id, rule_name, server, level, summary, raw, state, told_channels, dedupe_key) VALUES
 (now() - interval '30 hours', 'falco', 'terminal_shell_in_container', 'demo: Terminal shell in container', 'web', 12,
  'A shell was opened inside the web container',
  '{"demo": true, "rule": "Terminal shell in container", "priority": "Critical", "output_fields": {"container.name": "web", "proc.name": "bash", "proc.pname": "runc", "user.name": "root", "proc.cwd": "/", "proc.cmdline": "bash", "proc.tty": 34816}}',
  'told', '{ntfy}', 'falco:terminal_shell_in_container:web');

-- A deploy rewrote files with the same content: recorded, many times this week, a different file once with new content.
INSERT INTO alert (at, detector, rule_id, rule_name, server, level, summary, raw, state, dedupe_key)
SELECT now() - (n * interval '3 hours') - interval '70 minutes', 'wazuh', '550', 'demo: Integrity checksum changed', 'web', 7,
       'A deploy rewrote 14 files with the same content',
       jsonb_build_object('demo', true, 'rule', jsonb_build_object('id', '550', 'level', 7),
         'syscheck', jsonb_build_object('path', '/opt/app/releases/current/static/app-' || n || '.js', 'changed_attributes', jsonb_build_array('mtime'))),
       'recorded', 'wazuh:550:web'
FROM generate_series(0, 12) AS n;
INSERT INTO alert (at, detector, rule_id, rule_name, server, level, summary, raw, state, dedupe_key) VALUES
 (now() - interval '2 days', 'wazuh', '550', 'demo: Integrity checksum changed', 'web', 7,
  'The application settings file changed content',
  '{"demo": true, "rule": {"id": "550", "level": 7}, "syscheck": {"path": "/opt/app/config/settings.yml", "changed_attributes": ["sha256", "mtime"]}}',
  'recorded', 'wazuh:550:web');

-- Someone guessed passwords at the door: blocked.
INSERT INTO alert (at, detector, rule_id, rule_name, server, level, summary, raw, state, dedupe_key)
SELECT now() - (n * interval '4 hours') - interval '45 minutes', 'crowdsec', 'http-bf-wordpress', 'demo: Password guessing', 'web', 6,
       'Someone tried 60 passwords on the notes board and was banned for 4 hours',
       jsonb_build_object('demo', true, 'scenario', 'http-bf-wordpress', 'source', jsonb_build_object('ip', '203.0.113.' || (40 + n)),
         'request', jsonb_build_object('path', '/login', 'method', 'POST', 'status', 401)),
       'blocked', 'crowdsec:http-bf-wordpress:web'
FROM generate_series(0, 8) AS n;
-- A request our own software makes by itself: recorded (a ban in waiting).
INSERT INTO alert (at, detector, rule_id, rule_name, server, level, summary, raw, state, dedupe_key)
SELECT now() - (n * interval '7 hours') - interval '95 minutes', 'crowdsec', 'http-probing', 'demo: Probing', 'web', 5,
       'The health check keeps calling /healthz and looks like probing',
       jsonb_build_object('demo', true, 'scenario', 'http-probing', 'request', jsonb_build_object('path', '/healthz', 'method', 'GET', 'status', 404)),
       'recorded', 'crowdsec:http-probing:web'
FROM generate_series(0, 3) AS n;
INSERT INTO alert (at, detector, rule_id, rule_name, server, level, summary, raw, state, dedupe_key) VALUES
 (now() - interval '5 days', 'crowdsec', 'http-probing', 'demo: Probing', 'web', 5,
  'Someone asked for many pages that do not exist',
  '{"demo": true, "scenario": "http-probing", "request": {"path": "/wp-admin/setup.php", "method": "GET", "status": 404}}', 'blocked', 'crowdsec:http-probing:web');

-- The database health check reads a protected file: recorded, every ten seconds.
INSERT INTO alert (at, detector, rule_id, rule_name, server, level, summary, raw, state, dedupe_key)
SELECT now() - (n * interval '5 hours') - interval '25 minutes', 'falco', 'read_sensitive_file', 'demo: Read sensitive file', 'data', 5,
       'The database health check read a protected file',
       '{"demo": true, "rule": "Read sensitive file", "priority": "Warning", "output_fields": {"container.name": "db", "proc.name": "pg_isready", "proc.pname": "sh", "user.name": "postgres", "proc.cwd": "/", "proc.cmdline": "pg_isready -q", "proc.tty": 0}}'::jsonb,
       'recorded', 'falco:read_sensitive_file:data'
FROM generate_series(0, 4) AS n;
-- The same rule, a different program: a neighbor that must still alert.
INSERT INTO alert (at, detector, rule_id, rule_name, server, level, summary, raw, state, told_channels, dedupe_key) VALUES
 (now() - interval '3 days', 'falco', 'read_sensitive_file', 'demo: Read sensitive file', 'data', 9,
  'A program nobody expected read a protected file',
  '{"demo": true, "rule": "Read sensitive file", "priority": "Error", "output_fields": {"container.name": "db", "proc.name": "cat", "proc.pname": "bash", "user.name": "root", "proc.cwd": "/etc", "proc.cmdline": "cat /etc/shadow", "proc.tty": 34816}}',
  'told', '{ntfy}', 'falco:read_sensitive_file:data');
-- A rule with no earlier look-alike, so the dialog has to ask for a neighbor.
INSERT INTO alert (at, detector, rule_id, rule_name, server, level, summary, raw, state, dedupe_key) VALUES
 (now() - interval '6 hours', 'wazuh', '5710', 'demo: Sign-in attempt by a user that does not exist', 'security', 5,
  'The backup job tried a sign-in with an account that does not exist',
  '{"demo": true, "rule": {"id": "5710", "level": 5}, "full_log": "sshd: Failed password for invalid user backup-probe"}', 'recorded', 'wazuh:5710:security');
-- Enough older alerts to show a second page.
INSERT INTO alert (at, detector, rule_id, rule_name, server, level, summary, raw, state, dedupe_key)
SELECT now() - (n * interval '9 hours') - interval '12 hours', 'wazuh', '553', 'demo: File deleted', 'data', 5,
       'A temporary file was removed from the data server',
       jsonb_build_object('demo', true, 'rule', jsonb_build_object('id', '553', 'level', 5), 'syscheck', jsonb_build_object('path', '/var/tmp/job-' || n || '.tmp')),
       'recorded', 'wazuh:553:data'
FROM generate_series(1, 22) AS n;

-- Lessons: two from the starter set, one added from an alert, one floor.
WITH l AS (
  INSERT INTO falco_tuning (slug, title, kind, match, action, reason, seen_count, seen_period, origin, created_by) VALUES
   ('demo-db-health-check', 'The database health check is normal', 'quiet',
    '{"rule": "Read sensitive file", "container": "db", "proc": "pg_isready"}', '{"do": "quiet"}',
    'demo: the container health check runs every ten seconds', 62424, 'in a week', 'starter', 'demo-seed'),
   ('demo-shell-critical', 'A shell at a keyboard inside any container tells you at once', 'level',
    '{"rule": "Terminal shell in container", "tty": true}', '{"do": "priority", "priority": "CRITICAL"}',
    'demo: a person at a keyboard is never routine', NULL, '', 'starter', 'demo-seed')
  RETURNING id, slug)
INSERT INTO tuning_sample (detector, tuning_id, kind, line, expect, note)
SELECT 'falco', id, s.kind, s.line, s.expect::jsonb, 'demo: sample line'
FROM l JOIN (VALUES
  ('demo-db-health-check', 'ours', '{"rule":"Read sensitive file","proc":"pg_isready"}', '{"quiet": true}'),
  ('demo-db-health-check', 'neighbor', '{"rule":"Read sensitive file","proc":"cat"}', '{"rule": "read_sensitive_file", "level": 9}'),
  ('demo-shell-critical', 'ours', '{"rule":"Terminal shell in container","tty":34816}', '{"quiet": false}'),
  ('demo-shell-critical', 'neighbor', '{"rule":"Terminal shell in container","tty":0}', '{"rule": "terminal_shell_in_container", "level": 5}')
) AS s(slug, kind, line, expect) ON s.slug = l.slug;

WITH l AS (
  INSERT INTO wazuh_tuning (slug, title, kind, match, action, reason, seen_count, seen_period, origin, floor, created_by) VALUES
   ('demo-deploy-timestamps', 'Our deploy rewriting files with the same content is normal', 'quiet',
    '{"parent_rule": "550", "field": "file", "pattern": "^/opt/app/releases/", "changed": "^mtime$", "server": "web"}', '{"do": "quiet"}',
    'demo: our deploy copies every file each time', 238, 'in 15 days', 'starter', false, 'demo-seed'),
   ('demo-ssh-keys-floor', 'A change to the SSH keys or the secrets folder trips the ladder', 'level',
    '{"parent_rule": "550", "field": "file", "pattern": "^/root/.ssh/"}', '{"do": "level", "level": 15}',
    'demo: a floor, it can never be switched off', NULL, '', 'starter', true, 'demo-seed')
  RETURNING id, slug)
INSERT INTO tuning_sample (detector, tuning_id, kind, line, expect, note)
SELECT 'wazuh', id, s.kind, s.line, s.expect::jsonb, 'demo: sample line'
FROM l JOIN (VALUES
  ('demo-deploy-timestamps', 'ours', '{"path":"/opt/app/releases/current/a.js","changed":"mtime"}', '{"quiet": true}'),
  ('demo-deploy-timestamps', 'neighbor', '{"path":"/opt/app/config/settings.yml","changed":"sha256"}', '{"rule": "550", "level": 7}')
) AS s(slug, kind, line, expect) ON s.slug = l.slug;

INSERT INTO crowdsec_tuning (slug, title, kind, match, action, reason, origin, created_by) VALUES
 ('demo-healthz-trust', 'The health check calling /healthz must never earn a ban', 'trust',
  '{"path": "/healthz", "method": "GET"}', '{"do": "trust"}', 'demo: our own monitor calls it', 'console', 'demo-seed');

-- Drills: two passed, one failed.
INSERT INTO drill_result (at, kind, passed, seconds, stages, note) VALUES
 (now() - interval '3 days', 'recovery', true, 252, '[{"name":"new server","seconds":48},{"name":"restore","seconds":151},{"name":"credentials","seconds":22},{"name":"traffic","seconds":31}]', 'demo data: every row count matched'),
 (now() - interval '33 days', 'recovery', true, 280, '[]', 'demo data: every row count matched'),
 (now() - interval '63 days', 'recovery', false, 422, '[]', 'demo data: over five minutes: the server image was stale and pulled its containers again');

-- A quiet ladder history: one old trip that released by itself.
INSERT INTO ladder_event (at, rung, action, actor, detail) VALUES
 (now() - interval '40 days', 0, 'trip', 'demo-seed', '{"summary": "demo: a change in the SSH keys folder", "server": "data"}'),
 (now() - interval '40 days' + interval '30 minutes', 0, 'auto_release', 'demo-seed', '{}');

-- Two channels have been tested.
UPDATE channel SET last_test_at = now() - interval '2 days', last_test_ok = true WHERE name = 'ntfy';
UPDATE channel SET enabled = true, last_test_at = now() - interval '2 days', last_test_ok = true WHERE name = 'slack';
UPDATE channel SET enabled = true, ladder_only = true, last_test_at = now() - interval '2 days', last_test_ok = true WHERE name = 'betterstack';

-- The lessons above were applied an hour ago, all checks passed.
UPDATE falco_tuning SET updated_at = now() - interval '2 days' WHERE created_by = 'demo-seed';
UPDATE wazuh_tuning SET updated_at = now() - interval '2 days' WHERE created_by = 'demo-seed';
UPDATE crowdsec_tuning SET updated_at = now() - interval '2 days' WHERE created_by = 'demo-seed';
INSERT INTO tuning_run (state, asked_by, asked_at, started_at, finished_at, checks) VALUES
 ('installed', 'demo-seed', now() - interval '65 minutes', now() - interval '64 minutes', now() - interval '60 minutes',
  '[{"name": "demo: Falco loads the rules", "ok": true, "detail": "no warnings"}, {"name": "demo: every example behaves", "ok": true, "detail": "6 of 6"}]');
