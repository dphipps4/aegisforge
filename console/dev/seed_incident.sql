-- DEMONSTRATION DATA. An open incident, so the Ladder screen shows its incident state. Never load in production.
-- Run after seed_demo.sql. Remove with: DELETE FROM aegis.ladder_event WHERE actor = 'demo-incident';
SET search_path = aegis;
DELETE FROM ladder_event WHERE actor = 'demo-incident';
INSERT INTO ladder_event (at, rung, action, actor, detail) VALUES
 (now() - interval '6 minutes', 0, 'trip', 'demo-incident', '{"summary": "A file changed in the SSH keys folder", "server": "data"}'),
 (now() - interval '6 minutes', 1, 'trip', 'demo-incident', '{}'),
 (now() - interval '6 minutes' + interval '2 seconds', 2, 'trip', 'demo-incident', '{}');
