-- AegisForge: the roles. Run once as a superuser, after schema.sql. Idempotent.
--
-- No role here has a password. Vault's database engine owns every password and rotates it; see
-- docs/postgres-with-vault.md. The login roles hold no rights of their own: each is a member of a
-- group role, which is what lets the Read-only rung move a login from a writing group to a reading
-- group in one statement that the login itself cannot undo.

DO $$
DECLARE r text;
BEGIN
  FOREACH r IN ARRAY ARRAY[
    -- group roles (never log in)
    'aegis_console_rw', 'aegis_tune_rw', 'aegis_intake_rw', 'aegis_ladder_rw', 'aegis_ro',
    'app_rw', 'app_ro'
  ] LOOP
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = r) THEN
      EXECUTE format('CREATE ROLE %I NOLOGIN', r);
    END IF;
  END LOOP;
  FOREACH r IN ARRAY ARRAY[
    -- login roles (Vault sets and rotates their passwords)
    'svc_console', 'svc_tune', 'svc_intake', 'svc_ladder', 'svc_app'
  ] LOOP
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = r) THEN
      EXECUTE format('CREATE ROLE %I LOGIN', r);
    END IF;
  END LOOP;
END $$;

GRANT USAGE ON SCHEMA aegis TO aegis_console_rw, aegis_tune_rw, aegis_intake_rw, aegis_ladder_rw, aegis_ro;
GRANT SELECT ON ALL TABLES IN SCHEMA aegis TO aegis_console_rw, aegis_tune_rw, aegis_intake_rw, aegis_ladder_rw, aegis_ro;

-- The console writes lessons, samples, settings and requests. It can run nothing.
GRANT INSERT, UPDATE, DELETE ON aegis.falco_tuning, aegis.crowdsec_tuning, aegis.wazuh_tuning,
      aegis.tuning_sample, aegis.operator TO aegis_console_rw;
GRANT UPDATE ON aegis.channel, aegis.ladder_setting TO aegis_console_rw;
GRANT INSERT ON aegis.tuning_run, aegis.ladder_request, aegis.change_log TO aegis_console_rw;

-- The tuning script reads lessons and writes only its own run rows. The consumer's own lessons go in
-- through one function that touches only rows whose origin is 'consumer' (db/schema.sql).
GRANT UPDATE ON aegis.tuning_run TO aegis_tune_rw;
GRANT EXECUTE ON FUNCTION aegis.sync_consumer_lessons(text, jsonb) TO aegis_tune_rw;

-- Intake writes alerts and each channel's last test result.
GRANT INSERT, UPDATE ON aegis.alert TO aegis_intake_rw;
GRANT UPDATE (last_test_at, last_test_ok) ON aegis.channel TO aegis_intake_rw;
GRANT INSERT ON aegis.drill_result TO aegis_intake_rw;

-- The ladder agent records what it did and answers requests.
GRANT INSERT ON aegis.ladder_event, aegis.drill_result TO aegis_ladder_rw;
GRANT UPDATE ON aegis.ladder_request TO aegis_ladder_rw;

GRANT aegis_console_rw TO svc_console;
GRANT aegis_tune_rw    TO svc_tune;
GRANT aegis_intake_rw  TO svc_intake;
GRANT aegis_ladder_rw  TO svc_ladder;

-- The product's own data lives in the public schema. svc_app is the product's login.
-- Normal: member of app_rw. Read-only rung: REVOKE app_rw, GRANT app_ro, end its sessions.
GRANT USAGE ON SCHEMA public TO app_rw, app_ro;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO app_rw;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE ON SEQUENCES TO app_rw;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO app_ro;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO app_rw;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO app_rw;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO app_ro;
GRANT app_rw TO svc_app;
