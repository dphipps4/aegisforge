#!/bin/sh
# Puts AegisForge's tables into a database of their own, aegis, in YOUR Postgres, loads the starter
# lessons, and gives its two logins their passwords. Every file here can be run again.
#
# On a server Vault owns these two passwords and rotates them (docs/postgres-with-vault.md). Here
# they are the random values the secrets step made.
set -eu
secrets=/run/aegisforge
export PGHOST=postgres PGUSER=postgres PGPASSWORD="$(cat $secrets/postgres-password)"
psql -tAc "select 1 from pg_database where datname = 'aegis'" | grep -q 1 || psql -q -c 'create database aegis'
psql -d aegis -v ON_ERROR_STOP=1 -q -f /db/schema.sql -f /db/roles.sql -f /db/seed_tuning.sql > /dev/null
psql -d aegis -v ON_ERROR_STOP=1 -q -v tune="$(cat $secrets/tune-db-password)" -v intake="$(cat $secrets/intake-db-password)" <<'SQL'
alter role svc_tune   password :'tune';
alter role svc_intake password :'intake';
-- The first tuning run, asked for here so the next command has one to take. A fresh AegisForge has
-- no lesson installed until a tuning run has proved and installed them.
insert into aegis.tuning_run (asked_by) select 'quick start' where not exists (select 1 from aegis.tuning_run);
SQL
echo "tables: $(psql -d aegis -tAc "select count(*) from aegis.falco_tuning") Falco, $(psql -d aegis -tAc "select count(*) from aegis.wazuh_tuning") Wazuh and $(psql -d aegis -tAc "select count(*) from aegis.crowdsec_tuning") CrowdSec starter lessons are in the database aegis."
