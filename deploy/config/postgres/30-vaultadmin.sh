#!/bin/bash
# Runs once, when the data directory is first created (after db/schema.sql and db/roles.sql).
#
# Creates `vaultadmin`, the one role Vault's database engine connects as. It may set passwords for
# the login roles in db/roles.sql and for nothing else: it is a member of each, with ADMIN OPTION
# (which is what lets a role without superuser change another role's password) but with INHERIT
# FALSE and SET FALSE, so it can neither use their rights nor become them.
#
# It is created with a one-time password from /run/aegisforge/secrets/vaultadmin-initial (memory
# only). Vault replaces it on first use, so the password you were given stops working within a
# minute and exists nowhere after.
set -euo pipefail

INITIAL_FILE=/run/aegisforge/secrets/vaultadmin-initial
if [ ! -r "$INITIAL_FILE" ]; then
  echo "vaultadmin: no initial password at $INITIAL_FILE; the role is NOT created. Vault cannot take over passwords until it is." >&2
  exit 0
fi

# The password is read by psql itself from the file, so it is never on a command line.
psql -v ON_ERROR_STOP=1 --username postgres --dbname "${POSTGRES_DB:-app}" <<SQL
\set initial \`cat $INITIAL_FILE\`
SELECT format('CREATE ROLE vaultadmin LOGIN CREATEROLE PASSWORD %L', :'initial')
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'vaultadmin') \gexec

GRANT svc_app, svc_console, svc_tune, svc_intake, svc_ladder
  TO vaultadmin WITH ADMIN OPTION, INHERIT FALSE, SET FALSE;
SQL
