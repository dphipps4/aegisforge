#!/usr/bin/env bash
# Load db/schema.sql and db/roles.sql twice into a throwaway Postgres and check the result.
# Usage: check_schema.sh [VERSION]   (default 16; 14 is the oldest the guide promises)
# Proves the files are valid and safe to run again. Needs Docker. Exit 77: could not run.
set -uo pipefail
cd "$(dirname "$0")/.."
command -v docker >/dev/null || { echo "no docker"; exit 77; }
VERSION=${1:-16}
[[ "$VERSION" =~ ^[0-9]+$ ]] || { echo "usage: check_schema.sh [VERSION]" >&2; exit 2; }
NAME="aegis-schema-$VERSION-$$"
docker run -d --rm --name "$NAME" -e POSTGRES_PASSWORD=throwaway "postgres:$VERSION-alpine" >/dev/null || exit 77
trap 'docker stop "$NAME" >/dev/null 2>&1' EXIT
# The image starts Postgres twice (once to initialise); wait for the second, on the network port.
for _ in $(seq 1 60); do
  docker exec "$NAME" pg_isready -q -h 127.0.0.1 -U postgres 2>/dev/null && break
  sleep 1
done
q() { docker exec -i "$NAME" psql -q -h 127.0.0.1 -U postgres -v ON_ERROR_STOP=1 "$@"; }
export PGPASSWORD=throwaway
for f in db/schema.sql db/schema.sql db/roles.sql db/roles.sql; do
  docker exec -i -e PGPASSWORD=throwaway "$NAME" psql -q -h 127.0.0.1 -U postgres -v ON_ERROR_STOP=1 < "$f" 2>&1 \
    | grep -v '^NOTICE' | grep . && { echo "FAILED loading $f"; exit 1; }
done
# On standard input, not -c: before Postgres 15, psql -c prints only the last statement's answer.
got=$(docker exec -i -e PGPASSWORD=throwaway "$NAME" psql -h 127.0.0.1 -U postgres -At <<<"
  select count(*) from information_schema.tables where table_schema='aegis';
  select string_agg(name, ',' order by name) from aegis.channel;
  select has_table_privilege('svc_console','aegis.falco_tuning','INSERT');
  select has_table_privilege('svc_tune','aegis.falco_tuning','INSERT');
  select has_table_privilege('svc_app','aegis.alert','SELECT');")
want=$'13\nbetterstack,email,ntfy,slack\nt\nf\nf'
[[ "$got" == "$want" ]] || { echo "FAILED: got"; echo "$got"; exit 1; }
echo "Postgres $VERSION: schema and roles load twice; privileges are as designed"
