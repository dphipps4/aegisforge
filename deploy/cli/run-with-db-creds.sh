#!/usr/bin/env bash
# aegis run-with-db-creds: planned. It needs the servers, so today it only says what it will do.
set -euo pipefail
source "$(dirname "$0")/lib.sh"
AEGIS_COMMAND="aegis run-with-db-creds"
planned "will log in to Vault, read your product's database password into memory, and run your command with PGUSER and PGPASSWORD set."
