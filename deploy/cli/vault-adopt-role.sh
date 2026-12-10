#!/usr/bin/env bash
# aegis vault adopt-role: planned. It needs the servers, so today it only says what it will do.
set -euo pipefail
source "$(dirname "$0")/lib.sh"
AEGIS_COMMAND="aegis vault adopt-role"
planned "will make Vault own a database login's password and rotate it, after you have changed your product to read it from Vault."
