#!/usr/bin/env bash
# aegis product set-login: planned. It needs the servers, so today it only says what it will do.
set -euo pipefail
source "$(dirname "$0")/lib.sh"
AEGIS_COMMAND="aegis product set-login"
planned "will tell AegisForge which database login your product uses, so the Read-only rung knows whom to move."
