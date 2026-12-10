#!/usr/bin/env bash
# aegis product set-service: planned. It needs the servers, so today it only says what it will do.
set -euo pipefail
source "$(dirname "$0")/lib.sh"
AEGIS_COMMAND="aegis product set-service"
planned "will name the service that is restarted when Vault replaces its database password."
