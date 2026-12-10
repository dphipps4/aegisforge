#!/usr/bin/env bash
# aegis operators add: planned. It needs the servers, so today it only says what it will do.
set -euo pipefail
source "$(dirname "$0")/lib.sh"
AEGIS_COMMAND="aegis operators add"
planned "will allow one more person to sign in through Google to Vault, the dashboard and the console."
