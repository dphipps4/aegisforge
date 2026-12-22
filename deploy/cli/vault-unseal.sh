#!/usr/bin/env bash
# aegis vault unseal: planned. It needs the servers, so today it only says what it will do.
set -euo pipefail
source "$(dirname "$0")/lib.sh"
AEGIS_COMMAND="aegis vault unseal"
planned "will deliver Vault's unseal key from your encrypted settings file into memory on the security server, after a restart."
