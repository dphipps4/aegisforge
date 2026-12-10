#!/usr/bin/env bash
# aegis setup sign-in: planned. It needs the servers, so today it only says what it will do.
set -euo pipefail
source "$(dirname "$0")/lib.sh"
AEGIS_COMMAND="aegis setup sign-in"
planned "will connect Google sign-in to Vault, the Wazuh dashboard and the console, using the client ids from aegis setup."
