#!/usr/bin/env bash
# aegis servers add: planned. It needs the servers, so today it only says what it will do.
set -euo pipefail
source "$(dirname "$0")/lib.sh"
AEGIS_COMMAND="aegis servers add"
planned "will record one of your own servers by role and private address, so the detectors write their lessons against roles."
