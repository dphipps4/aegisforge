#!/usr/bin/env bash
# aegis drill SUBCOMMAND: planned. It needs the servers, so today it only says what it will do.
set -euo pipefail
source "$(dirname "$0")/lib.sh"
case "${1:-}" in
  block) AEGIS_COMMAND="aegis drill block"; planned "will trip rung 1 for real on your data server, check what it should have done, release, and record the result in aegis.drill_result." ;;
  read-only) AEGIS_COMMAND="aegis drill read-only"; planned "will move your product's login to the reading group for real, check that a write is refused and a read works, restore it, and record the result." ;;
  rotate) AEGIS_COMMAND="aegis drill rotate"; planned "will run the Rotate rung for real, check every service came back on a new credential, and record the result." ;;
  recovery) AEGIS_COMMAND="aegis drill recovery"; planned "will rebuild the data server in the second location from the offsite copy, time each stage, and fail if the whole takes more than 300 seconds." ;;
  quiet-builds) AEGIS_COMMAND="aegis drill quiet-builds"; planned "will run ten releases in a row and then a staged attack, and fail if any release tells a person or if the attack does not raise every expected alert." ;;
  *) echo "usage: aegis drill block|read-only|rotate|recovery|quiet-builds" >&2; exit 2 ;;
esac
