#!/usr/bin/env bash
# aegis ladder SUBCOMMAND: planned. It needs the servers, so today it only says what it will do.
set -euo pipefail
source "$(dirname "$0")/lib.sh"
case "${1:-}" in
  release) AEGIS_COMMAND="aegis ladder release"; planned "will release the ladder on the data server now, as a person who looked and saw a false alarm." ;;
  hold) AEGIS_COMMAND="aegis ladder hold"; planned "will stop the release timer, so the ladder stays contained until a person releases it." ;;
  rotate) AEGIS_COMMAND="aegis ladder rotate"; planned "will have Vault replace every database password, destroy and re-issue every service credential, and restart each service onto its new one." ;;
  failover) AEGIS_COMMAND="aegis ladder failover"; planned "will rebuild the data server in the second location, restore Postgres to the last archived moment, and point the web server at it." ;;
  window) AEGIS_COMMAND="aegis ladder window"; planned "will open a maintenance window of the given minutes (1 to 120) in which the two floor rules alert but do not trip." ;;
  status) AEGIS_COMMAND="aegis ladder status"; planned "will show the ladder's state on the data server: block, read-only, hold, window and the release timer." ;;
  *) echo "usage: aegis ladder release|hold|rotate|failover|window|status" >&2; exit 2 ;;
esac
