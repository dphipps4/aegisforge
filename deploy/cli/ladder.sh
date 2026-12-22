#!/usr/bin/env bash
# aegis ladder SUBCOMMAND.
#
# release, hold, window and status are built: they are the ladder itself (ladder/aegis-ladder),
# which the installer puts on the data server. ON THE DATA SERVER this command runs it. Anywhere
# else it cannot reach it yet, so it says what it will do and exits 3, like every planned command.
# rotate and failover (rungs 3 and 4) are planned everywhere.
set -euo pipefail
source "$(dirname "$0")/lib.sh"
ladder=${AEGIS_LADDER_BIN:-/usr/local/sbin/aegis-ladder}

# here "what it will do from another machine": run the installed ladder, or say that and exit 3.
here() {
  local will=$1; shift
  if [ -x "$ladder" ]; then exec "$ladder" "$@"; fi
  printf '%s: %s It works today on the data server, where the ladder is installed. From another machine it arrives with the servers; nothing was changed.\n' "$AEGIS_COMMAND" "$will" >&2
  exit 3
}

case "${1:-}" in
  release) AEGIS_COMMAND="aegis ladder release"; [ $# -eq 1 ] || { echo "usage: aegis ladder release" >&2; exit 2; }
           here "will release the ladder on the data server now, as a person who looked and saw a false alarm." release ;;
  hold)    AEGIS_COMMAND="aegis ladder hold"; [ $# -eq 1 ] || { echo "usage: aegis ladder hold" >&2; exit 2; }
           here "will stop the release timer, so the ladder stays contained until a person releases it." hold ;;
  window)  AEGIS_COMMAND="aegis ladder window"; [ $# -eq 2 ] || { echo "usage: aegis ladder window MINUTES|--close" >&2; exit 2; }
           here "will open a maintenance window of the given minutes (1 to 120) in which the two floor rules alert but do not trip." window "$2" ;;
  status)  AEGIS_COMMAND="aegis ladder status"; [ $# -eq 1 ] || { echo "usage: aegis ladder status" >&2; exit 2; }
           here "will show the ladder's state on the data server: block, read-only, hold, window and the release timer." status ;;
  rotate) AEGIS_COMMAND="aegis ladder rotate"; planned "will have Vault replace every database password, destroy and re-issue every service credential, and restart each service onto its new one." ;;
  failover) AEGIS_COMMAND="aegis ladder failover"; planned "will rebuild the data server in the second location, restore Postgres to the last archived moment, and point the web server at it." ;;
  *) echo "usage: aegis ladder release|hold|rotate|failover|window|status" >&2; exit 2 ;;
esac
