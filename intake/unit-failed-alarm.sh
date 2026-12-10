#!/usr/bin/env bash
# Say that an aegisforge systemd unit failed, and put the reason where whoever opens the incident can see it.
#
#   unit-failed-alarm.sh <unit name>
#
# Run by aegisforge-unit-failed@.service, which a unit pulls in with
#   OnFailure=aegisforge-unit-failed@%n.service
#
# WHY. A failed backup said so only in its own journal, which nobody reads.
#
# Channels:
#   - syslog at daemon.crit, tag aegisforge-unit-failed (the Wazuh agent reads syslog)
#   - stdout, for this unit's own journal
# The unit's Better Stack heartbeat is failed by the next step in the same service (heartbeat.sh fail).
#
# Always exits 0: a broken alert path must not turn into a second failed unit that hides the first.
set -uo pipefail

UNIT="${1:-an unnamed unit}"

say() {  # level, message
  logger -t aegisforge-unit-failed -p "daemon.$1" -- "$2" 2>/dev/null || true
  printf '[%s] %s\n' "$1" "$2"
}

say crit "${UNIT} FAILED on $(hostname 2>/dev/null || echo unknown-host)"

# The last lines of the failed unit's journal, in syslog beside the failure, so the reason travels with it.
# The jobs read their credentials from files and never print them; the heartbeat and intake scrub anyway.
journalctl -u "$UNIT" -n 8 --no-pager -o cat 2>/dev/null \
  | while IFS= read -r line; do say crit "  ${UNIT}: ${line}"; done
exit 0
