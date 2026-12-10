#!/usr/bin/env bash
# Tell Better Stack that a scheduled job ran, or that it failed.
#
#   heartbeat.sh ok   <unit>    ExecStartPost= of the unit: it succeeded
#   heartbeat.sh fail <unit>    aegisforge-unit-failed@<unit>: it failed
#
# WHY. A backup that fails quietly is a backup you do not have, and a timer that stopped firing says nothing
# at all. A heartbeat answers both: Better Stack opens an incident when a ping is LATE (the job stopped
# running, or the server is gone) and at once on /fail. Better Stack mails from outside our servers, so
# this alert survives losing one of them. The heartbeats are declared in betterstack.example.json and
# created by channels/monitors.py.
#
# The address for unit aegisforge-<stem>.service is AEGIS_HEARTBEAT_<STEM> (upper case, - becomes _) in
# /run/aegisforge/heartbeats.env, which the installer renders from Vault. A unit with no address is skipped
# and says so: its heartbeat has not been created yet.
#
# The address is a secret (whoever holds it can fake a run), so it never reaches argv, where ps would show
# it: curl reads it from a config on stdin.
#
# Always exits 0: a broken alert path must never fail the job it reports on, nor turn into a second
# failed unit that hides the first.
set -uo pipefail

MODE="${1:-}"
UNIT="${2:-}"
ENV_FILE="${HEARTBEAT_ENV_FILE:-/run/aegisforge/heartbeats.env}"

say() {  # level, message
  logger -t aegisforge-heartbeat -p "daemon.$1" -- "$2" 2>/dev/null || true
  printf '[%s] %s\n' "$1" "$2"
}

heartbeat_key() {  # aegisforge-channel-test.service -> AEGIS_HEARTBEAT_CHANNEL_TEST
  local stem="${1%.service}"
  stem="${stem#aegisforge-}"
  stem="${stem//-/_}"
  printf 'AEGIS_HEARTBEAT_%s' "${stem^^}"
}

case "$MODE" in
  ok|fail) ;;
  *) say err "usage: heartbeat.sh ok|fail <unit> (got '${MODE}')"; exit 0 ;;
esac
[[ -n "$UNIT" ]] || { say err "heartbeat.sh ${MODE}: no unit named"; exit 0; }

key="$(heartbeat_key "$UNIT")"
url=""
[[ -r "$ENV_FILE" ]] && url="$(grep -E "^${key}=" "$ENV_FILE" | head -1 | cut -d= -f2-)"
if [[ -z "$url" ]]; then
  say warning "no heartbeat for ${UNIT}: ${key} is not in ${ENV_FILE} (create it with channels/monitors.py --apply)"
  exit 0
fi
[[ "$MODE" == "fail" ]] && url="${url%/}/fail"

if printf 'url = "%s"\n' "$url" | curl -fsS --max-time 10 --retry 2 --config - -o /dev/null; then
  say info "heartbeat ${MODE} sent for ${UNIT}"
else
  say err "could not send heartbeat ${MODE} for ${UNIT}"
fi
exit 0
