#!/usr/bin/env bash
# agent.sh ROLE: install the three agents on one server. ROLE is web, data or security.
#
#   * the Wazuh agent, enrolled with the manager on the security server, with file integrity on
#     /etc/aegisforge, /root/.ssh and /etc/systemd/system (and, on data, the secrets folder);
#   * the CrowdSec firewall bouncer, keyed to the engine on the security server;
#   * on web: the web-bans unit, so bans also reach the containers' ports for NEW inbound
#     connections;
#   * on data: the ladder (/usr/local/sbin/aegis-ladder), registered as the Wazuh active response
#     for the two floor rules.
# Falco and the CrowdSec agent are containers and are started by the compose file for the role.
# Nothing here opens a port: every agent calls out to the security server.
#
# IDEMPOTENT AND QUIET. Run it twice and the second run changes nothing and prints "unchanged". It
# copies a file only when its content differs, touches /run/aegisforge-deploying before it changes
# anything and clears it at the end, and uses ONE SSH session, because a burst of SSH sessions is
# what the ladder's own trigger looks for. See lib.sh.
#
# Settings come from the environment (`aegis agent install` fills them from your encrypted file):
#   SECURITY_PRIVATE_IP          default 10.0.1.30
#   AEGIS_WAZUH_ENROLL_PASS      the agent enrollment password (only needed until the agent has a key)
#   AEGIS_BOUNCER_KEY            this server's bouncer key
#   AEGIS_BOUNCER_KEYS           for ROLE=security: "name:key name:key", registered with the engine
#   AEGIS_CROWDSEC_AGENT_PASSWORD  for ROLE=security: the web agent's password, registered
#   AEGIS_REPO_DIR               the checkout to read ladder/aegis-ladder from (default: this one)
#   AEGIS_RENDERED               where `aegis render` wrote ladder.conf (default deploy/rendered)
#   AEGIS_DRY_RUN=1              print the script instead of running it
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=${AEGIS_REPO_DIR:-$(cd "$here/../.." && pwd)}
# shellcheck source=lib.sh
source "$here/lib.sh"

ROLE=${1:-}
case "$ROLE" in
  web|data|security) ;;
  *) echo "usage: agent.sh web|data|security" >&2; exit 2 ;;
esac

SECURITY_PRIVATE_IP=${SECURITY_PRIVATE_IP:-10.0.1.30}
rendered=${AEGIS_RENDERED:-$repo/deploy/rendered}

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
files=()
case "$ROLE" in
  data)
    [ -f "$repo/ladder/aegis-ladder" ] || { echo "agent.sh: ladder/aegis-ladder is not in this checkout" >&2; exit 1; }
    [ -f "$rendered/ladder.conf" ] || { echo "agent.sh: $rendered/ladder.conf is missing; run: ./aegis render" >&2; exit 1; }
    mkdir -p "$stage/ladder"
    cp "$repo/ladder/aegis-ladder" "$stage/ladder/aegis-ladder"
    cp "$rendered/ladder.conf" "$stage/ladder.conf"
    files+=(ladder/aegis-ladder ladder.conf)
    ;;
  web)
    mkdir -p "$stage/systemd"
    cp "$here/web-bans.sh" "$stage/web-bans.sh"
    cp "$here/systemd/aegisforge-web-bans.service" "$stage/systemd/aegisforge-web-bans.service"
    files+=(web-bans.sh systemd/aegisforge-web-bans.service)
    ;;
  security)
    # Nothing to ship: the security server's own files come from the compose file and `aegis up`.
    : >"$stage/.empty"
    files+=(.empty)
    ;;
esac

{
  aegis_remote_library
  printf 'ROLE=%s\n' "$(aegis_quote "$ROLE")"
  printf 'SECURITY_PRIVATE_IP=%s\n' "$(aegis_quote "$SECURITY_PRIVATE_IP")"
  # Values travel inside the script on standard input, quoted for bash, never on a command line that
  # `ps` would show.
  printf 'ENROLL_PASS=%s\n' "$(aegis_quote "${AEGIS_WAZUH_ENROLL_PASS:-}")"
  printf 'BOUNCER_KEY=%s\n' "$(aegis_quote "${AEGIS_BOUNCER_KEY:-}")"
  printf 'BOUNCER_KEYS=%s\n' "$(aegis_quote "${AEGIS_BOUNCER_KEYS:-}")"
  printf 'AGENT_PASSWORD=%s\n' "$(aegis_quote "${AEGIS_CROWDSEC_AGENT_PASSWORD:-}")"
  echo 'begin_deploy'
  echo "unpack_payload <<'AEGIS_PAYLOAD'"
  aegis_payload "$stage" "${files[@]}"
  echo 'AEGIS_PAYLOAD'
  cat "$here/agent.remote.sh"
} | aegis_run_remote "$ROLE"
