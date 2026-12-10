#!/usr/bin/env bash
# host_firewall.sh ROLE: install the standing DOCKER-USER drop on one server.
#
# WHY THIS EXISTS. Docker writes its own iptables rules for every published port, and it writes them
# BELOW the host firewall (ufw), so `ufw deny 5432` does nothing for a container's published port.
# The supported place to filter published ports is the DOCKER-USER chain, which Docker evaluates
# first and never rewrites. This installs one rule there on each server: drop anything arriving on the
# PUBLIC interface for the database, Vault and the other internal ports.
#
# It is a BACKSTOP, in front of two other layers (the compose files bind these ports to a private
# address, and the cloud firewall denies all public inbound). It exists for the day a compose file
# is edited to publish on every address, or a service is started by hand. A defense that lists only
# the ports already fixed elsewhere is worthless.
#
# It does NOT touch 80 or 443: the web server needs them. Container-to-container traffic arrives on
# the bridge interfaces, not the public one, so it is untouched.
#
# Idempotent and quiet: the script and its unit are written only when their content differs, and the
# rule is inserted only when it is not already there. One SSH session. See lib.sh.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=lib.sh
source "$here/lib.sh"

ROLE=${1:-}
case "$ROLE" in
  web|data|security) ;;
  *) echo "usage: host_firewall.sh web|data|security" >&2; exit 2 ;;
esac

# PORTS that must never be reachable from the public internet:
#   5432 Postgres   6379 Redis   8200 Vault   8080 CrowdSec's API   8090 ntfy   8480 intake
#   1514 1515 55000 Wazuh's agents, enrollment and API   9200 the indexer   5601 and 3000 the
#   dashboard and the console's own port (nginx is the only way in to the last)
PORTS=${AEGIS_INTERNAL_PORTS:-5432,6379,8200,8080,8090,8480,1514,1515,55000,9200,5601,3000}

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/systemd"
cat >"$stage/aegis-firewall" <<'SCRIPT'
#!/usr/bin/env bash
# Installed by deploy/install/host_firewall.sh. Run at boot by aegisforge-firewall.service.
set -euo pipefail
PORTS="__PORTS__"
# The public interface is the one with the default route. Container traffic arrives on the bridge
# interfaces, so scoping the rule to this one leaves internal traffic alone.
IFACE="$(ip route get 1.1.1.1 2>/dev/null | awk '{print $5; exit}')"
IFACE="${IFACE:-eth0}"

apply() {  # $1 = iptables or ip6tables
  local ipt="$1"
  # The DOCKER-USER chain exists only once Docker has started.
  "$ipt" -S DOCKER-USER >/dev/null 2>&1 || return 0
  if ! "$ipt" -C DOCKER-USER -i "$IFACE" -p tcp -m multiport --dports "$PORTS" -j DROP 2>/dev/null; then
    "$ipt" -I DOCKER-USER -i "$IFACE" -p tcp -m multiport --dports "$PORTS" -j DROP
    echo "$ipt: inserted DROP for $PORTS on $IFACE"
  else
    echo "$ipt: DROP for $PORTS on $IFACE already present"
  fi
}
apply iptables
apply ip6tables
SCRIPT
sed "s|__PORTS__|$PORTS|" "$stage/aegis-firewall" >"$stage/aegis-firewall.rendered"
mv "$stage/aegis-firewall.rendered" "$stage/aegis-firewall"
cat >"$stage/systemd/aegisforge-firewall.service" <<'UNIT'
[Unit]
Description=AegisForge: drop public access to the internal ports Docker publishes
After=docker.service network-online.target
Requires=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/aegis-firewall

[Install]
WantedBy=multi-user.target
UNIT

{
  aegis_remote_library
  printf 'ROLE=%s\n' "$(aegis_quote "$ROLE")"
  echo 'begin_deploy'
  echo "unpack_payload <<'AEGIS_PAYLOAD'"
  aegis_payload "$stage" aegis-firewall systemd/aegisforge-firewall.service
  echo 'AEGIS_PAYLOAD'
  cat <<'BODY'
FIREWALL_CHANGED=0
UNIT_CHANGED=0
if put_from_stage /usr/local/sbin/aegis-firewall 0755 root:root aegis-firewall; then FIREWALL_CHANGED=1; fi
if put_from_stage /etc/systemd/system/aegisforge-firewall.service 0644 root:root systemd/aegisforge-firewall.service; then UNIT_CHANGED=1; fi
if [ "$UNIT_CHANGED" = 1 ]; then systemctl daemon-reload; fi
enable_now aegisforge-firewall.service
# Apply now when the script changed, or when the rule is missing (the script itself is idempotent).
if [ "$FIREWALL_CHANGED" = 1 ] || ! systemctl is-active --quiet aegisforge-firewall.service; then
  systemctl restart aegisforge-firewall.service
  say "applied: aegisforge-firewall.service"
fi
end_deploy
if [ "$CHANGED" = 0 ]; then say "unchanged: the $ROLE server's firewall backstop is in place"; fi
BODY
} | aegis_run_remote "$ROLE"
