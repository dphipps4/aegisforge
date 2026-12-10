#!/usr/bin/env bash
# aegis-web-bans apply|release: CrowdSec's bans reach the website.
#
# WHY. The CrowdSec firewall bouncer installs its bans in INPUT. A website served from a container
# never passes INPUT: its connections are rewritten to the container and go through FORWARD, whose
# DOCKER-USER chain the bouncer does not touch. Without this, a banned address is blocked from SSH
# and still gets every web page.
#
# WHAT. One rule per ban set, in DOCKER-USER: a NEW connection arriving on the public interface to
# port 80 or 443 from an address in that set is dropped. Nothing else: never a reply to a connection
# our own containers opened (that is not NEW, and not to 80 or 443), and never traffic between
# containers. Every set the bouncer made is matched (crowdsec-blacklists-N for IPv4,
# crowdsec6-blacklists-N for IPv6): the bouncer numbers its sets by the order origins arrive after it
# starts, so which number is ours can change on any restart.
#
# WHY A UNIT OF ITS OWN, BOUND TO THE BOUNCER (aegisforge-web-bans.service). A set a rule uses cannot
# be destroyed. The bouncer destroys its sets when it stops and creates them again when it starts;
# on a set that still exists the create fails and the bouncer skips that origin's bans. So these
# rules are released before the bouncer stops and applied again after it starts: the unit is PartOf
# and After the bouncer, so systemd stops it first and starts it second.
#
# Undo: systemctl disable --now aegisforge-web-bans.service (it releases the rules). To lift one
# address: cscli decisions delete --ip <address>.
set -euo pipefail

PORTS="80,443"
WAIT_SECONDS="${WAIT_SECONDS:-60}"
IFACE="$(ip route get 1.1.1.1 2>/dev/null | awk '{print $5; exit}' || true)"
IFACE="${IFACE:-eth0}"

sets_of() {  # $1 = crowdsec (IPv4) or crowdsec6 (IPv6): the bouncer's ban sets now on this host
  ipset list -n 2>/dev/null | grep -E "^$1-blacklists-[0-9]+\$" || true
}

rule_of() {  # $1 = a set name: the rule's words, exactly as `iptables -S` prints them after the chain name
  echo "-i $IFACE -p tcp -m multiport --dports $PORTS -m conntrack --ctstate NEW -m set --match-set $1 src -j DROP"
}

apply_family() {  # $1 = iptables or ip6tables, $2 = crowdsec or crowdsec6
  local ipt="$1" prefix="$2" set
  # The DOCKER-USER chain exists only once Docker has started.
  "$ipt" -S DOCKER-USER >/dev/null 2>&1 || { echo "$ipt: no DOCKER-USER chain yet; nothing applied"; return 0; }
  for set in $(sets_of "$prefix"); do
    # shellcheck disable=SC2046  # the rule is split into words on purpose
    if "$ipt" -C DOCKER-USER $(rule_of "$set") 2>/dev/null; then
      echo "$ipt: web ban rule for $set already present"
    else
      # shellcheck disable=SC2046
      "$ipt" -I DOCKER-USER $(rule_of "$set")
      echo "$ipt: inserted web ban rule for $set on $IFACE (ports $PORTS, new connections only)"
    fi
  done
}

release_family() {  # $1 = iptables or ip6tables: delete every rule this script made, and nothing else
  local ipt="$1" line
  "$ipt" -S DOCKER-USER 2>/dev/null \
    | grep -E -- "--dports $PORTS .*--ctstate NEW .*--match-set crowdsec6?-blacklists-[0-9]+ src -j DROP\$" \
    | while read -r line; do
        # shellcheck disable=SC2086  # `-A DOCKER-USER ...` becomes `-D DOCKER-USER ...`, split into words on purpose
        "$ipt" ${line/#-A /-D }
        echo "$ipt: released ${line#-A DOCKER-USER }"
      done
}

case "${1:-}" in
  apply)
    # The bouncer makes its sets when its first decisions arrive, a few seconds after it starts.
    waited=0
    while [ -z "$(sets_of crowdsec)$(sets_of crowdsec6)" ] && [ "$waited" -lt "$WAIT_SECONDS" ]; do
      sleep 2; waited=$((waited + 2))
    done
    [ -n "$(sets_of crowdsec)$(sets_of crowdsec6)" ] || echo "WARN: no CrowdSec ban set after ${WAIT_SECONDS}s; no web ban rule applied"
    apply_family iptables crowdsec
    apply_family ip6tables crowdsec6
    ;;
  release)
    release_family iptables
    release_family ip6tables
    ;;
  *)
    echo "usage: $0 apply|release" >&2
    exit 2
    ;;
esac
