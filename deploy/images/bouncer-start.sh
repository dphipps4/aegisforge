#!/bin/sh
# The start of the ban profile: CrowdSec's firewall bouncer on this host.
#
# WHO DOES WHAT. The bouncer asks the engine for its decisions every ten seconds and keeps the
# banned addresses in two sets. THE RULES that use those sets are written here, not by the bouncer,
# because the bouncer's own rule drops every packet from a banned address, and that also drops the
# ANSWERS to connections this host or one of its containers opened itself. A product that fetches
# from other people's servers (a crawler, a call to a model provider) would lose every server whose
# address is on the community's list. So:
#
#   * a connection a banned address OPENS is dropped: to the host itself on every port, and to
#     the ports containers publish (every one, or only those AEGIS_BAN_PUBLISHED_PORTS names, by
#     the port the visitor dialed, not the port the container listens on);
#   * a packet of a connection that began HERE is never dropped, whoever answers it.
#
# Everything is in two nftables tables of its own (crowdsec, crowdsec6). It touches no other table,
# and when it stops it removes its own.
#
# Its key comes from the secrets folder, never from the compose file: the file crowdsec-bouncer-key,
# the same file the engine registers this bouncer from. Until that file exists it waits and says
# so, in place of failing and restarting for ever.
set -eu
# Told to stop at ANY moment, this script must end with its tables gone. It is the first program in
# its container, and a signal it has no handler for is thrown away, so the handler is set first.
bouncer=""
stopping=""
trap 'stopping=1; [ -z "$bouncer" ] || kill -TERM "$bouncer" 2>/dev/null || true' TERM INT
secrets="${AEGIS_SECRETS_DIR:-/run/aegisforge}"
key_file="$secrets/crowdsec-bouncer-key"
url="${AEGIS_BAN_LAPI_URL:-http://127.0.0.1:8080}"

said=""
until [ -s "$key_file" ]; do
  [ -n "$said" ] || echo "aegis: no $key_file; waiting for it before asking the engine for its bans" >&2
  said=1
  # In the background and waited for, so a stop is heard at once and not after the sleep.
  sleep "${AEGIS_BAN_WAIT_SECONDS:-30}" &
  wait $! || true
  [ -z "$stopping" ] || exit 0
done
key=$(tr -d '\r\n' < "$key_file")
# The key and the address go into a settings file: allow only what cannot change that file's meaning.
case "$key" in
  ''|*[!A-Za-z0-9+/=_-]*) echo "aegis: $key_file must hold letters, digits and + / = _ - only" >&2; exit 1 ;;
esac
case "$url" in
  http://*|https://*) ;;
  *) echo "aegis: AEGIS_BAN_LAPI_URL must start with http:// or https://" >&2; exit 1 ;;
esac
ports="${AEGIS_BAN_PUBLISHED_PORTS:-}"
# The ports go into a firewall rule: digits and commas only, each a real port.
case "$ports" in
  *[!0-9,]*|,*|*,|*,,*) echo "aegis: AEGIS_BAN_PUBLISHED_PORTS must be port numbers with commas between them, as 80,443" >&2; exit 1 ;;
esac
for port in $(echo "$ports" | tr ',' ' '); do
  # No leading zero: the shell reads 0080 as eighty and the firewall reads it as a number in base
  # eight, so the rule would name another port and say nothing.
  case "$port" in 0*) echo "aegis: AEGIS_BAN_PUBLISHED_PORTS names $port; write a port without a leading zero" >&2; exit 1 ;; esac
  if [ "${#port}" -gt 5 ] || [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
    echo "aegis: AEGIS_BAN_PUBLISHED_PORTS names $port, which is not a port" >&2; exit 1
  fi
done
# Each port once: the firewall refuses a list that names one twice.
[ -z "$ports" ] || ports=$(echo "$ports" | tr ',' '\n' | sort -un | tr '\n' ',' | sed 's/,$//')
case "$url" in
  *[!A-Za-z0-9.:/_-]*) echo "aegis: AEGIS_BAN_LAPI_URL holds a character an address does not" >&2; exit 1 ;;
esac

umask 077
conf="${AEGIS_BAN_CONF:-/tmp/crowdsec-firewall-bouncer.yaml}"
rules="${AEGIS_BAN_RULES:-/tmp/aegis-ban}"

# rules FAMILY TABLE SET TYPE: one table, with the set the bouncer fills and the two chains.
# `ct direction original` is the whole point: of any connection, only the packets travelling the
# way its first packet travelled. From a banned address those are the connections IT opened. The
# answers to a connection opened here travel the other way and are never matched. The second rule
# is for packets that belong to no connection the kernel is following.
write_rules() {
  family="$1"; table="$2"; set="$3"; type="$4"
  published=""
  # TCP and UDP only: for any other protocol the "port" the kernel keeps is something else.
  [ -z "$ports" ] || published=" meta l4proto { tcp, udp } ct original proto-dst { $(echo "$ports" | sed 's/,/, /g') }"
  cat > "$rules.$family" <<RULES
table $family $table
delete table $family $table
table $family $table {
  set $set {
    type $type
    flags timeout
  }
  chain aegis-input {
    type filter hook input priority -10; policy accept;
    $family saddr @$set ct direction original counter drop
    $family saddr @$set ct state invalid,untracked counter drop
  }
  chain aegis-forward {
    type filter hook forward priority -10; policy accept;
    $family saddr @$set ct direction original$published counter drop
  }
}
RULES
}
write_rules ip crowdsec crowdsec-blacklists ipv4_addr
write_rules ip6 crowdsec6 crowdsec6-blacklists ipv6_addr

# IPv4 must load. A host with no IPv6 refuses the second table: said, and the bouncer is told.
ipv6=true
if [ "${AEGIS_BAN_WRITE_ONLY:-}" != 1 ]; then
  nft -f "$rules.ip" || { echo "aegis: this host's firewall refused the ban rules; nothing is enforced" >&2; exit 1; }
  if ! nft -f "$rules.ip6" 2>/dev/null; then
    echo "aegis: this host's firewall has no IPv6 table; bans are enforced for IPv4 only" >&2
    ipv6=false
  fi
fi

# set-only: the bouncer fills the two sets above and makes no table, chain or rule of its own.
cat > "$conf" <<SETTINGS
mode: nftables
update_frequency: 10s
log_mode: stdout
log_level: info
api_url: ${url%/}/
api_key: $key
insecure_skip_verify: false
disable_ipv6: false
deny_action: DROP
deny_log: false
supported_decisions_types:
  - ban
blacklists_ipv4: crowdsec-blacklists
blacklists_ipv6: crowdsec6-blacklists
nftables:
  ipv4:
    enabled: true
    set-only: true
    table: crowdsec
    chain: aegis-input
  ipv6:
    enabled: $ipv6
    set-only: true
    table: crowdsec6
    chain: aegis-input
prometheus:
  enabled: false
SETTINGS
# For the tests: write the settings and the rules, and stop.
[ "${AEGIS_BAN_WRITE_ONLY:-}" != 1 ] || exit 0

# The tables are this script's, so this script removes them: when it is told to stop, and when the
# bouncer ends by itself (a set nobody is keeping up to date must not go on refusing people).
remove_tables() {
  nft delete table ip crowdsec 2>/dev/null || true
  nft delete table ip6 crowdsec6 2>/dev/null || true
}
if [ -n "$ports" ]; then where="the published ports $ports"; else where="every published port"; fi
echo "aegis: enforcing the engine's bans from $url: on this host, and on $where; connections opened here are never refused"
if [ -z "$stopping" ]; then
  /usr/local/bin/crowdsec-firewall-bouncer -c "$conf" &
  bouncer=$!
  while kill -0 "$bouncer" 2>/dev/null; do
    # Again here: a stop that came before the line above knew the bouncer's number did not reach it.
    [ -z "$stopping" ] || kill -TERM "$bouncer" 2>/dev/null || true
    wait "$bouncer" 2>/dev/null || true
  done
fi
remove_tables
if [ -n "$stopping" ]; then
  echo "aegis: stopped; the two ban tables are removed"
  exit 0
fi
echo "aegis: the bouncer ended by itself; the two ban tables are removed until it is started again" >&2
exit 1
