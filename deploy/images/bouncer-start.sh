#!/bin/sh
# The start of the ban profile: CrowdSec's firewall bouncer on this host.
#
# It asks the engine for its decisions every ten seconds and keeps them in two nftables tables of
# its own (crowdsec, crowdsec6), hooked on input and on forward: a banned address is refused by the
# host itself and by every port a container publishes. It touches no other table, and when it
# stops it removes its own.
#
# Its key comes from the secrets folder, never from the compose file: the file crowdsec-bouncer-key,
# the same file the engine registers this bouncer from. Until that file exists it waits and says
# so, in place of failing and restarting for ever.
set -eu
secrets="${AEGIS_SECRETS_DIR:-/run/aegisforge}"
key_file="$secrets/crowdsec-bouncer-key"
url="${AEGIS_BAN_LAPI_URL:-http://127.0.0.1:8080}"

said=""
until [ -s "$key_file" ]; do
  [ -n "$said" ] || echo "aegis: no $key_file; waiting for it before asking the engine for its bans" >&2
  said=1
  sleep "${AEGIS_BAN_WAIT_SECONDS:-30}"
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
case "$url" in
  *[!A-Za-z0-9.:/_-]*) echo "aegis: AEGIS_BAN_LAPI_URL holds a character an address does not" >&2; exit 1 ;;
esac

umask 077
conf="${AEGIS_BAN_CONF:-/tmp/crowdsec-firewall-bouncer.yaml}"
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
nftables:
  ipv4:
    enabled: true
    set-only: false
    table: crowdsec
    chain: crowdsec-chain
    priority: -10
  ipv6:
    enabled: true
    set-only: false
    table: crowdsec6
    chain: crowdsec6-chain
    priority: -10
nftables_hooks:
  - input
  - forward
prometheus:
  enabled: false
SETTINGS
# For the tests: write the settings and stop.
[ "${AEGIS_BAN_WRITE_ONLY:-}" != 1 ] || exit 0
echo "aegis: enforcing the engine's bans from $url on this host's firewall"
exec /usr/local/bin/crowdsec-firewall-bouncer -c "$conf"
