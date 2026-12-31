#!/usr/bin/env bash
# The ban rules on a real kernel, in containers on this machine only. Nothing of the machine's own
# firewall is touched: the bouncer runs in a container's own network, standing in for a host.
#
#   tests/live/ban_rules.sh                 build the bouncer from this checkout and check it
#   tests/live/ban_rules.sh IMAGE           check another image the same way (a released one, to compare)
#
# Needs Docker. It is not part of `pytest`: it builds an image and takes about two minutes.
#
# THE RIG. Two networks. Outside (172.31.98.0/24): an address the stand-in engine bans (.10), another
# address (.11), the stand-in engine (.3), and "edge" (.2), which stands in for the host and runs the
# bouncer. Inside (172.31.99.0/24): edge (.2) and a web server (.10) on ports 80 and 81. Edge forwards
# its port 8080 to the web server's 80 and its 8456 to 81, the way Docker publishes a port.
#
# WHAT MUST HOLD, each checked twice: with every published port covered, and with only 8080 named.
#   a banned address is refused by the host itself and by the website;
#   another address is not;
#   the other published port is refused only when every port is covered;
#   a fetch FROM the host, and FROM a container behind it, TO the banned address is answered.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
P=aegis-banlive
clean() { docker rm -f $P-edge $P-lapi $P-banned $P-friend $P-web >/dev/null 2>&1; docker network rm $P-out $P-in >/dev/null 2>&1; }
one() {
PORTS="$1"
clean
docker network create --subnet 172.31.98.0/24 $P-out >/dev/null
docker network create --subnet 172.31.99.0/24 $P-in >/dev/null
SECRETS="$(mktemp -d)" && chmod 755 "$SECRETS" && printf 'testkey123\n' > "$SECRETS/crowdsec-bouncer-key"
docker run -d --name $P-lapi --network $P-out --ip 172.31.98.3 -e BANNED=172.31.98.10 -v "$HERE/stand_in_engine.py:/lapi.py:ro" python:3.12-alpine python /lapi.py >/dev/null
docker run -d --name $P-web --network $P-in --ip 172.31.99.10 --cap-add NET_ADMIN python:3.12-alpine sh -c 'ip route replace default via 172.31.99.2; mkdir /w && echo page > /w/index.html && (python -m http.server 81 -d /w &) ; exec python -m http.server 80 -d /w' >/dev/null
for who in banned:10 friend:11; do
  docker run -d --name $P-${who%%:*} --network $P-out --ip 172.31.98.${who##*:} python:3.12-alpine sh -c 'mkdir /w && echo theirs > /w/index.html && exec python -m http.server 80 -d /w' >/dev/null
done
docker create --name $P-edge --network $P-out --ip 172.31.98.2 --sysctl net.ipv4.ip_forward=1 \
  --cap-drop ALL --cap-add NET_ADMIN --read-only --security-opt no-new-privileges:true --tmpfs /tmp:size=1m,mode=0700 \
  -e AEGIS_BAN_LAPI_URL=http://172.31.98.3:8080 -e AEGIS_BAN_PUBLISHED_PORTS="$PORTS" \
  -v "$SECRETS:/run/aegisforge:ro" "$IMAGE" >/dev/null
docker network connect --ip 172.31.99.2 $P-in $P-edge
docker start $P-edge >/dev/null
sleep 14
# What Docker does for a published port, and a listener on the "host" itself (port 22 stands in for SSH).
NFT="docker run --rm -i --network container:$P-edge --cap-add NET_ADMIN --entrypoint nft $NEW"
$NFT -f - <<'NAT'
table ip testnat {
  chain pre { type nat hook prerouting priority -100; tcp dport 8080 dnat to 172.31.99.10:80; tcp dport 8456 dnat to 172.31.99.10:81; }
  chain post { type nat hook postrouting priority 100; ip daddr 172.31.99.0/24 masquerade; ip saddr 172.31.99.0/24 ip daddr != 172.31.99.0/24 masquerade; }
}
NAT
docker exec -d $P-edge sh -c 'while true; do echo host | nc -l -p 22; done'
sleep 1
try() { # WHO URL-or-host:port -> "open" or "refused"
  if docker exec "$P-$1" sh -c "$2" >/dev/null 2>&1; then echo open; else echo refused; fi
}
say() { printf '  %-74s %s\n' "$1" "$2"; }
# The first fetch through a new rig is slow; it is not one of the checks.
docker exec $P-friend sh -c 'wget -q -T 10 -O- http://172.31.98.2:8080/; wget -q -T 10 -O- http://172.31.98.2:8456/' >/dev/null 2>&1

try() { if docker exec "$P-$1" sh -c "$2" >/dev/null 2>&1; then echo open; else echo refused; fi; }
check() { # WHAT WANTED GOT
  if [ "$2" = "$3" ]; then printf '  ok      %-70s %s\n' "$1" "$3"; else printf '  WRONG   %-70s %s, and it should be %s\n' "$1" "$3" "$2"; FAILED=1; fi
}
echo "$IMAGE with AEGIS_BAN_PUBLISHED_PORTS='${PORTS}'"
other=refused; [ -z "$PORTS" ] || other=open
check "a banned address opens a connection to the host itself"       refused "$(try banned 'echo hi | nc -w 3 172.31.98.2 22 | grep -q host')"
check "another address opens a connection to the host itself"        open    "$(try friend 'echo hi | nc -w 3 172.31.98.2 22 | grep -q host')"
check "a banned address opens the website (it dials 8080)"           refused "$(try banned 'wget -q -T 3 -O- http://172.31.98.2:8080/ | grep -q page')"
check "another address opens the website"                            open    "$(try friend 'wget -q -T 3 -O- http://172.31.98.2:8080/ | grep -q page')"
check "a banned address opens the other published port (8456)"       "$other" "$(try banned 'wget -q -T 3 -O- http://172.31.98.2:8456/ | grep -q page')"
check "a container behind the host fetches from the banned address"  open    "$(try web 'wget -q -T 3 -O- http://172.31.98.10/ | grep -q theirs')"
check "the host itself fetches from the banned address"              open    "$(try edge 'wget -q -T 3 -O- http://172.31.98.10/ | grep -q theirs')"
docker stop -t 30 $P-edge >/dev/null
docker logs $P-edge 2>&1 | grep -q "the two ban tables are removed" && echo "  ok      stopped, it said its two tables are removed" \
  || echo "  note    this image does not say it removed its tables (a release before this change removes them itself)"
clean; rm -rf "$SECRETS"
}

FAILED=0
NEW=aegis-bouncer:ban-rules-check
docker build -q -f "$REPO/deploy/images/bouncer.Dockerfile" -t "$NEW" "$REPO" >/dev/null || { echo "the bouncer image did not build" >&2; exit 2; }
IMAGE="${1:-$NEW}"
one ""
one "8080"
[ "$FAILED" = 0 ] && echo "ALL HELD" || echo "SOMETHING DID NOT HOLD"
exit "$FAILED"
