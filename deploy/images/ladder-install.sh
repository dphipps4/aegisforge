#!/bin/bash
# ladder-install [install|remove]
#
# Puts the response ladder ON THE HOST, from a container, so the data server needs no checkout. The
# ladder itself stays a program of the host: it edits the host's firewall, arms the host's own
# timer and must work while Docker is being restarted. This only places it. Run by the ladder
# profile, once, on the data server:
#
#   docker compose --profile ladder run --rm ladder-install            install, or install again
#   docker compose --profile ladder run --rm ladder-install remove     release, then take it all out
#
# The host's root is mounted at /host. What it writes there:
#   /usr/local/sbin/aegis-ladder                         the ladder (ladder/aegis-ladder)
#   /etc/aegisforge/ladder.conf                          its settings: your folder's ladder.conf when
#                                                        there is one; else the file already there;
#                                                        else two lines from this container's variables
#   /etc/aegisforge/ladder-intake-token                  the token it tells intake with, root only
#   /var/lib/aegisforge/ladder-trigger/                  the folder the agent's container can write to
#   /etc/systemd/system/aegisforge-ladder-trip.path      watches that folder for the file "trip"
#   /etc/systemd/system/aegisforge-ladder-trip.service   and runs `aegis-ladder trip`
#
# WHY A FILE AND A WATCHER. Wazuh runs the active response inside the agent's container, which
# cannot touch the host's firewall and must not be able to. It can write one empty file. The host's
# own systemd sees the file and runs the ladder, as root, on the host.
set -u
host="${AEGIS_HOST_ROOT:-/host}"
source_dir="${AEGIS_LADDER_SOURCE:-/opt/aegisforge/ladder}"
config="${AEGIS_CONFIG_DIR:-/config}"
secrets="${AEGIS_SECRETS_DIR:-/run/aegisforge}"
trigger=/var/lib/aegisforge/ladder-trigger

say() { echo "ladder-install: $*"; }
on_host() { chroot "$host" "$@"; }                  # the host's own programs, talking to the host's own systemd

[ -d "$host/etc" ] || { say "the host's root is not mounted at $host; run this through the ladder profile"; exit 1; }
if [ ! -d "$host/run/systemd/system" ]; then
  say "this host does not run systemd (on Docker Desktop the host is Docker's own virtual machine), so the ladder has no timer to arm and nothing was changed"
  exit 1
fi

case "${1:-install}" in
  install)
    install -d -m 0755 "$host/usr/local/sbin" "$host/etc/aegisforge" "$host/var/lib/aegisforge" || exit 1
    install -d -m 0700 "$host$trigger" || exit 1
    install -m 0750 "$source_dir/aegis-ladder" "$host/usr/local/sbin/aegis-ladder" || exit 1
    conf="$host/etc/aegisforge/ladder.conf"
    if [ -s "$config/ladder.conf" ]; then
      install -m 0640 "$config/ladder.conf" "$conf" && say "settings: your folder's ladder.conf"
    elif [ -s "$conf" ]; then
      say "settings: the ladder.conf already on this host, left as it is"
    else
      printf '# The ladder'"'"'s settings, read as KEY=VALUE lines and never executed. Written by ladder-install.\nSERVER=%s\nPRIVATE_CIDR=%s\nINTAKE_URL=%s\n' \
        "${AEGIS_LADDER_SERVER:-data}" "${AEGIS_LADDER_PRIVATE_CIDR:-10.0.0.0/16}" "${AEGIS_LADDER_INTAKE_URL:-http://127.0.0.1:8480}" > "$conf"
      chmod 0640 "$conf"
      say "settings: a new ladder.conf from this container's variables. Read it: it names the private network the ladder shuts"
    fi
    if [ -s "$secrets/intake-token" ]; then
      install -m 0600 "$secrets/intake-token" "$host/etc/aegisforge/ladder-intake-token"
      grep -q '^INTAKE_TOKEN_FILE=' "$conf" || echo "INTAKE_TOKEN_FILE=/etc/aegisforge/ladder-intake-token" >> "$conf"
      # Settings that say where the token is and not where intake is would act and tell nobody.
      grep -q '^INTAKE_URL=' "$conf" || echo "INTAKE_URL=${AEGIS_LADDER_INTAKE_URL:-http://127.0.0.1:8480}" >> "$conf"
    else
      say "no intake-token in the secrets folder: the ladder will act and tell nobody until one is there and this is run again"
    fi
    cat > "$host/etc/systemd/system/aegisforge-ladder-trip.path" <<UNIT
[Unit]
Description=AegisForge: a floor rule asked for the response ladder
[Path]
PathExists=$trigger/trip
[Install]
WantedBy=multi-user.target
UNIT
    cat > "$host/etc/systemd/system/aegisforge-ladder-trip.service" <<UNIT
[Unit]
Description=AegisForge: trip the response ladder
[Service]
Type=oneshot
# The request is taken first, so one request is one trip, and a trip that fails does not loop.
ExecStartPre=/bin/rm -f $trigger/trip
ExecStart=/usr/local/sbin/aegis-ladder trip "a floor rule fired (Wazuh active response)"
UNIT
    on_host systemctl daemon-reload || { say "the host's systemd did not answer; the files are in place and nothing watches the trigger yet"; exit 1; }
    on_host systemctl enable --now aegisforge-ladder-trip.path || { say "could not start the watcher of $trigger"; exit 1; }
    say "installed. On this host: aegis-ladder status"
    ;;
  remove)
    # Release first, so the host's firewall is as it was before the ladder ever tripped.
    [ -x "$host/usr/local/sbin/aegis-ladder" ] && on_host /usr/local/sbin/aegis-ladder release >/dev/null 2>&1
    on_host systemctl disable --now aegisforge-ladder-trip.path >/dev/null 2>&1
    for file in /etc/systemd/system/aegisforge-ladder-trip.path /etc/systemd/system/aegisforge-ladder-trip.service \
                /usr/local/sbin/aegis-ladder /etc/aegisforge/ladder-intake-token "$trigger/trip"; do
      [ -e "$host$file" ] && rm -f "$host$file"
    done
    rmdir "$host$trigger" 2>/dev/null
    on_host systemctl daemon-reload >/dev/null 2>&1
    say "removed. /etc/aegisforge/ladder.conf and the saved evidence are yours and were left"
    ;;
  *) echo "usage: ladder-install [install|remove]" >&2; exit 2 ;;
esac
