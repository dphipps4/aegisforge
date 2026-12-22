#!/bin/bash
# The start of both CrowdSec roles. DISABLE_LOCAL_API=true makes this an edge agent; anything else
# is the engine.
#
#   the engine   registers each edge agent named in AEGIS_CROWDSEC_AGENTS from one secret file,
#                registers the bouncers of the ban profile from another (crowdsec-bouncer-key),
#                proves candidate rules, and loads the live ones
#   an agent     waits for that same secret file, signs in with it, and loads the live rules
#
# Secrets come from the secrets folder, never from the compose file.
secrets="${AEGIS_SECRETS_DIR:-/run/aegisforge}"
if [ -s "$secrets/crowdsec.env" ]; then set -a; . "$secrets/crowdsec.env"; set +a; fi
pw_file="$secrets/crowdsec-agent-password"

if [ "${DISABLE_LOCAL_API:-}" = "true" ]; then
  said=""
  until [ -s "$pw_file" ]; do
    [ -n "$said" ] || echo "aegis: no $pw_file; waiting for it before signing in to the engine" >&2
    said=1
    sleep 30
  done
  AGENT_PASSWORD="$(cat "$pw_file")"
  export AGENT_PASSWORD
  jobs="load"
else
  if [ -s "$pw_file" ]; then
    (
      until cscli lapi status >/dev/null 2>&1; do sleep 2; done
      for agent in $AEGIS_CROWDSEC_AGENTS; do
        # cscli takes the password only as an argument; it is not shown outside this container.
        if cscli machines add "$agent" --password "$(cat "$pw_file")" --force -f /dev/null >/dev/null 2>&1; then
          echo "aegis: the edge agent $agent may sign in"
        else
          echo "aegis: could not register the edge agent $agent" >&2
        fi
      done
    ) &
  else
    echo "aegis: no $pw_file; no edge agent can sign in to this engine until one is set" >&2
  fi
  # The ban profile's bouncers, on this host and any other, all present the one key in this file.
  # Adding a name that exists is refused, so it is removed first: the file always wins.
  key_file="$secrets/crowdsec-bouncer-key"
  if [ -s "$key_file" ]; then
    (
      until cscli lapi status >/dev/null 2>&1; do sleep 2; done
      cscli bouncers delete aegis-ban >/dev/null 2>&1
      # cscli takes the key only as an argument; it is not shown outside this container.
      if cscli bouncers add aegis-ban -k "$(tr -d '\r\n' < "$key_file")" >/dev/null 2>&1; then
        echo "aegis: the bouncers of the ban profile may ask for decisions"
      else
        echo "aegis: could not register the ban profile's bouncer" >&2
      fi
    ) &
  fi
  jobs="prove load"
fi

# The live rules go in place before CrowdSec starts, so it starts with them; after that the script
# watches for a change.
/usr/local/bin/aegis-rules crowdsec place
# shellcheck disable=SC2086
/usr/local/bin/aegis-rules crowdsec $jobs &
exec /bin/bash /docker_start.sh
