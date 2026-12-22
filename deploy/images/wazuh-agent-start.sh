#!/bin/bash
# Start of the AegisForge Wazuh agent image: hand the enrollment password to the upstream init, which
# writes it where the agent reads it. Without one the agent still starts and says why it cannot join.
secrets="${AEGIS_SECRETS_DIR:-/run/aegisforge}"
if [ -s "$secrets/wazuh-enroll-password" ]; then
  WAZUH_REGISTRATION_PASSWORD="$(cat "$secrets/wazuh-enroll-password")"
  export WAZUH_REGISTRATION_PASSWORD
else
  echo "aegis: no $secrets/wazuh-enroll-password; this agent cannot join a manager that asks for one" >&2
fi
exec /init
