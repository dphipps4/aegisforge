#!/bin/bash
# Start of the AegisForge Wazuh manager image. Four small jobs, then the upstream image's own init.
# None of them is fatal: a manager that cannot do one still judges events, and says what is missing.
secrets="${AEGIS_SECRETS_DIR:-/run/aegisforge}"

# 1. Intake's integration script, with the owner and mode Wazuh requires.
install -m 0750 -o root -g wazuh /wazuh-integrations-stage/custom-aegis /wazuh-integrations-stage/custom-aegis.py /var/ossec/integrations/ 2>/dev/null \
  || echo "aegis: could not install the intake integration; alerts will not reach intake" >&2

# 2. The enrollment password, so only an agent that knows it can join. The upstream init copies
#    everything under /wazuh-config-mount into place.
if [ -s "$secrets/wazuh-enroll-password" ]; then
  install -m 0640 -o root -g wazuh "$secrets/wazuh-enroll-password" /wazuh-config-mount/etc/authd.pass
else
  echo "aegis: no $secrets/wazuh-enroll-password; Wazuh writes a random enrollment password to its log and no agent can join until one is set" >&2
fi

# 3. Secret variables (INDEXER_PASSWORD, API_PASSWORD), when there are any.
if [ -s "$secrets/wazuh-manager.env" ]; then
  set -a; . "$secrets/wazuh-manager.env"; set +a
fi

# 4. No indexer, no Filebeat. With INDEXER_URL empty (a laptop, or a host that keeps the index
#    profile down) Filebeat would retry a dead address every few seconds for ever. When the index
#    profile is up the name wazuh.indexer answers, and that is the indexer to send to.
if [ -z "${INDEXER_URL:-}" ] && getent hosts wazuh.indexer >/dev/null 2>&1; then
  export INDEXER_URL=https://wazuh.indexer:9200
fi
if [ -z "${INDEXER_URL:-}" ]; then
  touch /etc/services.d/filebeat/down
fi

# The live rules, when there are any, go where the image's own start copies its settings from, so
# the manager starts with them. After that the supervised script watches for a change.
if [ -f /rules/wazuh/local_rules.xml ]; then
  mkdir -p /wazuh-config-mount/etc/rules
  install -m 0660 -o wazuh -g wazuh /rules/wazuh/local_rules.xml /wazuh-config-mount/etc/rules/local_rules.xml
fi

exec /init
