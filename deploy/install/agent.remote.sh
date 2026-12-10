# shellcheck shell=bash
# The part of `agent.sh ROLE` that runs ON THE SERVER, after the library, the variables and the
# payload have been unpacked into $STAGE. It is plain bash and is never run by itself.
#
# Variables set by agent.sh: ROLE, SECURITY_PRIVATE_IP, ENROLL_PASS, BOUNCER_KEY, AGENT_PASSWORD,
# ADMIN_IF. Library: put, put_from_stage, ensure_dir, restart_if, enable_now, say, P.
#
# Idempotent and quiet: every file goes through `put`, which writes only when content differs, and a
# service restarts only when something it reads changed. The second run prints nothing but
# "unchanged".

AGENT_RESTART=0
BOUNCER_RESTART=0
UNITS_CHANGED=0
AEGIS_ENROLL_WAIT=${AEGIS_ENROLL_WAIT:-20}
HOST_NAME=$(hostname)

# ---- the folders every server expects -----------------------------------------------------------
ensure_dir /etc/aegisforge 0750 root:root
ensure_dir /etc/aegisforge/falco/rules.d 0755 root:root
ensure_dir /etc/aegisforge/crowdsec/parsers 0755 root:root
ensure_dir /etc/aegisforge/crowdsec/scenarios 0755 root:root
ensure_dir /var/log/aegisforge 0755 root:root
ensure_dir /var/lib/aegisforge 0755 root:root
case "$ROLE" in
  web)
    ensure_dir /var/log/aegisforge/nginx 0755 root:root
    ensure_dir /var/www/acme 0755 root:root
    ensure_dir /var/lib/aegisforge/crowdsec-agent 0755 root:root
    ;;
  security)
    ensure_dir /etc/aegisforge/wazuh/rules 0755 root:root
    ensure_dir /var/lib/aegisforge/intake 0750 10001:10001
    ensure_dir /var/lib/aegisforge/tune 0750 10002:10002
    ensure_dir /var/lib/aegisforge/wazuh/api-config 0750 999:999
    ;;
  data)
    ensure_dir /etc/aegisforge/secrets 0700 root:root
    ensure_dir /var/lib/aegisforge/postgres 0700 999:999
    ;;
esac

# ---- the Wazuh agent ----------------------------------------------------------------------------
if ! dpkg -s wazuh-agent >/dev/null 2>&1; then
  curl -fsSL --proto '=https' --tlsv1.2 https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg
  echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" >/etc/apt/sources.list.d/wazuh.list
  apt-get update -qq
  WAZUH_MANAGER="$SECURITY_PRIVATE_IP" apt-get install -y -qq wazuh-agent
  # Agents are updated on purpose, together with the manager.
  apt-mark hold wazuh-agent >/dev/null
  say "installed: wazuh-agent"
fi

# What the agent watches. Three folders on every server, because a change in any of them is how an
# attacker stays: this product's own configuration, the SSH keys and the service definitions. The
# data server also watches its secrets folder, where a change is the second of the two floors.
fim_dirs() {
  printf '    <directories realtime="yes">/etc/aegisforge</directories>\n'
  printf '    <directories realtime="yes">/root/.ssh</directories>\n'
  printf '    <directories realtime="yes">/etc/systemd/system</directories>\n'
  # A file in the secrets folder is created at install time (a quiet deploy marks itself in
  # progress first) and never again.
  if [ "$ROLE" = data ]; then
    printf '    <directories realtime="yes">/etc/aegisforge/secrets</directories>\n'
  fi
  if [ "$ROLE" = security ]; then
    printf '    <directories realtime="yes">/usr/local/sbin</directories>\n'
  fi
}

# Detector logs. Falco on web posts to intake itself; on data and security it writes a file, and the
# agent reads it, so there is one route for every event: detector, Wazuh, intake.
localfiles() {
  printf '  <localfile><log_format>syslog</log_format><location>/var/log/auth.log</location></localfile>\n'
  printf '  <localfile><log_format>syslog</log_format><location>/var/log/syslog</location></localfile>\n'
  if [ "$ROLE" != web ]; then
    printf '  <localfile><log_format>json</log_format><location>/var/log/aegisforge/falco.json</location></localfile>\n'
  fi
}

render_ossec() {
  cat <<OSSEC
<ossec_config>
  <client>
    <server><address>$SECURITY_PRIVATE_IP</address><port>1514</port><protocol>tcp</protocol></server>
    <enrollment>
      <enabled>yes</enabled>
      <agent_name>$HOST_NAME</agent_name>
      <port>1515</port>
      <authorization_pass_path>/var/ossec/etc/authd.pass</authorization_pass_path>
    </enrollment>
  </client>
  <syscheck>
    <disabled>no</disabled>
    <frequency>3600</frequency>
$(fim_dirs)
    <alert_new_files>yes</alert_new_files>
  </syscheck>
$(localfiles)
  <rootcheck><disabled>no</disabled><frequency>43200</frequency></rootcheck>
  <logging><log_format>plain</log_format></logging>
</ossec_config>
OSSEC
}

if put /var/ossec/etc/ossec.conf 0640 root:wazuh < <(render_ossec); then AGENT_RESTART=1; fi

# The enrollment password is needed once. It is written only while the agent has no key, and removed
# as soon as enrollment has worked, so it does not stay on the disk.
if [ ! -s "$(P /var/ossec/etc/client.keys)" ] && [ -n "${ENROLL_PASS:-}" ]; then
  if put /var/ossec/etc/authd.pass 0640 root:wazuh < <(printf '%s' "$ENROLL_PASS"); then AGENT_RESTART=1; fi
fi

# ---- the ladder (data only) ---------------------------------------------------------------------
if [ "$ROLE" = data ]; then
  put_from_stage /usr/local/sbin/aegis-ladder 0750 root:root ladder/aegis-ladder || true
  # Wazuh calls an active-response program with the alert on standard input and no arguments. This
  # wrapper turns that into `aegis-ladder trip`. The floors are the only rules wired to it.
  put /var/ossec/active-response/bin/aegis-ladder-ar 0750 root:wazuh <<'AR' || true
#!/bin/sh
# Called by Wazuh when one of the two floor rules fires. The alert arrives as JSON on standard
# input and is not needed: the ladder gathers its own evidence.
cat >/dev/null
exec /usr/local/sbin/aegis-ladder trip "a floor rule fired (Wazuh active response)"
AR
  put_from_stage /etc/aegisforge/ladder.conf 0640 root:root ladder.conf || true
fi

# ---- the CrowdSec firewall bouncer --------------------------------------------------------------
if ! dpkg -s crowdsec-firewall-bouncer-iptables >/dev/null 2>&1; then
  curl -fsSL --proto '=https' --tlsv1.2 https://install.crowdsec.net | sh >/dev/null 2>&1 || true
  apt-get update -qq
  apt-get install -y -qq crowdsec-firewall-bouncer-iptables
  say "installed: crowdsec-firewall-bouncer-iptables"
fi
BOUNCER_CONF=/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml
if [ -f "$(P $BOUNCER_CONF)" ] && [ -n "${BOUNCER_KEY:-}" ]; then
  # Replace two keys, and write the file only if that changed it.
  if put "$BOUNCER_CONF" 0600 root:root < <(awk -v api_url="http://$SECURITY_PRIVATE_IP:8080/" -v api_key="$BOUNCER_KEY" '
    /^api_url:/ { print "api_url: " api_url; next }
    /^api_key:/ { print "api_key: " api_key; next }
    { print }' "$(P $BOUNCER_CONF)"); then BOUNCER_RESTART=1; fi
fi

# ---- the web-bans unit (web only) ---------------------------------------------------------------
# The bouncer installs its bans in INPUT, and a website served from a container never passes INPUT:
# its connections are rewritten and go through FORWARD. This unit adds one rule per ban set in
# DOCKER-USER: a NEW connection to 80 or 443 from a banned address is dropped. Nothing else.
if [ "$ROLE" = web ]; then
  put_from_stage /usr/local/sbin/aegis-web-bans 0755 root:root web-bans.sh || true
  if put_from_stage /etc/systemd/system/aegisforge-web-bans.service 0644 root:root systemd/aegisforge-web-bans.service; then UNITS_CHANGED=1; fi
fi

# ---- the security server also registers its neighbors with the engine ---------------------------
if [ "$ROLE" = security ] && docker ps --format '{{.Names}}' 2>/dev/null | grep -qx aegis-crowdsec; then
  existing=$(docker exec aegis-crowdsec cscli bouncers list -o json 2>/dev/null | jq -r '.[].name' 2>/dev/null || true)
  for pair in ${BOUNCER_KEYS:-}; do          # name:key, from the operator's settings
    name=${pair%%:*}; key=${pair#*:}
    if ! printf '%s\n' "$existing" | grep -qx "$name"; then
      docker exec aegis-crowdsec cscli bouncers add "$name" -k "$key" >/dev/null && say "registered bouncer: $name"
    fi
  done
  if [ -n "${AGENT_PASSWORD:-}" ]; then
    machines=$(docker exec aegis-crowdsec cscli machines list -o json 2>/dev/null | jq -r '.[].machineId' 2>/dev/null || true)
    if ! printf '%s\n' "$machines" | grep -qx web-agent; then
      docker exec aegis-crowdsec cscli machines add web-agent --password "$AGENT_PASSWORD" >/dev/null && say "registered machine: web-agent"
    fi
  fi
fi

# ---- start and restart only what changed --------------------------------------------------------
if [ "$UNITS_CHANGED" = 1 ]; then systemctl daemon-reload; fi
if [ "$ROLE" = web ]; then enable_now aegisforge-web-bans.service; fi
enable_now wazuh-agent
enable_now crowdsec-firewall-bouncer
restart_if wazuh-agent "$AGENT_RESTART"
restart_if crowdsec-firewall-bouncer "$BOUNCER_RESTART"
if [ "$BOUNCER_RESTART" = 1 ] && [ "$ROLE" = web ]; then restart_if aegisforge-web-bans.service 1; fi

# Remove the enrollment password once the agent has a key.
if [ -f "$(P /var/ossec/etc/authd.pass)" ]; then
  waited=0
  while [ ! -s "$(P /var/ossec/etc/client.keys)" ] && [ "$waited" -lt "$AEGIS_ENROLL_WAIT" ]; do sleep 1; waited=$((waited + 1)); done
  if [ -s "$(P /var/ossec/etc/client.keys)" ]; then rm -f "$(P /var/ossec/etc/authd.pass)"; say "enrolled: enrollment password removed"; fi
fi

end_deploy
if [ "$CHANGED" = 0 ]; then say "unchanged: the $ROLE server already matches"; fi
