#!/bin/sh
# The Wazuh active response for the two floor rules, inside the agent's container. It asks the host
# for the ladder by leaving one empty file where the host's own watcher looks (ladder-install.sh).
# Wazuh sends a JSON message on standard input; it is read so the pipe closes, and not needed.
cat > /dev/null 2>&1
trigger="${AEGIS_LADDER_TRIGGER_DIR:-/var/lib/aegisforge/ladder-trigger}"
log=/var/ossec/logs/active-responses.log
# In a shell of its own: in some shells a redirection that fails ends the script it is in, and this
# one must always end well (Wazuh runs it on every host that has the agent).
if ( : > "$trigger/trip" ) 2>/dev/null; then
  echo "$(date) aegis-ladder-ar: asked the host for the ladder" >> "$log" 2>/dev/null
else
  # A host without the ladder (every host but the data server) has no such folder to write to.
  echo "$(date) aegis-ladder-ar: no ladder on this host ($trigger is not writable); nothing was asked" >> "$log" 2>/dev/null
fi
exit 0
