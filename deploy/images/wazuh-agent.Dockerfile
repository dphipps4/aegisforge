# The Wazuh agent as a container: no package to install on the host. It watches the host's folders
# through read-only mounts and forwards Falco's alerts. MEASURED on Docker Desktop, 2026-12-19: a
# file written on the host into a read-only mount raised its alert within a second.
# Build from the repository root:  docker build -f deploy/images/wazuh-agent.Dockerfile .
FROM wazuh/wazuh-agent:4.14.8@sha256:7b87b6142c52320f0b6db5373e38c3f6f3024169fbedc08e64e5f9444a61520b
COPY deploy/config/wazuh/agent.ossec.conf /wazuh-config-mount/etc/ossec.conf
COPY --chmod=0755 deploy/images/wazuh-agent-start.sh /aegis-start.sh
# The response ladder, for the data server: the program itself, what places it on the host (the
# ladder profile runs it once), and the active response that asks the host for it.
COPY --chmod=0750 ladder/aegis-ladder /opt/aegisforge/ladder/aegis-ladder
COPY --chmod=0755 deploy/images/ladder-install.sh /usr/local/bin/ladder-install
COPY --chmod=0750 --chown=root:wazuh deploy/images/aegis-ladder-ar.sh /var/ossec/active-response/bin/aegis-ladder-ar
ENTRYPOINT ["/bin/bash", "/aegis-start.sh"]
