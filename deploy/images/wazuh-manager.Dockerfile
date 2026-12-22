# The Wazuh manager, with AegisForge's settings and intake's integration inside the image, so the
# compose application mounts no file from a checkout and can be published and included by version.
# Build from the repository root:  docker build -f deploy/images/wazuh-manager.Dockerfile .
FROM wazuh/wazuh-manager:4.14.8@sha256:6b53d4cc5c013b08157471d11f7a7c2c45f9e8238f3958e3b2f04ec1773ecbd4
COPY deploy/config/wazuh/ossec.conf /wazuh-config-mount/etc/ossec.conf
COPY deploy/config/wazuh/custom-aegis /wazuh-integrations-stage/custom-aegis
COPY intake/wazuh_integration.py /wazuh-integrations-stage/custom-aegis.py
# The prover and loader, run by the image's own supervisor beside the manager's daemons.
COPY --chmod=0755 deploy/images/aegis-rules.sh /usr/local/bin/aegis-rules
COPY --chmod=0755 deploy/images/wazuh-manager-rules-run.sh /etc/services.d/aegis-rules/run
COPY --chmod=0755 deploy/images/wazuh-manager-start.sh /aegis-start.sh
ENTRYPOINT ["/bin/bash", "/aegis-start.sh"]
