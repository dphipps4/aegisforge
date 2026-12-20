# CrowdSec, as pinned, plus the script that tests a candidate set of rules and loads the live ones,
# and a start script for both roles (the engine, and an edge agent that has no local API).
FROM crowdsecurity/crowdsec:v1.8.1@sha256:0f2523fa61ef507f15d953045cface490cc880670c62f2755ced17524107f71a
COPY --chmod=0755 deploy/images/aegis-rules.sh /usr/local/bin/aegis-rules
COPY --chmod=0755 deploy/images/crowdsec-start.sh /aegis-start.sh
ENTRYPOINT ["/bin/bash", "/aegis-start.sh"]
