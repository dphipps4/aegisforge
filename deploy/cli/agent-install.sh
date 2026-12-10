#!/usr/bin/env bash
# aegis agent install: planned. It needs the servers, so today it only says what it will do.
set -euo pipefail
source "$(dirname "$0")/lib.sh"
AEGIS_COMMAND="aegis agent install"
planned "will install the Wazuh agent, the CrowdSec bouncer and, on data, the ladder, on web, data or security; the installer exists as deploy/install/agent.sh ROLE and is not yet wired to your encrypted settings."
