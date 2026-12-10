#!/usr/bin/env bash
# aegis up: planned. It needs the servers, so today it only says what it will do.
set -euo pipefail
source "$(dirname "$0")/lib.sh"
AEGIS_COMMAND="aegis up"
planned "will create the servers with Terraform (infra/hetzner), install the agents, start each server's compose file and install the release puller; every part exists in this repository (infra/, deploy/compose, deploy/install) but none has been applied."
