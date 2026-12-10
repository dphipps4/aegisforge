#!/usr/bin/env bash
# aegis render [--settings FILE] [--out DIR]: write the compose env files and ladder.conf from the
# non-secret settings file. The work is done by render.py, which needs only Python 3.
set -euo pipefail
exec python3 "$(dirname "$0")/render.py" "$@"
