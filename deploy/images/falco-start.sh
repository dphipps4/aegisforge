#!/bin/sh
# Start the prover beside Falco, then Falco itself with whatever arguments it was given.
# Falco loads its live rules by itself (it watches the folder), so the prover only proves.
/usr/local/bin/aegis-rules falco prove &
exec "$@"
