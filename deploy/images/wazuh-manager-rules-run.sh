#!/bin/sh
# The supervisor's service: prove candidate rules, and load the live ones when they change.
exec /usr/local/bin/aegis-rules wazuh prove load
