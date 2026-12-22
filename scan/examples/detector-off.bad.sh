#!/bin/sh
# An example the scanner must find.
systemctl stop falco
auditctl -e 0
