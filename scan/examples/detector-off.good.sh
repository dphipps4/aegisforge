#!/bin/sh
# Asking is not stopping.
systemctl status falco
systemctl restart nginx
auditctl -s
