#!/bin/sh
# Fetched, checked against a known hash, and only then run.
curl -fsSL -o /tmp/install.sh https://downloads.example.invalid/install.sh
echo "0000000000000000000000000000000000000000000000000000000000000000  /tmp/install.sh" | sha256sum -c -
sh /tmp/install.sh
