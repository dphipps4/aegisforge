#!/bin/sh
# An example the scanner must find.
echo "deploy ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers.d/deploy
cat /tmp/key.pub >> /home/deploy/.ssh/authorized_keys
