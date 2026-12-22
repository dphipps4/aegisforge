#!/bin/sh
# Reading these files is not writing them.
grep -c . /home/deploy/.ssh/authorized_keys
visudo -c -f /etc/sudoers
