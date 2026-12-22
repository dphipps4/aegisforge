#!/bin/sh
# Connecting out to check a port is not listening on one.
nc -z -w 3 db.example.invalid 5432
