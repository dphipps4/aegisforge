# The data server's Postgres: the official image plus pgBackRest and the SSH client its SFTP
# repository needs. The base is pinned by tag AND digest.
#
# pgBackRest comes from the PGDG repository the official image already configures, because the SFTP
# repository type needs pgBackRest 2.46 or newer and the base operating system's own package is older.
# Check `pgbackrest version` on the first build.
#
# NO SECRETS IN THIS IMAGE. The TLS key and the pgBackRest SFTP key are generated on the host and
# bind-mounted read-only (see deploy/compose/data.yml).
FROM postgres:16@sha256:1a6ab3f5345eb6dbe04a1349529caabdb0ab09293a09590fad07b2246bfa4b54

RUN apt-get update \
 && apt-get install -y --no-install-recommends pgbackrest openssh-client \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /var/spool/pgbackrest /var/log/pgbackrest \
 && chown -R postgres:postgres /var/spool/pgbackrest /var/log/pgbackrest
