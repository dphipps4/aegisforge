# The tuning script: reads the lessons from Postgres, renders the three detectors' files, proves
# them against your real examples, and installs them.
#
# Build context is the repository root (deploy/compose/security.yml sets it), because the script
# lives in tune/ and this file lives in deploy/.
#
# WHAT IS NOT HERE, ON PURPOSE:
#   * The Docker CLI. The container never gets the Docker socket: a socket is root on the host, and
#     a bug in this script would then be a bug with root. Proofs on the server use the running
#     detector containers, reached over SSH on the private network with a key delivered into
#     memory (/run/aegisforge/tune-ssh), which is why an SSH client is installed below.
#   * Any secret. The database login arrives from Vault into /run/aegisforge, read-only.
FROM python:3.12-slim@sha256:78387bc3881b8273120a12ebe6c1ab22b018ccc2c9adf565ae1ac9b536e184ea

RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-client \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10002 --no-create-home --shell /usr/sbin/nologin aegis-tune \
 && mkdir -p /opt/aegisforge/tune /var/lib/aegisforge \
 && chown aegis-tune /var/lib/aegisforge

RUN pip install --no-cache-dir "psycopg[binary]==3.2.*" "PyYAML==6.0.*"

COPY tune/ /opt/aegisforge/tune/
# The tables, the roles and the starter lessons, so a consumer with no checkout can get them:
#   docker compose --profile tune run --rm tune schema | psql -d aegis
COPY db/schema.sql db/roles.sql db/seed_tuning.sql /opt/aegisforge/db/

USER aegis-tune
ENV PYTHONUNBUFFERED=1
ENTRYPOINT ["python3", "/opt/aegisforge/tune/aegis_tune.py"]
