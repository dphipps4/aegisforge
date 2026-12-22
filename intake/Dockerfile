# AegisForge alert intake. No build tools: psycopg ships a binary wheel.
FROM python:3.12-slim

RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin aegis-intake \
 && mkdir -p /opt/aegisforge/intake /var/lib/aegisforge \
 && chown aegis-intake /var/lib/aegisforge

COPY requirements.txt /opt/aegisforge/intake/requirements.txt
RUN pip install --no-cache-dir -r /opt/aegisforge/intake/requirements.txt

COPY aegis_intake.py aegis_db.py aegis_normalize.py aegis_scrub.py aegis_hooks.py aegis_watch.py /opt/aegisforge/intake/
COPY channels /opt/aegisforge/intake/channels

USER aegis-intake
# Secrets are mounted read-only at /run/aegisforge; state lives in /var/lib/aegisforge.
ENV AEGIS_INTAKE_BIND=0.0.0.0 PYTHONUNBUFFERED=1
EXPOSE 8480
VOLUME ["/var/lib/aegisforge"]
HEALTHCHECK --interval=30s --timeout=5s CMD ["python3", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8480/healthz', timeout=3)"]
ENTRYPOINT ["python3", "/opt/aegisforge/intake/aegis_intake.py"]
