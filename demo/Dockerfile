# The demonstration product. Python standard library plus psycopg; no framework. Non-root, with a
# read-only root file system (see deploy/compose/web.yml).
FROM python:3.12-slim@sha256:78387bc3881b8273120a12ebe6c1ab22b018ccc2c9adf565ae1ac9b536e184ea

RUN useradd --system --uid 10003 --no-create-home --shell /usr/sbin/nologin aegis-demo \
 && pip install --no-cache-dir "psycopg[binary]==3.2.*"

COPY app.py /opt/aegisforge/demo/app.py

USER aegis-demo
ENV PYTHONUNBUFFERED=1 PORT=8080
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s CMD ["python3", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8080/healthz', timeout=3)"]
ENTRYPOINT ["python3", "/opt/aegisforge/demo/app.py"]
