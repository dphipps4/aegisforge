# The scanner: semgrep with AegisForge's own rule file, in a container of its own, so none of its
# weight or its packages is in any other image. Build context is the repository root.
#
# It is meant to run sealed, as the compose file runs it: read-only disk, one memory-backed scratch
# folder, every capability dropped, a memory limit, a network with no route out.
#
# The base is pinned by digest and its packages are upgraded to the distribution's current fixes at
# build, because a pinned base ages.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

RUN apt-get update \
    && apt-get -y --no-install-recommends upgrade \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    SEMGREP_SEND_METRICS=off \
    SEMGREP_ENABLE_VERSION_CHECK=0

WORKDIR /opt/aegisforge/scan
COPY scan/requirements.txt ./
# Only from the hash-locked file, wheels only, no dependency resolution at build time.
RUN pip install --no-cache-dir --require-hashes --only-binary :all: --no-deps -r requirements.txt

COPY scan/rules.yml /rules/aegisforge.yml
COPY scan/server.py ./server.py

# Not root, and nothing in the image is writable by it.
RUN useradd --system --uid 10003 --no-create-home --shell /usr/sbin/nologin aegis-scan
USER aegis-scan

EXPOSE 8490
# EXEC FORM, on purpose: the shell form starts a shell in this container every few seconds, and a
# shell starting in a container that should never run one is exactly what Falco is here to notice.
HEALTHCHECK --interval=15s --timeout=5s --start-period=120s --retries=5 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8490/healthz', timeout=4).status == 200 else 1)"]
ENTRYPOINT ["python", "/opt/aegisforge/scan/server.py"]
