# Image for the hosted (streamable-HTTP) transport only. The local stdio workflow
# runs straight from the venv and never touches this file.
FROM python:3.12-slim AS base

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# tzdata so the TZ environment variable actually resolves. Several tools default to
# "today", and a container left on UTC answers for the wrong day for anyone west of
# Greenwich once it passes 5pm local — precisely when you would ask about today's
# sleep. The slim base does not ship the zoneinfo database.
RUN apt-get update \
    && apt-get install -y --no-install-recommends tzdata \
    && rm -rf /var/lib/apt/lists/*

# Dependencies from the lockfile, in their own layer: the lock changes far less often
# than src/, so this stays cached across ordinary code edits.
#
# --require-hashes makes every package hash-verified, and turns an unpinned or drifted
# dependency into a build failure rather than a silent substitution. Regenerate with:
#   python -m piptools compile --generate-hashes --strip-extras -o requirements.lock pyproject.toml
COPY requirements.lock ./
RUN pip install --no-cache-dir --require-hashes -r requirements.lock

# README.md is required because pyproject points `readme` at it.
COPY pyproject.toml README.md ./
COPY src ./src
# --no-deps is load-bearing: without it pip re-resolves the dependency tree from
# pyproject's ranges and the lockfile above becomes decorative.
RUN pip install --no-cache-dir --no-deps .

# The Garmin OAuth token lives here. In Azure this path is an Azure Files mount, so
# the refreshed token survives the container scaling to zero; locally it is just a
# directory in the image. Created before the USER switch so the app user owns it.
ENV GARMINTOKENS=/data/garmin
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin app \
    && mkdir -p /data/garmin \
    && chown -R app:app /data

USER app

ENV GARMIN_COACH_TRANSPORT=http \
    GARMIN_COACH_HOST=0.0.0.0 \
    GARMIN_COACH_PORT=8080

EXPOSE 8080

# python rather than curl: the slim base has no curl, and adding one for a healthcheck
# is a package we would then have to keep patched.
# The health endpoint sits behind the shared secret like everything else, so the probe
# authenticates with the bearer form — keeping the secret out of the request path.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os,urllib.request,sys; r=urllib.request.Request('http://127.0.0.1:8080/healthz', headers={'Authorization': 'Bearer ' + os.environ['GARMIN_COACH_SECRET']}); sys.exit(0 if urllib.request.urlopen(r, timeout=4).status == 200 else 1)"

CMD ["garmin-coach-mcp"]
