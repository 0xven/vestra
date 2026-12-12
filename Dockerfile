# syntax=docker/dockerfile:1
#
# Vestra production image.
#
#   docker build -t vestra:dev .
#
# Stage 1 builds the React SPA with the Node major pinned in frontend/.nvmrc.
# Stage 2 is the runtime: Python 3.13, one pip dependency (psycopg), the
# source tree, the control catalogs, and the built SPA. The project itself is
# never pip-installed: the code resolves catalogs/ and data/ relative to the
# working directory and to the repository root, so everything lives in /app.
#
# No secrets and no config.yaml are baked in. All configuration arrives through
# NULLEXPERT_* environment variables at run time (see deploy/.env.example).

ARG NODE_VERSION=24
ARG PYTHON_VERSION=3.13

# ---- Stage 1: frontend build -------------------------------------------------
FROM node:${NODE_VERSION}-slim AS frontend
WORKDIR /build/frontend

# Dependencies first so this layer is reused until the lockfile changes.
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY frontend/ ./
RUN npm run build

# ---- Stage 2: runtime --------------------------------------------------------
FROM python:${PYTHON_VERSION}-slim AS runtime

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    NULLEXPERT_FILES_DIR=/app/data/files

RUN pip install --no-cache-dir "psycopg[binary]==3.3.5"

# Fixed UID/GID so a bind-mounted directory can be chowned on the host.
RUN groupadd --system --gid 10001 nullexpert \
 && useradd --system --uid 10001 --gid 10001 --no-create-home \
        --home-dir /nonexistent --shell /usr/sbin/nologin nullexpert

WORKDIR /app

# Application code is owned by root and read-only to the runtime user. The only
# writable path is /app/data/files (the evidence file store).
COPY src/ ./src/
COPY catalogs/ ./catalogs/
COPY config/config.example.yaml ./config/config.example.yaml
COPY --from=frontend /build/frontend/dist ./frontend/dist
COPY --chmod=0555 deploy/entrypoint.sh deploy/scheduler.sh ./deploy/

RUN install -d -o nullexpert -g nullexpert -m 0750 /app/data /app/data/files

USER nullexpert
EXPOSE 8080

# No curl in the slim image, so the probe is Python. It must be a 200 from
# /api/health, which also proves the database is reachable.
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD ["python", "-c", "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/api/health', timeout=4).status == 200 else 1)"]

# Declared last on purpose: a changed build argument invalidates the cache from
# its first use onward, and these only feed labels.
ARG VERSION=dev
ARG VCS_REF=unknown
ARG VCS_URL=https://github.com/0xven/vestra
LABEL org.opencontainers.image.title="Vestra" \
      org.opencontainers.image.description="Open-source proof-gated continuous compliance, risk, and customer trust platform" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="${VCS_URL}" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${VCS_REF}"

ENTRYPOINT ["/app/deploy/entrypoint.sh"]
CMD ["serve"]
