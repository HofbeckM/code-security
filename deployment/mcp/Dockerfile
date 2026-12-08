# =============================================================================
# MCP server (scripts/mcp_server) - dedicated slim image
# =============================================================================
# Deliberately NOT the pipeline image: the MCP server is reachable over the
# network and needs neither the Docker CLI, Node nor root. Privileged actions
# (container status, worker restart, deleting repo data) are handled by the
# arq-worker via the Valkey queue (scripts/worker_control.py).
#
# Contains only: Python runtime + dependencies exactly per uv.lock, git
# (for "git ls-remote" against Azure DevOps and the commit state of the clones)
# and the corporate root CAs (see deployment/certs/README.md).
# =============================================================================

# --- Python environment from uv.lock (uv itself stays in this stage) ---------
FROM python:3.15.2-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e AS python-deps

ARG UV_VERSION=0.13.10
ENV UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_SYSTEM_CERTS=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never

COPY deployment/certs/ /usr/local/share/ca-certificates/
COPY pyproject.toml uv.lock /build/
WORKDIR /build
RUN update-ca-certificates \
    && pip install --no-cache-dir "uv==${UV_VERSION}" \
    && uv sync --frozen --no-dev --extra mcp --no-cache

# --- Runtime image -------------------------------------------------------------
FROM python:3.15.2-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e

COPY deployment/certs/ /usr/local/share/ca-certificates/
RUN update-ca-certificates \
    && for f in /etc/apt/sources.list /etc/apt/sources.list.d/debian.sources; do \
        [ -f "$f" ] && sed -i \
            -e 's|http://deb.debian.org|https://deb.debian.org|g' \
            -e 's|http://security.debian.org|https://security.debian.org|g' \
            "$f"; \
    done; \
    apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 1000 mcp \
    && useradd --system --uid 1000 --gid mcp --no-create-home --home-dir /tmp \
        --shell /usr/sbin/nologin mcp

COPY --from=python-deps /opt/venv /opt/venv

WORKDIR /workspace
COPY scripts/ /workspace/scripts/
COPY utils/ /workspace/utils/

# The runtime UID/GID is set by docker-compose (MCP_UID/MCP_GID = owner of
# config/ and data/ on the host); the user "mcp" is only the default.
# HOME=/tmp: otherwise git writes into a (read-only) home directory.
# No .pyc at runtime: the code is mounted read-only.
ENV PATH=/opt/venv/bin:$PATH \
    VIRTUAL_ENV=/opt/venv \
    HOME=/tmp \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER mcp
EXPOSE 8765
CMD ["python", "-m", "scripts.mcp_server"]
