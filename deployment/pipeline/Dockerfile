# =============================================================================
# Pipeline Runner Container
# =============================================================================

# Only provides the statically linked Docker client. The container controls the
# scanners in broker mode via the HOST daemon. Only the broker receives its
# socket; the worker uses private RPC. No dockerd, containerd or runc is needed.
# CVE reports for this tag only affect the build stage: only this one binary
# ends up in the final image, no package of this base image.
FROM docker:29.10.2-cli@sha256:cc8dfc3346c62e18fef4a763004e6a4a09edbe23c2796b5a531bc416fea27439 AS docker-cli

# Python environment exactly per uv.lock (pyproject.toml is the source of
# truth). uv is only needed in this stage; only the finished venv ends up in
# the final image. Extra "scanners": pip-check-reqs and vulture for the
# unused_deps scan.
FROM python:3.15.3-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d AS python-deps

ARG UV_VERSION=0.13.15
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
    && uv sync --frozen --no-dev --extra scanners --no-cache

FROM python:3.15.3-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d

LABEL maintainer="DevSecOps Team"
LABEL description="Pipeline orchestrator for security scans"

# Install corporate root CAs (see deployment/certs/README.md).
# Behind proxies with TLS inspection apt otherwise fails with
# "Redirection from https to 'http://...' is forbidden": the proxy redirects
# http requests to its https gateway, and apt refuses the way back to
# http. With the CA in the trust store the sources can use https directly,
# which avoids the redirect. If the directory contains no certificates
# (server without inspection), the CA steps have no effect.
#
# "apt-get upgrade" fetches the security patches frozen by the base image
# tag - without it the image carries the CVEs of its build date
# (same approach as in scanners/dependency-check/Dockerfile).
#
# The Docker client deliberately does NOT come from apt: Debian's "docker.io"
# only lists it as Recommends, so with --no-install-recommends /usr/bin/docker
# of all things is missing - and "docker-cli" would pull in perl & co. Instead
# the official, version-pinned binary is copied from the "docker-cli" stage
# below. For the same reason Node does not come from apt (Debian's "npm" pulls
# in ~200 node-* packages) but further below as the official tarball.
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
    && apt-get install -y --no-install-recommends \
        curl \
        git \
        jq \
        libatomic1 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker

# Node for the Node part of the unused_deps scan. The official tarball is
# verified against the pinned SHA256 - version and checksum come from
# https://nodejs.org/dist/v${NODE_VERSION}/SHASUMS256.txt and must be replaced
# together when upgrading. Deliberately .tar.gz instead of the smaller
# .tar.xz: that would additionally require xz-utils from apt.
# depcheck is installed permanently instead of loaded via "npx --yes" at
# runtime: this keeps the scan version-stable and lets it run without network
# access. npm ships its own trust store, so NODE_EXTRA_CA_CERTS adds the
# corporate CAs installed above.
ARG NODE_VERSION=26.14.0
ARG NODE_SHA256=a7fa9204c3f21869de0e3e6658ad8fbd119ade99de373d5791c3b72a7f34341c
ENV NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt
COPY deployment/pipeline/node/ /opt/depcheck-runtime/
RUN TARBALL="node-v${NODE_VERSION}-linux-x64.tar.gz" \
    && curl -fsSLo "/tmp/${TARBALL}" \
        "https://nodejs.org/dist/v${NODE_VERSION}/${TARBALL}" \
    && echo "${NODE_SHA256}  /tmp/${TARBALL}" | sha256sum -c - \
    && tar -xzf "/tmp/${TARBALL}" -C /usr/local --strip-components=1 \
        --no-same-owner --exclude=CHANGELOG.md --exclude=README.md \
    && rm "/tmp/${TARBALL}" \
    && npm ci --prefix /opt/depcheck-runtime --omit=dev --ignore-scripts --no-audit --no-fund \
    && chmod 0555 /opt/depcheck-runtime/cli.js \
    && ln -s /opt/depcheck-runtime/cli.js /usr/local/bin/depcheck \
    && npm cache clean --force \
    # Package installation belongs to the build stage. Keep Node and depcheck,
    # but omit npm's unused dependency tree from the running worker/broker.
    && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
    && rm -f /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack

# Working directory
WORKDIR /workspace

# Python dependencies from the "python-deps" stage (uv.lock).
COPY --from=python-deps /opt/venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH \
    VIRTUAL_ENV=/opt/venv

# Copy scripts
COPY scripts/ /workspace/scripts/
COPY utils/ /workspace/utils/

# Worker and broker run unprivileged; only the broker gets the socket group.
RUN groupadd --gid 1000 worker \
    && useradd --uid 1000 --gid 1000 --create-home worker \
    && mkdir -p /run/docker-broker /var/lib/docker-broker /var/lib/docker-broker-images \
    && chown worker:worker /run/docker-broker /var/lib/docker-broker /var/lib/docker-broker-images \
    && chmod 1777 /run/docker-broker /var/lib/docker-broker /var/lib/docker-broker-images
USER worker

# Deliberately no ENTRYPOINT: the image runs the arq-worker and ad hoc commands
# (e.g. "docker compose run arq-worker python scripts/scan.py ..."), each with
# its own complete "command" line. An ENTRYPOINT ["python"] would be
# prepended to them and turn e.g. "arq ..." into "python arq ...".
CMD ["python", "--version"]
