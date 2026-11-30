# =============================================================================
# Pipeline Runner Container
# =============================================================================

# Only provides the statically linked Docker client. The container controls the
# scanners via the mounted socket of the HOST daemon and therefore needs
# only the client - no dockerd, containerd or runc.
# CVE reports for this tag only affect the build stage: only this one binary
# ends up in the final image, no package of this base image.
FROM docker:29-cli@sha256:4e60c31615e83523afbb59773b25d055c0da9edcd5f80a4c6a6eebad49de1a25 AS docker-cli

# Python environment exactly per uv.lock (pyproject.toml is the source of
# truth). uv is only needed in this stage; only the finished venv ends up in
# the final image. Extra "scanners": pip-check-reqs and vulture for the
# unused_deps scan.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS python-deps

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
    && uv sync --frozen --no-dev --extra scanners --no-cache

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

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
ARG NODE_VERSION=22.23.4
ARG NODE_SHA256=b8492284c76a54baf58d61668dd0e41ee0fc98adabf9503d30f05d08f55b4406
ENV NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt
RUN TARBALL="node-v${NODE_VERSION}-linux-x64.tar.gz" \
    && curl -fsSLo "/tmp/${TARBALL}" \
        "https://nodejs.org/dist/v${NODE_VERSION}/${TARBALL}" \
    && echo "${NODE_SHA256}  /tmp/${TARBALL}" | sha256sum -c - \
    && tar -xzf "/tmp/${TARBALL}" -C /usr/local --strip-components=1 \
        --no-same-owner --exclude=CHANGELOG.md --exclude=README.md \
    && rm "/tmp/${TARBALL}" \
    && npm install -g depcheck@1.4.7 \
    && npm cache clean --force

# Working directory
WORKDIR /workspace

# Python dependencies from the "python-deps" stage (uv.lock).
COPY --from=python-deps /opt/venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH \
    VIRTUAL_ENV=/opt/venv

# Copy scripts
COPY scripts/ /workspace/scripts/
COPY utils/ /workspace/utils/

# Deliberately no ENTRYPOINT: the image runs the arq-worker and ad hoc commands
# (e.g. "docker compose run arq-worker python scripts/scan.py ..."), each with
# its own complete "command" line. An ENTRYPOINT ["python"] would be
# prepended to them and turn e.g. "arq ..." into "python arq ...".
CMD ["python", "--version"]
