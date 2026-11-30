# =============================================================================
# Trivy Scanner Container
# =============================================================================
FROM aquasec/trivy:0.72.0@sha256:cffe3f5161a47a6823fbd23d985795b3ed72a4c806da4c4df16266c02accdd6f

LABEL maintainer="DevSecOps Team"
LABEL description="Trivy scanner for container and IaC security scans"

# CVE-2026-111497 (Brotli decoder): the vendor image contains brotli-libs
# 1.2.0-r1, the fix is available in Alpine as 1.2.1-r0. Only this one package
# is upgraded, the rest of the vendor state stays unchanged.
# http:// instead of https:// in the repo entry because TLS interception in the
# corporate network replaces the Alpine CDN certificate; apk verifies every
# package against the signatures in /etc/apk/keys, regardless of transport
# (for details see scanners/dependency-check/Dockerfile). Afterwards https is
# restored.
#
# The container runs unprivileged. The reports go into directories that the
# host side creates beforehand (world-writable), the repos are mounted
# read-only. Image scans reach the Docker daemon through the mounted socket
# (docker-compose.yml adds the socket's group via group_add, see
# docs/hardening.md for the risk of that mount).
USER root
RUN sed -i 's|https://|http://|g' /etc/apk/repositories \
    && apk upgrade --no-cache brotli-libs \
    && sed -i 's|http://|https://|g' /etc/apk/repositories

# Working directory, cache and registry credentials. The cache directory is
# world-writable so that a named volume mounted there is writable for any
# SCANNER_UID the container is started with.
ENV TRIVY_CACHE_DIR=/cache/trivy \
    DOCKER_CONFIG=/scanner/.docker \
    TRIVY_SKIP_VERSION_CHECK=true \
    TRIVY_DISABLE_TELEMETRY=true \
    TRIVY_CONFIG=/scanner/config/trivy.yaml
RUN mkdir -p /cache/trivy /scanner/config \
    && chmod 0777 /cache/trivy
WORKDIR /scanner

# Copy configuration (loaded through TRIVY_CONFIG)
COPY config/ /scanner/config/

USER 1000:1000

# Default entrypoint for interactive use
ENTRYPOINT ["trivy"]
CMD ["--help"]
