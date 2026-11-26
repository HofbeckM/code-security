# =============================================================================
# Trivy Scanner Container
# =============================================================================
FROM aquasec/trivy:0.72.0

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
# The container stays root: Trivy scans the repos' images via the mounted
# docker.sock (root:docker) and creates report directories.
USER root
RUN sed -i 's|https://|http://|g' /etc/apk/repositories \
    && apk upgrade --no-cache brotli-libs \
    && sed -i 's|http://|https://|g' /etc/apk/repositories

# Working directory
WORKDIR /scanner

# Copy configuration
COPY config/ /scanner/config/

# Default entrypoint for interactive use
ENTRYPOINT ["trivy"]
CMD ["--help"]
