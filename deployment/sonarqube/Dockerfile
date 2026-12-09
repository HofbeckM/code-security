# =============================================================================
# SonarQube - upstream image with upgraded libbrotli1
# =============================================================================
# CVE-2026-111497 (Brotli decoder): the image sonarqube:26.7.0.124771-community
# contains libbrotli1 1.1.0-2build2, Ubuntu 24.04 ships the fix as
# 1.1.0-2ubuntu0.1. The tag is not rebuilt, and switching to a newer
# SonarQube version would mean a DB upgrade - hence only this package.
# Can be dropped once we switch to a SonarQube version with a patched base.
#
# Corporate CA and https sources as in deployment/pipeline/Dockerfile: without
# both, apt fails behind a proxy with TLS inspection.
# The build context is the repo root (see docker-compose.yml).
# =============================================================================
FROM sonarqube:26.12.0.136340-community@sha256:94ee8e7807f7eabc591eb00000a71d6d4e13327e631a3af0cd9b8abe2d3d6be6

USER root

COPY deployment/certs/ /usr/local/share/ca-certificates/
RUN update-ca-certificates \
    && sed -i \
        -e 's|http://archive.ubuntu.com|https://archive.ubuntu.com|g' \
        -e 's|http://security.ubuntu.com|https://security.ubuntu.com|g' \
        /etc/apt/sources.list.d/ubuntu.sources \
    && apt-get update \
    && apt-get install -y --no-install-recommends --only-upgrade libbrotli1 \
    && rm -rf /var/lib/apt/lists/*

USER sonarqube
