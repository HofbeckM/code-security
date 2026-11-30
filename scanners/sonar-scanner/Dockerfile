# =============================================================================
# Sonar-Scanner-CLI - upstream image with upgraded libbrotli and Node
# =============================================================================
# CVE-2026-111497 (Brotli decoder): even the current sonar-scanner-cli
# contains libbrotli 1.1.0-1.amzn2023.0.1 (fix: .0.2) and Node 22.23.2
# (fix: 22.23.4). Amazon Linux 2023 pins the repos to the image's release
# version, hence --releasever=latest.
# Used by the pipeline scripts via SONAR_SCANNER_IMAGE.
# Can be dropped once the upstream image contains the patched packages.
#
# Corporate CA as in deployment/pipeline/Dockerfile (TLS inspection on dnf
# access to the Amazon Linux CDN). The build context is the repo root.
# =============================================================================
# Fixed version instead of "latest" to keep builds reproducible.
FROM sonarsource/sonar-scanner-cli:12.5.0.4351_8.5.0@sha256:8bb84373f00346f9a579adb7ccb2999f8cd050ab7167fa9ae08a16069de03c84

USER root

COPY deployment/certs/ /etc/pki/ca-trust/source/anchors/
RUN update-ca-trust \
    && dnf upgrade -y --releasever=latest libbrotli nodejs22 \
    && dnf clean all

USER 1000:1000
