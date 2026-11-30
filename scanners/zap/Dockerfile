# =============================================================================
# OWASP ZAP DAST Scanner Container
# =============================================================================
# 2.15.0 is based on Debian 11, whose packages were removed from the security pool.
FROM zaproxy/zap-stable:20260807@sha256:781a2bdaea47324e7bab583e2263f21d257b0aee61ed51521a5be45f5f5081ef

LABEL maintainer="DevSecOps Team"
LABEL description="OWASP ZAP for dynamic application security testing"

USER root

# Install additional tools
# libbrotli1 is listed explicitly so that apt upgrades it to the version with
# the fix for CVE-2026-111497 (Brotli decoder, 1.0.9-2+deb12u1) - curl only
# pulls it in as a dependency, which is already "satisfied" in the base image.
# Then create the working directory for reports.
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3-pip \
    curl \
    jq \
    libbrotli1 \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /zap/reports && chown zap:zap /zap/reports

# Copy custom scripts
COPY scripts/ /zap/scripts/

USER zap

WORKDIR /zap

# Mount reports as a volume
VOLUME ["/zap/reports"]

# Start ZAP in daemon mode
ENTRYPOINT ["zap.sh"]
CMD ["-daemon", "-host", "0.0.0.0", "-port", "8080"]
