# =============================================================================
# OWASP ZAP DAST Scanner Container
# =============================================================================
# 2.15.0 is based on Debian 11, whose packages were removed from the security pool.
FROM zaproxy/zap-stable:20261129@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c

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
    && mkdir -p /zap/reports /zap/home && chown zap:zap /zap/reports \
    && chmod 0777 /zap/home

# Copy custom scripts
COPY scripts/ /zap/scripts/

# ZAP keeps its home (settings, root CA, session) in /zap/home, which is
# writable for any UID (docker-compose.yml runs ZAP as SCANNER_UID:SCANNER_GID,
# and passes -dir /zap/home). HOME points there so that the Selenium cache and
# the Java preferences of an arbitrary UID have a writable place too.
ENV HOME=/zap/home

USER zap

WORKDIR /zap

# Mount reports as a volume
VOLUME ["/zap/reports"]

# Start ZAP in daemon mode
ENTRYPOINT ["zap.sh"]
CMD ["-daemon", "-host", "0.0.0.0", "-port", "8080"]
