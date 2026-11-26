# =============================================================================
# Gitleaks Secret Scanner Container
# =============================================================================
FROM zricethezav/gitleaks:v8.30.1

LABEL maintainer="DevSecOps Team"
LABEL description="Gitleaks scanner for secret detection"

# Working directory
WORKDIR /scanner

# Copy custom configuration
COPY config/ /scanner/config/

# Deliberately root (like the upstream image): scan.py writes the reports into
# directories under /reports that may have been created by root on the host. The container only gets repos/ (read-only)
# and reports/ mounted and runs without ports and without docker.sock.
USER root

ENTRYPOINT ["gitleaks"]
CMD ["--help"]
