# =============================================================================
# Gitleaks Secret Scanner Container
# =============================================================================
FROM zricethezav/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f

LABEL maintainer="DevSecOps Team"
LABEL description="Gitleaks scanner for secret detection"

# Working directory
WORKDIR /scanner

# Copy custom configuration (loaded through GITLEAKS_CONFIG; docker-compose.yml
# points the variable at the mounted copy so edits need no rebuild)
COPY config/ /scanner/config/
ENV GITLEAKS_CONFIG=/scanner/config/gitleaks.toml

# Unprivileged: the container only gets repos/ (read-only) and reports/
# mounted, whose subdirectories the host side creates beforehand. It runs
# without ports and without docker.sock.
USER 1000:1000

ENTRYPOINT ["gitleaks"]
CMD ["--help"]
