# =============================================================================
# OSV Scanner Container
# =============================================================================
# The version must match the osv-scanner service in docker-compose.yml.
# OSV and its Go toolchain are pinned centrally in config/versions.yaml.
FROM golang:1.27.4-alpine3.24@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS builder

# Corporate root CAs in the builder too: without them "go install" fails
# behind a proxy with TLS inspection when downloading from proxy.golang.org.
COPY deployment/certs/ /usr/local/share/ca-certificates/
RUN apk add --no-cache ca-certificates && update-ca-certificates

ARG OSV_SCANNER_VERSION=2.7.1
RUN go install github.com/google/osv-scanner/v2/cmd/osv-scanner@v${OSV_SCANNER_VERSION}

# Final Image
FROM alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc

LABEL maintainer="DevSecOps Team"
LABEL description="Google OSV Scanner v2 for dependency CVE scans"

# apk upgrade fetches the security patches frozen by the base image tag.
# The scanner runs unprivileged: it only reads the read-only mounted
# /scan; scan.py writes the report on the host side from stdout.
RUN apk upgrade --no-cache \
    && apk add --no-cache ca-certificates \
    && addgroup -S osv \
    && adduser -S -G osv -h /scanner osv

# Corporate root CAs (see deployment/certs/README.md). Without them the lookup
# against api.osv.dev behind a proxy with TLS inspection fails with
# "x509: certificate signed by unknown authority" - the scan then produces no
# report at all. No *.crt files = no effect.
COPY deployment/certs/ /usr/local/share/ca-certificates/
RUN update-ca-certificates

# Same path as in the upstream image: scripts/scan.py calls /osv-scanner directly.
COPY --from=builder /go/bin/osv-scanner /osv-scanner

COPY scanners/osv/config/ /scanner/config/

RUN /osv-scanner --version

# The offline vulnerability database (--offline-vulnerabilities) goes below
# XDG_CACHE_HOME. The directory is world-writable so that a named volume mounted
# there is writable for any SCANNER_UID the container is started with.
ENV XDG_CACHE_HOME=/cache
RUN mkdir -p /cache/osv-scanner && chmod 0777 /cache/osv-scanner

WORKDIR /scanner
USER osv

ENTRYPOINT ["/osv-scanner"]
CMD ["--help"]
