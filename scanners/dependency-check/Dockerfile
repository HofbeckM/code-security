# =============================================================================
# OWASP Dependency-Check Scanner Container
# =============================================================================
# SCA scanner based on the NVD (CVE database). Complements the OSV scanner:
# OSV uses the OSV.dev database (ecosystem-native), Dependency-Check matches
# artifacts against the NVD via CPE/package URL and thus also finds e.g.
# vendored binaries/JARs that are not listed in any lockfile.
# =============================================================================
FROM owasp/dependency-check:13.0.0@sha256:0e8f69ad5b00d62000937f4e57189812343f6903d9c83ee712012d51542a020a

LABEL maintainer="DevSecOps Team"
LABEL description="OWASP Dependency-Check scanner for SCA/CVE scans"

# The base image runs as UID 1000 (dependencycheck) - apk/COPY/chmod
# temporarily need root.
USER root

# Security updates of the Alpine base. The vendor image freezes the package
# state of its build date and thus carries known CVEs (e.g. in
# libcrypto3/libssl3, libcurl, libexpat, sqlite-libs).
#
# The https:// -> http:// rewrite is necessary because TLS interception in the
# corporate network replaces the Alpine CDN certificate and apk does not know
# it. Integrity is preserved: apk verifies every package against the RSA
# signatures in /etc/apk/keys, regardless of transport. Afterwards https is
# restored so that the final image does not ship an insecure repo configuration.
#
# Remaining CVEs after the upgrade are in the toolchains bundled by the vendor
# (npm, gem, golang, nuget) that Dependency-Check needs for its language
# analyzers. They cannot be updated safely from here (npm/gem do not verify
# package signatures, updating through the TLS interception would mean
# disabling strict-ssl) - open until the next vendor release.
#
# CVE-2026-111497 (Brotli decoder in the .NET runtime): the vendor image ships
# a .NET runtime 8.0.29 (fix: 8.0.33, not yet available in Alpine). It is
# unused because run-scan.sh starts Dependency-Check with --disableAssembly -
# hence it is removed instead of updated.
RUN sed -i 's|https://|http://|g' /etc/apk/repositories \
    && apk upgrade --no-cache \
    && sed -i 's|http://|https://|g' /etc/apk/repositories \
    && rm -rf /usr/share/dotnet /usr/bin/dotnet

# Corporate root CAs (see deployment/certs/README.md). Without them the NVD
# download behind a proxy with TLS inspection fails with
# "Unable to download & parse the data feed .meta file" and the scan aborts
# without a report. Dependency-Check is a Java application and uses the
# JVM trust store, not /etc/ssl/certs - hence the additional keytool import.
# The Node analyzers (npm audit), in turn, use the system trust store.
# keytool lives under /opt/jdk in the vendor image and is not in PATH.
COPY deployment/certs/ /usr/local/share/ca-certificates/
RUN update-ca-certificates \
    && for crt in /usr/local/share/ca-certificates/*.crt; do \
        [ -f "$crt" ] || continue; \
        /opt/jdk/bin/keytool -importcert -noprompt -trustcacerts \
            -keystore /opt/jdk/lib/security/cacerts -storepass changeit \
            -alias "corp-$(basename "$crt" .crt)" -file "$crt"; \
    done

# Suppression rules (false positives) - passed automatically by run-scan.sh
# via --suppression if present.
COPY scanners/dependency-check/config/ /config/

# Scan wrapper (called by scripts/scan.py via "docker exec")
COPY scanners/dependency-check/scripts/run-scan.sh /scanner/run-scan.sh

# Strip CRLF: without .gitattributes a Windows checkout may deliver the file
# with CRLF, which makes the shell fail with "/bin/sh^M: not found".
RUN sed -i 's/\r$//' /scanner/run-scan.sh && chmod 0755 /scanner/run-scan.sh

# The NVD cache is world-writable so that a named volume mounted there is
# writable for any SCANNER_UID the container is started with (docker-compose.yml
# runs it as SCANNER_UID:SCANNER_GID like the other scanners).
RUN chmod 0777 /usr/share/dependency-check/data

USER dependencycheck
WORKDIR /scanner

ENTRYPOINT ["/usr/share/dependency-check/bin/dependency-check.sh"]
CMD ["--help"]
