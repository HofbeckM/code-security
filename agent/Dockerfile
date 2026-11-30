# =============================================================================
# CI agent image ("image A")
# =============================================================================
# Self-hosted Azure Pipelines agent with the scanners and SDKs a pipeline run
# needs. The scanners run as local programs (SCAN_EXECUTOR=native): the
# container has no Docker socket, is not privileged and does not run as root.
#
# Every downloaded binary is pinned by version and SHA256 and verified while
# the image is built (agent/fetch-verified.sh); the base image is pinned by
# digest. Packages from the Ubuntu archive (git, Python, ...) are verified by
# apt against the archive signatures; their versions come from the pinned
# base image's archive state and are not pinned individually.
#
# Build (context = repository root):
#   docker build -f agent/Dockerfile -t codeanalytics/ci-agent:latest .
# Updating: raise the VERSION and take the new SHA256 from the vendor's release
# page; the build fails on a mismatch.
# =============================================================================

FROM ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b AS base

# -----------------------------------------------------------------------------
# Stage "tools": download, verify and unpack everything below /opt
# -----------------------------------------------------------------------------
FROM base AS tools

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl unzip xz-utils \
    && rm -rf /var/lib/apt/lists/*
COPY agent/fetch-verified.sh /usr/local/bin/fetch-verified
WORKDIR /tmp/dl

# Azure Pipelines agent (checksum from the release page of the agent)
ARG AZP_AGENT_VERSION=5.282.0
ARG AZP_AGENT_SHA256=d7a8f9cc0241dbd2d1b26b7ee225ca518fd07e62176aa04668ef1a90a9e41188
RUN fetch-verified \
        "https://download.agent.dev.azure.com/agent/${AZP_AGENT_VERSION}/vsts-agent-linux-x64-${AZP_AGENT_VERSION}.tar.gz" \
        "${AZP_AGENT_SHA256}" agent.tar.gz \
    && mkdir /opt/azp-agent && tar -xzf agent.tar.gz -C /opt/azp-agent \
    && rm agent.tar.gz

# Trivy
ARG TRIVY_VERSION=0.72.0
ARG TRIVY_SHA256=bbb64b9695866ce4a7a8f5c9592002c5961cab378577fa3f8a040df362b9b2ea
RUN fetch-verified \
        "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" \
        "${TRIVY_SHA256}" trivy.tar.gz \
    && mkdir -p /opt/bin && tar -xzf trivy.tar.gz -C /opt/bin trivy \
    && rm trivy.tar.gz

# Gitleaks
ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
RUN fetch-verified \
        "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
        "${GITLEAKS_SHA256}" gitleaks.tar.gz \
    && tar -xzf gitleaks.tar.gz -C /opt/bin gitleaks \
    && rm gitleaks.tar.gz

# OSV-Scanner
ARG OSV_SCANNER_VERSION=2.4.0
ARG OSV_SCANNER_SHA256=15314940c10d26af9c6649f150b8a47c1262e8fc7e17b1d1029b0e479e8ed8a0
RUN fetch-verified \
        "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_amd64" \
        "${OSV_SCANNER_SHA256}" /opt/bin/osv-scanner \
    && chmod 0755 /opt/bin/osv-scanner

# OWASP Dependency-Check
ARG DEPENDENCY_CHECK_VERSION=13.0.0
ARG DEPENDENCY_CHECK_SHA256=44d920d1ec03e948df862a253f0912782a31b9beee8a7c8895b9cb95760176ed
RUN fetch-verified \
        "https://github.com/dependency-check/DependencyCheck/releases/download/v${DEPENDENCY_CHECK_VERSION}/dependency-check-${DEPENDENCY_CHECK_VERSION}-release.zip" \
        "${DEPENDENCY_CHECK_SHA256}" dc.zip \
    && unzip -q dc.zip -d /opt && rm dc.zip \
    && ln -s /cache/dependency-check /opt/dependency-check/data

# sonar-scanner (command line)
ARG SONAR_SCANNER_VERSION=8.5.0.16571
ARG SONAR_SCANNER_SHA256=62a200079f5ed38682e59ce5fb507f75b7a3c8dd672cfaf647be15a2406422cd
RUN fetch-verified \
        "https://binaries.sonarsource.com/Distribution/sonar-scanner-cli/sonar-scanner-cli-${SONAR_SCANNER_VERSION}-linux-x64.zip" \
        "${SONAR_SCANNER_SHA256}" sonar.zip \
    && unzip -q sonar.zip -d /opt && rm sonar.zip \
    && mv "/opt/sonar-scanner-${SONAR_SCANNER_VERSION}-linux-x64" /opt/sonar-scanner

# SonarScanner for .NET (dotnet-sonarscanner)
ARG DOTNET_SONARSCANNER_VERSION=12.1.0.12898
ARG DOTNET_SONARSCANNER_SHA256=b056522e359014df7929fdc77651a55ec15daa0f4f18982bf290995a297bd6cc
RUN fetch-verified \
        "https://github.com/SonarSource/sonar-scanner-msbuild/releases/download/${DOTNET_SONARSCANNER_VERSION}/sonar-scanner-${DOTNET_SONARSCANNER_VERSION}-net.zip" \
        "${DOTNET_SONARSCANNER_SHA256}" dotnet-sonarscanner.zip \
    && mkdir /opt/dotnet-sonarscanner \
    && unzip -q dotnet-sonarscanner.zip -d /opt/dotnet-sonarscanner \
    && rm dotnet-sonarscanner.zip

# .NET SDK, 10 LTS (supported until 2028-11). It builds projects that target
# net9.0 or older as well, so projects need not move to the new target version.
# Microsoft publishes SHA512 checksums only; the value below is the "hash" of
# dotnet-sdk-linux-x64.tar.gz in the official release metadata
# (https://builds.dotnet.microsoft.com/dotnet/release-metadata/10.0/releases.json,
# release 10.0.15, SDK 10.0.404). fetch-verified accepts SHA256 or SHA512.
ARG DOTNET_SDK_VERSION=10.0.404
ARG DOTNET_SDK_SHA512=577d0eb17fec33d029104c5c63a1ab0accc3e28776274abef2218dbac5af18d2109b5406d26b31d76f5c245215e3ba0926a94c20246c672c41847c9e1eb1dc50
RUN fetch-verified \
        "https://builds.dotnet.microsoft.com/dotnet/Sdk/${DOTNET_SDK_VERSION}/dotnet-sdk-${DOTNET_SDK_VERSION}-linux-x64.tar.gz" \
        "${DOTNET_SDK_SHA512}" dotnet.tar.gz \
    && mkdir /opt/dotnet && tar -xzf dotnet.tar.gz -C /opt/dotnet \
    && rm dotnet.tar.gz

# JDK 21 (Eclipse Temurin)
ARG JDK_VERSION=21.0.13.1_2
ARG JDK_RELEASE=jdk-21.0.13.1%2B2
ARG JDK_SHA256=bb8a93f9ae6e7a693b2b721e85dbeff26ae1a77447985a8d7afcdd9c7cf6222e
RUN fetch-verified \
        "https://github.com/adoptium/temurin21-binaries/releases/download/${JDK_RELEASE}/OpenJDK21U-jdk_x64_linux_hotspot_${JDK_VERSION}.tar.gz" \
        "${JDK_SHA256}" jdk.tar.gz \
    && mkdir /opt/jdk && tar -xzf jdk.tar.gz -C /opt/jdk --strip-components=1 \
    && rm jdk.tar.gz

# Node.js LTS
ARG NODE_VERSION=24.22.3
ARG NODE_SHA256=4f2b175a6d53a5c617a80dba2676238a0688cef28c6da4eba35c7d844e66fcfb
RUN fetch-verified \
        "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.xz" \
        "${NODE_SHA256}" node.tar.xz \
    && mkdir /opt/node && tar -xJf node.tar.xz -C /opt/node --strip-components=1 \
    && rm node.tar.xz

# -----------------------------------------------------------------------------
# Stage "final"
# -----------------------------------------------------------------------------
FROM base AS final

LABEL maintainer="DevSecOps Team"
LABEL description="CI agent: Azure Pipelines agent with native scanners and SDKs"

# Runtime libraries of the agent (.NET) plus the tools pipeline steps expect.
# Python 3.12 is the interpreter of Ubuntu 24.04.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates curl git jq unzip xz-utils zip \
        libicu74 libkrb5-3 libssl3t64 zlib1g \
        python3.12 python3.12-venv \
    && rm -rf /var/lib/apt/lists/*

# The base image ships a user with UID 1000; the agent user replaces it. The
# directories below are writable for any UID (compose runs the container with
# AGENT_UID:AGENT_GID so that the cache directory on the host fits).
RUN userdel --remove ubuntu \
    && groupadd --gid 1000 agent \
    && useradd --uid 1000 --gid 1000 --home-dir /home/agent --create-home --shell /bin/bash agent \
    && mkdir -p /cache /work /opt/testcenter/reports /opt/testcenter/repos \
    && chmod 0777 /home/agent /cache /work /opt/testcenter/reports /opt/testcenter/repos

COPY --from=tools /opt/ /opt/
# /opt/azp-agent is only a template (root-owned, not writable for the job
# user): agent/start.sh copies it to /run/azp-agent at every start, and the
# agent registers and runs from that copy (a tmpfs in docker-compose.yml).
# A job that replaces agent programs therefore changes nothing that survives.
RUN chown -R root:root /opt/azp-agent \
    && chmod -R go-w /opt/azp-agent \
    && mkdir /run/azp-agent \
    && chown 1000:1000 /run/azp-agent \
    && chmod 0700 /run/azp-agent \
    && ln -s /opt/dependency-check/bin/dependency-check.sh /opt/bin/dependency-check \
    && ln -s /opt/sonar-scanner/bin/sonar-scanner /opt/bin/sonar-scanner \
    && printf '#!/bin/sh\nexec dotnet /opt/dotnet-sonarscanner/SonarScanner.MSBuild.dll "$@"\n' \
        > /opt/bin/dotnet-sonarscanner \
    && chmod 0755 /opt/bin/dotnet-sonarscanner

# The testcenter itself (scan.py and its central scanner configuration) and its
# Python dependencies from the hash-locked list (generated from uv.lock).
COPY agent/requirements.lock /tmp/requirements.lock
RUN python3.12 -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir --require-hashes -r /tmp/requirements.lock \
    && rm /tmp/requirements.lock
COPY scripts/ /opt/testcenter/scripts/
COPY utils/ /opt/testcenter/utils/
COPY config/ /opt/testcenter/config/
COPY scanners/dependency-check/config/ /opt/testcenter/scanners/dependency-check/config/
COPY scanners/trivy/config/ /opt/testcenter/scanners/trivy/config/
COPY scanners/gitleaks/config/ /opt/testcenter/scanners/gitleaks/config/
COPY agent/start.sh /opt/azp-start.sh
RUN chmod 0755 /opt/azp-start.sh

# Caches live in /cache (a host directory in docker-compose.yml); the work
# directory is not persistent.
ENV JAVA_HOME=/opt/jdk \
    DOTNET_ROOT=/opt/dotnet \
    DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    DOTNET_NOLOGO=1 \
    DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1 \
    DOTNET_CLI_HOME=/cache/dotnet \
    NUGET_PACKAGES=/cache/nuget \
    npm_config_cache=/cache/npm \
    npm_config_update_notifier=false \
    XDG_CACHE_HOME=/cache/xdg \
    TRIVY_CACHE_DIR=/cache/trivy \
    TRIVY_CONFIG=/opt/testcenter/scanners/trivy/config/trivy.yaml \
    TRIVY_SKIP_VERSION_CHECK=true \
    TRIVY_DISABLE_TELEMETRY=true \
    GITLEAKS_CONFIG=/opt/testcenter/scanners/gitleaks/config/gitleaks.toml \
    PATH=/opt/venv/bin:/opt/bin:/opt/jdk/bin:/opt/dotnet:/opt/node/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    PYTHONPATH=/opt/testcenter \
    PYTHONDONTWRITEBYTECODE=1 \
    SCAN_EXECUTOR=native \
    TRIVY_IMAGE_SCAN=false \
    AZP_AGENT_TEMPLATE=/opt/azp-agent \
    AZP_AGENT_DIR=/run/azp-agent \
    AZP_WORK=/work \
    HOME=/home/agent

# Sanity check while building: every scanner is on the PATH and runs.
RUN trivy --version && gitleaks version && osv-scanner --version \
    && dotnet --version && java -version && node --version && python --version

USER 1000:1000
WORKDIR /opt/testcenter
ENTRYPOINT ["/opt/azp-start.sh"]
