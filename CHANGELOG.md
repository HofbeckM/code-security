# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [1.0.0] - unreleased

First public release.

### Added

- Scan pipeline for Git repositories hosted on Azure DevOps, GitHub, GitLab
  or any Git server (token or SSH authentication, provider auto-detection).
- Scanners: Trivy (file system and the container images referenced by the
  repository), OSV-Scanner, OWASP Dependency-Check, Gitleaks, SonarQube,
  unused dependencies/dead code (pip-check-reqs, vulture, depcheck) and
  OWASP ZAP against configured deployments.
- Ticket trackers, configurable globally and per repository and combinable:
  Faraday, GitHub Issues and DefectDojo. Deduplication, auto-close of fixed
  findings, reopening of returning findings, re-check flag for manually
  closed findings that are still reported, accepted risks stay untouched.
- One ticket per incident for CVEs reported by several SCA scanners.
- Quality gates per repository (`--fail-on-gate`), webhook notifications
  (Teams/Slack).
- ARQ worker with cron schedules per repository and a job queue.
- MCP server for AI clients: repository and branch management, scan runs,
  scanner reports and ticket triage; personal hashed tokens with roles,
  audit log, IP lockout, hardened container. Findings of tools listed in
  `MCP_EXCLUDED_TOOLS` (default: SonarQube) are never shown to AI clients.
- Docker Compose profiles for a lite setup (core + Faraday + MCP) and a full
  setup, production overlay, nginx vHost template for the MCP server.
- CI workflow (lint, tests, Compose validation, image builds) and a manual
  release workflow for GHCR.

### Security

- Gitleaks runs with `--redact`; secrets are additionally masked in every
  ticket.
- The GitHub Issues tracker refuses public repositories unless explicitly
  allowed.
