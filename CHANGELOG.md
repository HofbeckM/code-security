# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- Python 3.15.3 images and interpreter, uv 0.13.15 (supports the new interpreter),
  Airflow 3.4.1 with FAB 3.12.0 and standard provider 1.22.1, and matching
  DefectDojo 3.6.1 test images.
- Croniter 8.0.0 for the application and agent; the separately locked
  Airflow runtime remains on its vendor-resolved dependency set.

### Fixed

- Group related Action updates and Airflow provider updates; compile Airflow's
  dependency lock for Python 3.12 from trusted pins, retaining already reviewed
  vendor preview dependencies. Require manual review of lock-only updates.
- Keep both Python lockfiles synchronized with `make lock`; preview ARQ
  schedules with its day/weekday intersection semantics and preserve the
  Airflow wildcard-step behavior.

### Security

- Pin all CodeQL actions to v4.39.7, including the copied pipeline template,
  addressing upstream advisory GHSA-r4rr-x8p7-qv2x.

## [0.1.0] - 2026-12-10

Initial public development release. Interfaces may change before 1.0.0.

> **UPGRADE REQUIRES DATABASE MIGRATION:** PostgreSQL 18 uses new
> `postgresql18_data` and `faraday_postgres18` volumes. Starting the stack before
> restoring verified dumps creates **empty SonarQube and Faraday databases**.
> Stop producers, preserve the old volumes, restore and verify both databases
> before starting applications. See [upgrading](docs/upgrading.md).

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
- Dependency maintenance uses completed workflow events, its schedule or manual
  dispatch instead of a blocked `pull_request_target` trigger; the app token
  action uses its current Client ID input.
- Optional private GitHub App for signed dependency synchronization and native
  PR tests; separate review/merge credentials and no blanket branch-rule bypass.
  Installation and secret configuration are required before unattended updates.
- Guarded Dependabot maintenance: central pin/lock synchronization, all-check
  validation on the resulting SHA, and dependency-only reviews/merges subject to
  server branch rules. Activation requires the documented repository settings.
- Opt-in Airflow 3.4 orchestration with FAB authentication, separate hash-locked
  dependencies, central UTC schedules and MCP dispatch; ARQ remains the default.
- Branch-isolated DefectDojo engagements/tests, commit/build metadata in the
  pipeline templates and read-only IDE diagnostics.
- CI modes `--ci` and `--ci-pr` for pipelines on an existing checkout (`--source`,
  `--project`, gate options), `merged.sarif` (SARIF 2.1.0, `SARIF_EXCLUDED_TOOLS`) and
  accepted risks exported as a file (`--accepted-keys-file`). See `docs/ci-mode.md`.
- Baseline gate with selectable gate policy (`--baseline-ref`, `--gate-policy`): a pull
  request fails for new findings only. See `docs/baseline-gate.md`.
- Scan executors `docker` and `native` (`SCAN_EXECUTOR`).
- Build profile in `.codeanalytics.yml` (argv without a shell, cleaned environment, time
  limit). See `docs/build-profile.md`.
- Self-hosted Azure Pipelines agent image (profile `ci-agent`, pinned .NET SDK, JDK, Node,
  sonar-scanner and dotnet-sonarscanner, pinned by checksum) with separate pull request and
  main agents. See `docs/ci-agent.md`.
- Pipeline templates for Azure DevOps and GitHub Actions (`templates/`). See
  `docs/pipelines.md`.
- Secrets handed over as files (`--secrets-file`, `<NAME>_FILE`).
- `scripts/backup.sh` for DefectDojo backup and restore. See `docs/backup.md`.
- Dependency update configuration for Renovate and Dependabot generated from
  `config/dependency-updates.yaml`, checked by `python -m scripts.dependency_updates --check`.
  See `docs/dependency-updates.md`.
- End-to-end tests against a throw-away DefectDojo and synthetic fixture repositories.
- `docs/known-limitations.md`.

### Changed

- Reviewed Ubuntu digest, Alpine 3.25, Trivy 0.77 (image and verified agent binary)
  and SonarQube 26.12 image updates,
  with their concrete digests synchronized through the central version manifest.
- **Finding identity no longer contains the line number** (SonarQube, Gitleaks and the text
  based tools). The key of the SCA scanners is unchanged, except for copies of one manifest in
  build output folders (see below). Existing tickets are found through the old key and
  rewritten to the new one. One-time boundary: a finding whose line moved
  between the last scan with the old version and the first scan with the new one is created
  again and its old ticket is closed automatically. A rotated secret counts as a new finding.
- Tickets of image findings are never closed by a run that did not scan images (image scan
  switched off, or an executor without image scans).
- The Trivy exclusions (`**/node_modules`, `**/.venv`, `**/build`, ...) now take effect for
  the repository scan (`--skip-dirs` of `trivy fs`, list in `scripts/executors/base.py`), so
  these folders are no longer scanned and results can become smaller. Image scans have no
  exclusions: the Trivy configuration file no longer carries `skip-dirs`.
- The same vulnerability in copies of one manifest in build output folders (`bin`, `obj`,
  `publish`, `out`, `target`, `build`, `dist`) is one finding ("Also in: n more copies"). The
  new key keeps the old keys of every copy as aliases, so tickets and accepted risks carry over.
- Pull request runs (`--ci-pr`) never update a scanner database and need existing databases;
  image scans are off unless `--image-scans` is given; a scanner that was asked for but is
  not enabled fails the run instead of being skipped quietly. Trivy sends no version check
  and no telemetry in any run.
- The source is always scanned as a copy, never as a link. A scanner that reads no package
  although the source holds manifests with dependencies fails the run (also in a normal
  `make scan` run); manifests without dependencies are not expected to yield one.
- `--ci` runs only on the configured default branch (`--branch`, `BUILD_SOURCEBRANCH` or
  `GITHUB_REF`) and exits with code 1 elsewhere; the templates start the main job on that
  branch only.
- Pull request runs read only the SonarQube analysis of their own run (task id, latest
  analysis checked before and after the export); the Azure example serializes them with an
  environment lock, the GitHub template with a `concurrency` group.
- `--scanner` given more than once adds up (earlier occurrences were dropped silently).
- Scanner containers run as an unprivileged user (`SCANNER_UID`/`SCANNER_GID`) and the source
  is mounted read-only; report directories are created by the host user.
- All base images and downloaded tools are pinned by digest or checksum.
- The SonarQube token is passed in the environment of the scanner container, not as an
  argument.
- `.github/dependabot.yml` and `renovate.json` are generated from
  `config/dependency-updates.yaml` (default: both).

### Fixed

- DefectDojo lifecycle checks resolve exact product names to IDs and use the
  documented findings filter, supporting strict API validation in 3.5.400.
- Refresh behind dependency branches before rejecting their stale base SHA; keep
  the bot identity, expected-head lease and all fresh native checks.
- Use Dependabot's dedicated `docker-compose` ecosystem for root and end-to-end
  Compose files; keep Dockerfile updates under `docker`. This fixes the updater's
  missing-manifest error and is covered by configuration-generation tests.
- PR review follow-ups: sticky broker volume roots, Faraday Redis compatibility
  pin/build check, line-based Trivy secret identity and documented export disk
  budget. Trivy secret lines moving can change keys; values/hashes stay omitted.

### Security

- Full-main CodeQL fixes: private MCP token exports instead of stdout, private
  audit files across rotation, private shared locks and fixed CI diagnostics.
  Unsafe private-file links are rejected; README/setup and regression tests cover
  these five baseline alerts without dismissals or suppressions.
- CodeQL follow-up: owner-only permissions for every generated credential file,
  a reports process matching the file owner, and constant setup output without
  credential paths. Runtime checks reject hash access by an unrelated UID.
- Credential initialization and reports-server authentication. Compose refuses
  missing passwords; ZAP's API is reachable only from its own container.
- Gitleaks runs with `--redact`; secrets are additionally masked in every
  ticket.
- The GitHub Issues tracker refuses public repositories unless explicitly
  allowed.
- Pull request jobs receive no tracker write credentials and no `NVD_API_KEY`; secrets
  arrive as files that are deleted at start, and the process cannot be dumped.
- The CI agent runs with a read-only root file system, no Docker socket and a token that
  is kept from pipeline steps; the pull request agent mounts the scanner cache read-only.
- Scanner configuration files of a scanned pull request (ignore lists, allow lists) are
  not honoured in pull request runs.
- `backup.sh restore` requires `--yes` (it overwrites the target instance) and verifies the
  checksums first.

[Unreleased]: https://github.com/HofbeckM/code-security/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/HofbeckM/code-security/releases/tag/v0.1.0
