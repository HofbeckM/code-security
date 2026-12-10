# CodeAnalytics

Current release: **[v0.1.0](https://github.com/HofbeckM/code-security/releases/tag/v0.1.0)**
(initial development). See the [changelog](CHANGELOG.md).

[Configuration](config/README.md) · [Secure setup](docs/setup-security.md) · [Architecture](docs/architecture.md) · [Upgrade guide](docs/upgrading.md) · [Known limitations](docs/known-limitations.md)

Self-hosted security scanning for Git repositories with ticket management and
an MCP server for AI-assisted triage.

CodeAnalytics clones your repositories (Azure DevOps, GitHub, GitLab or any
Git server), runs open-source scanners, deduplicates the results and keeps
them in sync with a ticket tracker of your choice - **Faraday**, **GitHub
Issues** or **DefectDojo**: new findings become tickets, fixed ones are
closed, returning ones reopened, accepted risks stay untouched. An **MCP
server** lets AI assistants (VS Code Copilot, Claude Code, ...) manage
repositories, start scans, read scanner output and triage tickets.

License: [Apache 2.0](LICENSE) - Copyright 2026 Michael Hofbeck. Integrated
tools keep their own licenses, see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Contents

- [Features](#features)
- [Quick start (lite setup)](#quick-start-lite-setup)
- [Components and setups](#components-and-setups)
- [Configuration](#configuration)
- [Ticket trackers](#ticket-trackers)
- [Scanning](#scanning)
- [CI integration](#ci-integration)
- [MCP server](#mcp-server)
- [Operations](#operations)
- [Dependency maintenance](#dependency-maintenance)
- [Development and releases](#development-and-releases)

## Features

| Area | What you get |
| --- | --- |
| Git hosting | Azure DevOps Services/Server, GitHub (incl. Enterprise), GitLab, any Git server; tokens per provider or per repository, SSH URLs |
| Scanners | Trivy (file system + all container images referenced by Dockerfiles, Compose and Kubernetes manifests), OSV-Scanner, OWASP Dependency-Check, Gitleaks, SonarQube, unused dependencies/dead code (pip-check-reqs, vulture, depcheck), OWASP ZAP against configured deployments |
| Ticket trackers | Faraday, GitHub Issues, DefectDojo - per repository, combinable |
| Ticket lifecycle | dedup keys, auto-close when fixed, reopen when back, re-check flag for manually closed findings still reported, accepted risks never touched, one ticket per CVE incident across Trivy/OSV/Dependency-Check, line moves keep the ticket (Faraday) |
| Automation | central cron schedules (ARQ or opt-in Airflow), job dispatch, run history with logs |
| Quality | quality gates per repository (`--fail-on-gate`), Teams/Slack notifications |
| AI | MCP server with personal tokens, roles, audit log; SonarQube findings hidden from AI by default |
| Security | secret-safe normalized findings, private credentials, authenticated reports, isolated Docker operations and non-root services; public vulnerability issues disabled by default |
| Maintenance | digest-pinned upstream images, SHA-pinned Actions, central version/configuration checks and guarded Dependabot merges |

## Quick start (lite setup)

The lite setup runs Trivy, OSV-Scanner, Gitleaks, the unused-deps check,
Faraday and the MCP server - about 3 GB RAM.

Use a Linux Docker host (or a suitable WSL2 environment), Docker Engine 26 or
newer with the Compose plugin, Git, Make, OpenSSL and uv with Python 3.12 or newer.
The tested toolchain is recorded centrally in `config/versions.yaml` and the
generated `.tool-versions` / `.mise.toml`. Run setup as the non-root deployment
user who owns the checkout and writable data directories.

```bash
git clone https://github.com/HofbeckM/code-security.git codeanalytics
cd codeanalytics

# 1. Environment
uv sync --frozen --all-extras
uv run python -m scripts.setup_env --output .env.local
#    add a Git token for private sources if needed
#    (GITHUB_TOKEN / AZURE_DEVOPS_PAT / GITLAB_TOKEN / GIT_TOKEN)
#    passwords and the MCP bootstrap token were generated above

# 2. Repositories: edit config/repositories.yaml (examples inside), e.g.
#      my_app:
#        name: my-app
#        url: https://github.com/my-org/my-app

# 3. Build and start (core + Faraday + MCP server)
mkdir -p data repos reports
make build
make up-lite

# 4. Scan (inside the worker container, which has all tools)
docker exec arq_worker python scripts/scan.py --project my_app

# 5. Results: Faraday http://localhost:5985 (user faraday / FARADAY_PASSWORD)
#    or via the MCP server http://localhost:8765/mcp
```

On first start Faraday needs a minute to initialize its database.

Setup generates independent passwords and an MCP bootstrap token; `.env.local`,
the reports password hash and `secrets/reports-login.txt` have mode **0600**,
and `secrets/` has mode **0700**. It records the deployment user's UID/GID and
refuses to overwrite existing credentials. Preserve existing database passwords
when upgrading. Local service ports bind to **127.0.0.1**; remote access requires
the documented TLS proxy and access restrictions.

## Components and setups

ARQ is the default orchestrator. Use `make ORCHESTRATOR=airflow up-local`
for the optional [Airflow stack](docs/orchestration.md). See
[credential/report/ZAP setup](docs/setup-security.md) and
[DefectDojo branches, pipelines and IDEs](docs/defectdojo-integration.md).

For a fresh installation initialized above, select Airflow with:

```bash
make ORCHESTRATOR=airflow build
make ORCHESTRATOR=airflow up-local
make ORCHESTRATOR=airflow status
# Stop using the same selection:
make ORCHESTRATOR=airflow down-local
```

Stop an existing ARQ stack before switching. The overlay excludes ARQ to avoid
duplicate schedules. Airflow uses LocalExecutor, a separate PostgreSQL database,
FAB login (`AIRFLOW_API_USER` / `AIRFLOW_API_PASSWORD`), three non-root services
and an independently locked Python environment. Its local UI is
`http://127.0.0.1:8080`; allow additional RAM and persistent log/database storage.
MCP dispatches scans through Airflow's authenticated API in this mode.

The core always runs; everything else is a Docker Compose profile.

| Service | Profile | Purpose |
| --- | --- | --- |
| `valkey` | core | queue for the worker, cache/broker for Faraday |
| `trivy`, `osv-scanner`, `gitleaks` | core | scanner containers (idle until `docker exec`) |
| `arq-worker` | core | unprivileged scan orchestration; private broker RPC, no Docker socket |
| `docker-broker` | core | finite project-scoped Docker operations and private Sonar snapshots |
| `airflow-api`, `airflow-scheduler`, `airflow-dag-processor`, `airflow-db` | Airflow overlay | optional orchestration; `airflow-init` initializes its database and login |
| `faraday`, `faraday-db`, `faraday-worker`, `faraday-beat` | `faraday` | Faraday ticket tracker and periodic maintenance scheduler |
| `sonarqube`, `db` | `sonarqube` | SonarQube server for SAST |
| `dependency-check` | `dependency-check` | OWASP Dependency-Check (NVD) |
| `zap` | `zap` | OWASP ZAP daemon for DAST |
| `mcp-server` | `mcp` | MCP server |
| `reports-server` | `reports` | nginx serving raw reports with its own authentication |
| `registry` | `registry` | local container registry |

| Setup | `COMPOSE_PROFILES` | RAM |
| --- | --- | --- |
| Lite with Faraday | `faraday,mcp` | ~3 GB |
| GitHub Issues / external DefectDojo only | `mcp` | ~1.5 GB |
| Full | `faraday,sonarqube,dependency-check,zap,mcp,reports` | 8-16 GB |

Keep `global.scanners` in `config/repositories.yaml` in line with the
profiles - scanners that are not installed are skipped.

```bash
make up-lite / make up-full      # local presets
make up-local                    # local, profiles from COMPOSE_PROFILES in .env.local
make up-prod                     # production overlay, profiles from .env.prod
make down-local / make down-prod / make status / make logs
```

| Compose file | Content |
| --- | --- |
| `docker-compose.yml` | services, images, environment, volumes, health checks - no ports/restart policies |
| `docker-compose.local.yml` | port mappings, `restart: unless-stopped` |
| `docker-compose.airflow.yml` | opt-in Airflow alternative; replaces ARQ schedules and MCP dispatch |
| `docker-compose.prod.yml` | `restart: always`, memory limits, ports on `127.0.0.1` only, fixed subnet (`DEVSECOPS_SUBNET`) |

The optional reports profile serves `http://127.0.0.1:8088` with its own Basic
authentication, using the generated login file. nginx runs as the deployment
UID so its password hash stays owner-only. Only `/health` is public. HTML
reports are sandboxed, cross-origin reads are disabled and responses are not
cached. The ZAP API listens only on loopback **inside its container**, requires
the generated key and has no published host port; scans use the broker.

Host-specific settings (e.g. `build.network: host` behind a TLS-inspecting
proxy, `SONAR_CORE_SERVERBASEURL`) belong in an extra overlay such as
`docker-compose.override.yml`. Corporate root CAs for TLS inspection go into
[deployment/certs/](deployment/certs/README.md); every image built here trusts them.

## Configuration

Runtime settings and credentials:

- **`.env.local` / `.env.prod`** (from [.env.example](.env.example)) - secrets,
  URLs, profiles, image names. Git-ignored.
- **[config/repositories.yaml](config/repositories.yaml)** - repositories,
  installed scanners, trackers, quality gates, schedules, notifications. The
  shipped file documents every option with examples.

| Configuration | Authoritative source |
| --- | --- |
| Image tags/digests, tool versions/checksums and Action SHAs | `config/versions.yaml` |
| Update-tool ownership, schedules and automatic merge policy | `config/dependency-updates.yaml` |
| Allowed broker operations and resource/archive limits | `config/docker-broker.yaml` |
| Repositories, branches, trackers, schedules and gates | `config/repositories.yaml` |
| Credentials, ports, users, profiles and memory limits | ignored `.env.local` / `.env.prod` |

See the [configuration guide](config/README.md) for all settings and generation
commands. Edit authoritative files and regenerate their views; CI rejects drift.

### Repositories

```yaml
repositories:
  my_app:
    name: my-app                              # clone/report directory, SonarQube project
    url: https://github.com/my-org/my-app     # HTTPS or SSH
    branch: main
    trackers: [github, faraday]               # default: trackers.default
    scan_types: [trivy, osv, gitleaks, zap]   # default: all installed scanners
    deployments:                              # targets for ZAP
      - { name: Test, url: https://my-app-test.example.com, zap_scan_type: baseline }
  my_service:
    name: my-service
    url: https://devops.example.com/DefaultCollection/MyProject/my-service
    provider: azure_devops                    # needed for self-hosted servers
    token_env: MY_SERVICE_PAT                 # own token variable
    trackers: [defectdojo]
    quality_gate: strict
    schedule: "0 3 * * 1-5"                   # cron, UTC
```

| Provider | Detected from | Default token variable | Notes |
| --- | --- | --- | --- |
| `github` | `github.com` | `GITHUB_TOKEN` | GitHub Enterprise: set `provider: github` |
| `gitlab` | `gitlab.com` | `GITLAB_TOKEN` | self-managed: set `provider: gitlab` |
| `azure_devops` | `dev.azure.com`, `*.visualstudio.com`, `/_git/` in the URL | `AZURE_DEVOPS_PAT` | `https://server/Collection/Project` -> repo named like the project |
| `generic` | everything else | `GIT_TOKEN` (+ `GIT_USERNAME`) | Gitea, Bitbucket, ... |

Tokens are sent as an HTTP header, never as part of the URL. Public
repositories need no token; SSH URLs use the SSH setup of the worker.
Variables named in `token_env` must be added to the `arq-worker` and
`mcp-server` environment (e.g. in an override file).

### Most important environment variables

| Variable | Purpose |
| --- | --- |
| `COMPOSE_PROFILES` | optional components (see above) |
| `IMAGE_PREFIX` / `IMAGE_TAG` | names of the images built here (default `codeanalytics/<name>:latest`) |
| `REDIS_PASSWORD` | required - Valkey password |
| `AZURE_DEVOPS_PAT`, `GITHUB_TOKEN`, `GITLAB_TOKEN`, `GIT_TOKEN`/`GIT_USERNAME` | clone credentials |
| `FARADAY_PASSWORD` / `FARADAY_API_KEY` | Faraday access (`FARADAY_CONTAINER_URL` for an external server) |
| `GITHUB_ISSUES_TOKEN`, `GITHUB_API_URL` | GitHub Issues tracker |
| `DEFECTDOJO_URL`, `DEFECTDOJO_API_KEY` | DefectDojo tracker |
| `DEFECTDOJO_READ_API_KEY` | local option for GET-only accepted-risk/IDE reads; a client restriction does not make the API token read-only. Prefer `--accepted-keys-file` in PR pipelines ([branch integration](docs/defectdojo-integration.md)) |
| `SCAN_EXECUTOR` | `docker` (default) or `native` (scanners from `PATH`) |
| `SARIF_EXCLUDED_TOOLS` | tools left out of `merged.sarif` (default: same as `MCP_EXCLUDED_TOOLS`; `none` shows all) |
| `SCANNER_UID` / `SCANNER_GID` | user of the unprivileged scanner containers (owner of `reports/`) |
| `<NAME>_FILE`, `--secrets-file` | hand a secret to `scan.py` as a private file instead of an environment value (see below) |
| `AZP_URL`, `AZP_POOL`, `AZP_POOL_MAIN`, `AZP_TOKEN`, `AZP_AGENT_NAME`, `AZP_ONCE` | CI agent registration ([docs/ci-agent.md](docs/ci-agent.md)) |
| `AGENT_UID`/`AGENT_GID`, `AGENT_WORK_SIZE`, `AGENT_CACHE_HOST_DIR_MAIN`, `AGENT_NETWORK_NAME` | CI agent user, in-memory workspace size, cache directory, network |
| `SONAR_TOKEN`, `SONAR_HOST_URL` | SonarQube |
| `NVD_API_KEY`, `DC_*` | Dependency-Check data source |
| `ZAP_API_KEY`, `ZAP_AUTH_*` | ZAP API key, optional Entra ID login for authenticated scans |
| `MCP_*` | MCP server (see below) |
| `NOTIFY_WEBHOOK_TYPE`, `TEAMS_WEBHOOK_URL`, `SLACK_WEBHOOK_URL` | notifications |

## Ticket trackers

Set globally under `trackers.default` and per repository with `trackers`.
Several trackers can be combined; the **first** one is the tracker the MCP
server reads and changes.

| | Faraday | GitHub Issues | DefectDojo |
| --- | --- | --- | --- |
| One ticket store per | repository (workspace) | repository (issues of `github_repository`, default: the scanned repo) | application product; branch-scoped engagement/test |
| Recognition | dedup key in the description | label `codeanalytics` + hidden marker | `unique_id_from_tool` |
| Fixed | closed, resolution `auto-closed: ...` | closed as *completed*, label `codeanalytics: auto-closed` | inactive + mitigated, tag `codeanalytics-auto-closed` |
| Accepted risk | status `risk-accepted` | closed as *not planned* | risk accepted / false positive / out of scope |
| Closed by a person but still reported | reopened with resolution `Recheck: ...` | reopened, label `codeanalytics: recheck` + comment | reopened, tag `codeanalytics-recheck` + note |
| Filters | - | `min_severity` (default `high`), `tools`, `max_new_issues_per_run` | `min_severity`, `tools`, `max_new_findings_per_run` |

All trackers only close tickets of scanners that ran completely in the
current scan - a failing scanner never closes its tickets.

**GitHub Issues** needs a fine-grained token with *Issues: read and write* and
*Metadata: read* (`GITHUB_ISSUES_TOKEN`, falls back to `GITHUB_TOKEN`). The
tracker refuses public repositories - issues there would disclose
vulnerabilities - unless `trackers.github.allow_public_repositories: true`.
Use a private `github_repository` to collect the tickets of public projects.
It respects GitHub's rate limits (`request_delay_seconds`, `Retry-After`).

**DefectDojo** needs `DEFECTDOJO_URL` and an API v2 key of a user who may
create products in the configured product type. CodeAnalytics creates the
product type/product and branch-scoped engagement/test on the first sync.
Engagement-level deduplication keeps findings of different branches separate;
the sync engine manages closing and reopening within that branch. Existing
unscoped history is preserved. See [migration and access boundaries](docs/defectdojo-integration.md).

To group several branches under one application, configure separate repository
keys and directory names, set each `branch`, and use the same
`defectdojo_product`. A scan on one branch cannot close or deduplicate another
branch's findings. Pipeline templates record commit/build metadata. In VS Code,
run **DefectDojo: Branch findings (read only)** to populate Problems, or use:

```bash
uv run python -m scripts.ide_findings --project my_app --branch main
```

Provide `DEFECTDOJO_URL` and `DEFECTDOJO_READ_API_KEY` through the local
environment. The reader sends GET requests only; enforce read permissions on
the server if a real access boundary is needed. Untrusted PR pipelines should
use accepted-risk artifacts instead of a live tracker token.

**Faraday** additionally migrates single-tool CVE tickets to incident tickets
and keeps tickets when only the line number of a finding changes.

```bash
python scripts/scan.py --project my_app --import-only   # re-sync existing reports
python scripts/import_to_faraday.py --workspace my-app --reports-dir reports/my-app
```

## Scanning

All entry points use the same flow (`scripts/scan.py`): clone/pull -> scanners
-> SonarQube -> ticket sync -> quality gate -> notifications.

```bash
make scan REPO=my_app                                # default scanners
make scan REPO=my_app SCANNERS="trivy gitleaks"      # selected scanners
make scan REPO=my_app ARGS="--skip-clone --fail-on-gate"
make scan-list / make scan-interactive
make worker-enqueue REPO=my_app                      # via the worker queue
```

Inside Docker use `docker exec arq_worker python scripts/scan.py ...`; the
`make scan` targets run on the host (`make install` first).

Exit codes: `0` ok, `1` scan or ticket sync failed, `2` quality gate failed
(with `--fail-on-gate`).

**Schedules:** ARQ and the optional Airflow DAG factory schedule enabled repositories
(5-field cron, UTC): `schedule` on the repository, else
`schedule.custom_schedules.<key>`, else `schedule.default`. After changing
schedules or `enabled`, restart the selected orchestrator services. MCP
`restart_worker` applies to ARQ; Airflow maintenance uses the documented Compose
commands in [orchestration.md](docs/orchestration.md). Every
run (cron, queue, MCP) is recorded with status, commit, ticket statistics,
quality gate and log under `data/scan_runs/`.

**Deduplication and CVE incidents:** every finding has a dedup key (tool,
rule/vulnerability ID, file, line). Trivy, OSV and Dependency-Check often
report the same vulnerability under CVE, GHSA or PYSEC IDs; they are merged
into one ticket per incident (advisory incl. aliases + lockfile + package +
version), e.g. `[Trivy][OSV] CVE-2026-12345: libfoo 1.2.3 (backend/uv.lock)`.

**Secrets:** Gitleaks runs with `--redact`; normalized Gitleaks findings mask
secret values and Trivy secret findings omit match/code snippets. Protect raw
scanner reports as sensitive data: they can contain source context and are not
covered by a blanket guarantee of redaction. Restrict report storage, backups
and exports to authorized users.

**Quality gates** (`quality_gates` in the config) count the open findings per
severity, accepted risks excluded. Results appear in the scan output, the run
history and the MCP overview.

**Notifications** (`notifications` in the config): webhooks to Teams or Slack
on failures, failed quality gates, new critical findings or every run.

### Scanner notes

| Scanner | Configuration | Notes |
| --- | --- | --- |
| Trivy | `scanners/trivy/config/trivy.yaml` | also scans every image referenced by the repository; private registries: `deployment/trivy/README.md` |
| OSV-Scanner | `scanners/osv/config/osv-scanner.toml` | exact, lockfile based |
| Dependency-Check | `scanners/dependency-check/config/suppressions.xml` | NVD based, finds vendored libraries; justify every suppression |
| Gitleaks | `scanners/gitleaks/config/gitleaks.toml` | extends the default rules |
| SonarQube | `scanners/sonar/conf/sonar-project.properties` | needs `SONAR_TOKEN` |
| Unused deps | - | `requirements.txt` or `pyproject.toml`, `package.json` |
| ZAP | `deployments` per repository | `zap_scan_type`: `baseline` (spider), `full`/`api` (spider + active scan); only scan systems you are allowed to test |

Dependency-Check chooses its NVD source automatically: `DC_NVD_DATAFEED` (own
mirror) > `NVD_API_KEY` (NVD API) > the official data feed mirror of the
project. *This product uses the NVD API but is not endorsed or certified by
the NVD.*

## CI integration

CodeAnalytics can also run inside a pipeline on an already checked-out workspace, without
cloning and without a long-running stack.

- **CI modes.** `scan.py --ci` (main branch: scan, tracker sync, gate, SARIF) and
  `scan.py --ci-pr` (pull request: scan, gate, SARIF, never writes to a tracker, never
  updates a scanner database). See [docs/ci-mode.md](docs/ci-mode.md).
- **Baseline gate.** A pull request fails only for findings it introduces compared with its
  merge base, with a selectable gate policy. Finding identity does not depend on line
  numbers. See [docs/baseline-gate.md](docs/baseline-gate.md).
- **SARIF.** Every run writes `reports/<project>/merged.sarif` (SARIF 2.1.0) for code
  scanning views; `SARIF_EXCLUDED_TOOLS` controls which tools are included.
- **Executors.** `SCAN_EXECUTOR=docker` uses the scanner containers, `native` runs the
  scanners as programs from `PATH`; the scanner containers run without root
  (`SCANNER_UID`/`SCANNER_GID`, see [docs/hardening.md](docs/hardening.md)).
- **CI agent.** A self-hosted Azure Pipelines agent image (profile `ci-agent`) with the
  scanners and the .NET, JDK and Node toolchains, no Docker socket, separate agents for pull
  request and main jobs. See [docs/ci-agent.md](docs/ci-agent.md).
- **Build profile.** `.codeanalytics.yml` can name a build command so that .NET, Java and
  Node projects are restored/built before the scan; it runs without a shell, with a cleaned
  environment and a time limit. See [docs/build-profile.md](docs/build-profile.md).
- **Pipeline templates.** Ready-made Azure DevOps and GitHub Actions templates under
  `templates/`. See [docs/pipelines.md](docs/pipelines.md).
- **Secrets as files.** `--secrets-file` or `<NAME>_FILE` hand secrets to `scan.py` as
  private files that are read and deleted at start, so the build started by the scan
  cannot read them from the environment.
- **Backup.** `scripts/backup.sh` saves and restores a DefectDojo instance, see
  [docs/backup.md](docs/backup.md).
- **Dependency updates.** `config/dependency-updates.yaml` selects Renovate, Dependabot,
  both or none; the configuration files are generated. See
  [docs/dependency-updates.md](docs/dependency-updates.md).
- **Limits.** [docs/known-limitations.md](docs/known-limitations.md) lists what is known
  and not yet measured.

Cost note: the pipeline templates use the minutes of the project that runs them (hosted
runners) or no minutes at all (self-hosted pool). The agent runs on your own hardware.
This repository validates the application and checksum-verified agent images in
its own pull request CI, without registering an Azure agent or publishing images.
Standard GitHub-hosted runners are free for this public repository; account
budgets block paid usage. Template execution in a private project needs its own
cost review. See [repository settings](docs/repository-settings.md).

Before the first `docker compose up`, create `data/`, `repos/` and `reports/` as your own
user (`mkdir -p data repos reports`). If Docker creates them, they belong to root and the
containers that run as your user cannot write to them (for example the MCP audit log).

## MCP server

`scripts/mcp_server/` exposes the platform via the
[Model Context Protocol](https://modelcontextprotocol.io/) (streamable HTTP,
stateless JSON responses, or stdio).

| Area | Tools |
| --- | --- |
| Repositories | `list_repositories`, `get_repository`, `list_remote_branches`, `add_repository`, `add_branch`, `update_repository`, `remove_repository` |
| Scan runs | `start_scan`, `list_scan_runs`, `get_scan_run`, `get_scan_log`, `cancel_scan`, `get_system_status`, `restart_worker` |
| Reports | `list_reports`, `get_report_findings`, `compare_reports` |
| Tickets | `get_security_overview`, `get_finding_changes`, `list_findings`, `get_finding`, `set_finding_status`, `update_finding`, `add_finding_comment` |

Filters: date (`"7d"`, `"24h"`, `"today"`, `"2026-11-01"`, ISO), severity,
tool, status, CVE, file and free text; `list_findings(group_by="cve")` groups
by CVE. Ticket tools work with the first tracker of the repository; ticket IDs
are tracker IDs (Faraday vuln ID, issue number, DefectDojo finding ID).
Repository changes are written line by line into `config/repositories.yaml`
(comments preserved, verified by re-parsing, backup `repositories.yaml.bak`).

**SonarQube and AI:** the license of SonarQube's analyzers forbids processing
their results with external AI (see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md#sonarqube-analyzers-and-ai-clients)).
`MCP_EXCLUDED_TOOLS` (default `sonarqube`) hides those findings completely
from the MCP server - tickets, reports, counts and comments.

### Security

| Layer | Measures |
| --- | --- |
| Network | own vHost behind your reverse proxy ([deployment/proxy](deployment/proxy)), restricted to `ADMIN_CIDR`, only `/mcp`, rate/connection limits, strict headers; no host port in production |
| Authentication | personal bearer tokens, stored as SHA-256 hashes (`data/mcp_tokens.json`, 0600), expiry, instant revocation; client IP locked for 15 min after 10 failed guesses |
| Authorization | roles per token: `read`, `triage` (+ ticket changes, start/cancel scans), `admin` (+ repository configuration, worker restart) |
| Audit | every tool call with user, token ID, IP, arguments and status in `data/mcp_audit.log` |
| Protocol | Host header check (DNS rebinding), browser `Origin` rejected, body <= 1 MiB |
| Container | non-root, read-only file system, no Docker socket, no capabilities, `no-new-privileges`; privileged actions are delegated to the worker via the queue |

### Operation

```bash
make mcp-up                                             # start (profile mcp)
make mcp-token-create NAME=jane.doe ROLE=triage DAYS=90 # writes a private token file
make mcp-token-list / make mcp-token-revoke ID=<id|name> / make mcp-audit
```

The CLI never prints the new token. Retrieve it locally from
`data/token-exports/jane.doe.txt` (directory 0700, file 0600), transfer it securely
to the client/password manager, then remove the plaintext export. Existing
exports are never overwritten; a native CLI caller can choose a fresh path with
`create --output <path>`. The server's token database retains hashes only.
Audit logs, including rotated files, and shared scan/config locks are owner-only;
all participating services must use the configured deployment UID.

`MCP_AUTH_TOKEN` is an optional bootstrap token with the admin role; clear it
once personal tokens exist. To publish the server through an nginx reverse
proxy attached to `devsecops-net`:

```bash
MCP_DOMAIN=mcp.example.com ADMIN_CIDR=10.0.0.0/8 \
PROXY_CONTAINER=reverse-proxy PROXY_CONF_DIR=/srv/proxy/conf.d \
sh deployment/proxy/install-mcp-vhost.sh      # renders, nginx -t, graceful reload
```

Then set `MCP_PUBLIC_HOST` and `MCP_TRUSTED_PROXIES` and create the DNS record.

| Variable | Meaning |
| --- | --- |
| `MCP_AUTH_TOKEN` | optional bootstrap token (admin, >= 32 characters) |
| `MCP_UID` / `MCP_GID` | runtime user (owner of `config/` and `data/`) |
| `MCP_PUBLIC_HOST` | public host name for the Host header check |
| `MCP_TRUSTED_PROXIES` | proxies (name/CIDR) whose `X-Real-IP` is trusted |
| `MCP_EXCLUDED_TOOLS` | tools hidden from AI clients (default `sonarqube`, `none` = all visible) |
| `MCP_PORT` | local only: host port |
| `MCP_CACHE_TTL` / `MCP_CACHE_MAX_AGE` | ticket cache: fresh up to 300 s, background refresh up to 1800 s |

### Connecting clients

VS Code (`.vscode/mcp.json`):

```json
{
  "servers": {
    "codeanalytics": {
      "type": "http",
      "url": "https://mcp.example.com/mcp",
      "headers": { "Authorization": "Bearer ${input:codeanalytics-mcp-token}" }
    }
  },
  "inputs": [
    { "id": "codeanalytics-mcp-token", "type": "promptString", "password": true,
      "description": "Personal CodeAnalytics MCP token" }
  ]
}
```

Claude Code:

```bash
claude mcp add --transport http codeanalytics https://mcp.example.com/mcp \
  --header "Authorization: Bearer <token>"
```

Admins with SSH access can also use stdio through the running container
(roles and audit do not apply):

```json
{ "servers": { "codeanalytics": { "type": "stdio", "command": "ssh",
  "args": ["<server>", "docker", "exec", "-i", "mcp_server",
           "python", "-m", "scripts.mcp_server", "--transport", "stdio"] } } }
```

## Operations

**Docker isolation:** worker, Trivy and MCP have no host Docker socket. Only the
private semantic broker has daemon authority. Its closed schema rejects arbitrary
commands, host mounts and privileged containers. Sonar uses private volume
snapshots; Trivy uses local-image archives. See [Docker isolation](docs/docker-isolation.md)
for policy, migration and the remaining broker/daemon trust boundary. Docker
Engine 26 or newer is required.

**Upgrades:** PostgreSQL 18 uses new volumes and needs the documented
[dump/restore migration](docs/upgrading.md). Starting without migration creates
empty databases; it does not upgrade existing SonarQube/Faraday data. The
compatible Redis client remains below version 6 for ARQ/Faraday. Review
DefectDojo's preserved legacy history and risk acceptances before switching to
branch-scoped tracking.

**Production acceptance:** CI exercises disposable containers, scanner gates,
MCP authorization, report access, Docker isolation, real Sonar analysis,
Airflow dispatch and DefectDojo lifecycles. Before production rollout, validate
your target host, TLS/access policy, backups and restore procedure. Real Azure
agent registration and .NET Sonar analysis remain unmeasured; the broker has
host-daemon authority and is trusted infrastructure. See
[known limitations](docs/known-limitations.md).

**Troubleshooting**

```bash
sudo sysctl -w vm.max_map_count=262144     # SonarQube (Elasticsearch) does not start
make logs-sonar / make logs-faraday / make status
make down-clean                            # WARNING: deletes all volumes
```

An existing `faraday_data` volume from an older root-based Faraday image needs
its owner changed once:
`docker run --rm -v <project>_faraday_data:/d alpine chown -R 1000:1000 /d`.

## Dependency maintenance

Upstream Docker images retain literal `tag@sha256:...` references in Dockerfiles
and Compose files so Dependabot can inspect them. External GitHub Actions use
full commit SHAs. Locally built images use controlled tags until publication.
Python application dependencies use `uv.lock`; Airflow has a separate hashed
lock to keep orchestration and scanner dependencies independent.

Dependabot opens updates for its configured Python, Docker and Actions areas.
Dockerfiles use its `docker` ecosystem; Compose files use the dedicated
`docker-compose` ecosystem, including the end-to-end test stack.
In this repository, the trusted default-branch maintenance workflow can
normalize central pins and merge stable minor, patch and digest updates only
after **all 21 required checks pass on the exact commit**. It validates bot
identity, dependency-only changes and public Docker Hub/GHCR references, without
sending workflow credentials to registries. Unattended normalization needs a
private GitHub App installed only on this repository: `DEPENDABOT_APP_CLIENT_ID`
is an Actions variable and `DEPENDABOT_APP_PRIVATE_KEY` an Actions secret. Its
short-lived token makes signed synchronization commits; the separate workflow token reviews
and merges only after native PR workflows and all required checks succeed.
Maintenance starts after completed CI, Integration or CodeQL runs, on its schedule,
or manually; it does not require the restricted `pull_request_target` event.
Without the app, changes requiring synchronization stay open for a maintainer.
Dispatched branch tests do not replace GitHub's PR workflow approval gate.
Behind bot branches are refreshed with an expected-head lease before the stale-base
check, then require a new complete native test run. Failed checks leave the PR open.
Required repository permissions/rules and the first real update
must be verified as described in [automatic dependency merges](docs/dependency-updates.md#automatic-dependency-merges).

Major upgrades, prereleases, database migrations, inconsistent Action workflow
pins and native binary/checksum changes require review. Optional Renovate areas
need a separately configured free Renovate installation; source configuration
alone does not activate that service. The owner has a PR-only merge exception;
the maintenance workflow has no blanket branch-rule bypass.

```bash
make versions          # render central pins and update inventories
make deps-config       # render updater configuration
make versions-check    # detect configuration drift
make check             # generation checks, lint and tests
```

Standard GitHub-hosted CI is free for this public repository. Keep account
budgets at zero with paid usage blocked; paid AI scans/autofix are disabled in
this setup. Self-hosting and execution in other/private projects need their own
resource and cost review. See [repository settings](docs/repository-settings.md).

## Development and releases

Versions follow [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html):
project and runtime metadata use `0.1.0`, Git tags use `v0.1.0`, release titles
use `CodeAnalytics v0.1.0`, and changelog dates use `YYYY-MM-DD` following
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
During initial `0.y.z` development, new features and breaking CLI, configuration,
MCP or pipeline-interface changes increment the minor version; compatible fixes
increment the patch version. These interfaces are not yet a stable 1.0 API.

For a release, update `pyproject.toml` and `scripts.__version__`, refresh the
project entry in `uv.lock`, and move the reviewed changelog entries from
`Unreleased` to a dated version section. Merge the release preparation only
after all required checks pass, then create the GitHub release and `vX.Y.Z` tag
on that exact verified commit. Published tags are not moved or reused; subsequent
changes receive a new version. GitHub supplies the versioned source archives;
container publication uses the separate manual workflow described below.

```bash
make install-dev     # uv sync --frozen --all-extras
make lint            # ruff + pylint
make test            # pytest
make format          # black
make lock            # update uv.lock after changing pyproject.toml
```

| Path | Content |
| --- | --- |
| `scripts/scan.py` | orchestration and CLI |
| `scripts/scanners.py` | one runner per scanner |
| `scripts/findings.py` | report parsers, dedup keys, CVE incident merging |
| `scripts/trackers/` | Faraday, GitHub Issues, DefectDojo and the shared sync engine |
| `scripts/git_providers.py` | clone URLs and credentials per provider |
| `scripts/mcp_server/` | MCP server |
| `scripts/arq_worker.py`, `scripts/scan_runs.py` | worker, cron jobs, run history |

DefectDojo lifecycle checks use documented API v2 product-ID filters, including
with strict query validation in DefectDojo 3.5.400.

CI ([ci.yml](.github/workflows/ci.yml)) runs lint, tests,
Compose validation and all twelve application image builds without pushing.
[Integration](.github/workflows/integration.yml) runs the full stack/self-scan,
scanner/ticket lifecycles, Airflow execution and the verified agent build.
[CodeQL](.github/workflows/codeql.yml) analyzes Python and Actions; its result
check gates new alerts. Images are
published to GHCR only by the **manual** workflow
[release.yml](.github/workflows/release.yml); use them with
`IMAGE_PREFIX=ghcr.io/<owner>/codeanalytics IMAGE_TAG=<version>`. See
[CHANGELOG.md](CHANGELOG.md), [CONTRIBUTING.md](CONTRIBUTING.md) and
[SECURITY.md](SECURITY.md).

## License

Copyright 2026 Michael Hofbeck. Licensed under the Apache License, Version 2.0
- see [LICENSE](LICENSE) and [NOTICE](NOTICE). Integrated tools and container
images are licensed separately - see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
