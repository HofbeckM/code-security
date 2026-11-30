# CI agent (self-hosted Azure Pipelines agent)

The `ci-agent` compose profile runs an Azure Pipelines agent that scans the checkout of a
pipeline run with the testcenter, using the scanners as **local programs**
(`SCAN_EXECUTOR=native`, see [ci-mode.md](ci-mode.md)). It needs no Docker daemon.

| Property | Value |
|---|---|
| Docker socket | not mounted, the image has no Docker client |
| Privileges | `privileged: false`, all capabilities dropped, `no-new-privileges` |
| User | not root: `user: AGENT_UID:AGENT_GID` (default 1000:1000) |
| Workspace | part of the container (`/work`), emptied at every start and stop |
| Caches | host directory (`AGENT_CACHE_HOST_DIR`): Trivy and OSV databases, NVD data, NuGet, npm |
| Token | `AZP_TOKEN` only from the environment; neither the agent nor pipeline steps inherit it |

Image contents (all pinned by version and SHA256 in `agent/Dockerfile`, checked while building;
base image by digest): Azure Pipelines agent, Trivy, OSV-Scanner, Gitleaks, OWASP
Dependency-Check, sonar-scanner, SonarScanner for .NET (`dotnet-sonarscanner`), .NET SDK 10 (LTS),
JDK 21, Node.js LTS, Python 3.12. Packages from the Ubuntu archive (git, Python, ...) are
verified by apt; their versions are those of the pinned base image's archive. The image is
for `linux/amd64`; its size is checked below 4 GB.

## Start

1. Create the agent pool in Azure DevOps (for example `self-hosted-scanners`).
2. Create a personal access token with the scope **Agent Pools (read & manage)** and
   nothing else.
3. Create the cache directory and give it to the agent user:

   ```bash
   mkdir -p agent-cache && sudo chown 1000:1000 agent-cache   # AGENT_UID:AGENT_GID
   ```

4. Start (the values come from the environment, they are not stored in the repository):

   ```bash
   export AZP_URL=https://dev.azure.com/<organization>
   export AZP_POOL=self-hosted-scanners
   export AZP_TOKEN=<token>
   docker compose --profile ci-agent up -d --build ci-agent
   ```

`agent/start.sh` stops with a non-zero exit code, before anything is sent to Azure DevOps, if
`AZP_URL`, `AZP_POOL` or `AZP_TOKEN` is missing, the URL is not `https://`, a cache directory is
not writable, or Dependency-Check is active without `NVD_API_KEY`. Dependency-Check counts as
active if `dependency_check` is listed in `global.scanners` of `config/repositories.yaml`
(mounted into the container), or if `AGENT_DEPENDENCY_CHECK=true`. Set
`AZP_DRY_RUN=true` to run all checks and preparations without registering:

```bash
docker compose --profile ci-agent run --rm -e AZP_DRY_RUN=true ci-agent
```

`AZP_ONCE=true` takes exactly one job, deregisters and exits. On `docker compose stop` the
agent deregisters itself. Renew the token before it expires; the agent cannot
register again without it.

## Pipeline step

```yaml
pool: self-hosted-scanners
steps:
  - checkout: self
  - script: >
      python /opt/testcenter/scripts/scan.py --ci-pr --source "$(Build.SourcesDirectory)"
      --project my-app
    displayName: Scan
    env:
      NVD_API_KEY: $(NvdApiKey)   # only if Dependency-Check is active
```

Reports end up in `/opt/testcenter/reports/<project>/` (including `merged.sarif`) and stay
until the container is removed; the staged copy of the checkout is removed after every run.
The agent has no tracker write credentials. A pull request run never writes to a tracker anyway.

## Rules for the local agent

- **No pull requests from forks.** A fork can change the pipeline and run its own code on
  the agent. Only run pull requests of the repository itself on this pool.
- **Branch policy: optional.** On a laptop the agent is not always online; a required
  build validation would block pull requests while it is off.
- **Windows: use WSL2, not Git Bash.** Run the compose commands inside a WSL2 distribution
  (Docker Desktop with the WSL2 backend or Docker Engine in the distribution). Keep the
  cache directory and the checkout of this repository in the Linux file system of the
  distribution, not under `/mnt/c`: ownership and speed are wrong there.
- The Trivy image scan is off (`TRIVY_IMAGE_SCAN=false`): the agent has no Docker daemon.
  Tickets of image findings are not closed by its runs (the file system tickets are).
- The agent updates itself only through a new image (`--disableupdate`); rebuild the image
  to take new versions.

## Updating

Change the `*_VERSION` and `*_SHA256` build arguments of `agent/Dockerfile` together (the
vendor's release page lists the checksum); a wrong checksum fails the build. After a change
of `uv.lock`, regenerate `agent/requirements.lock`:

```bash
uv export --frozen --no-dev --no-emit-project --hashes --no-header -o agent/requirements.lock
```

`tests/test_agent_image.py` fails if the two differ.
