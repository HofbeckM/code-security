# CI agent (self-hosted Azure Pipelines agent)

The `ci-agent` compose profile runs an Azure Pipelines agent that scans the checkout of a
pipeline run with the testcenter, using the scanners as **local programs**
(`SCAN_EXECUTOR=native`, see [ci-mode.md](ci-mode.md)). It needs no Docker daemon.

| Property | Value |
|---|---|
| Docker socket | not mounted, the image has no Docker client |
| Privileges | `privileged: false`, all capabilities dropped, `no-new-privileges` |
| User | not root: `user: AGENT_UID:AGENT_GID` (default 1000:1000) |
| Workspace | part of the container, emptied at every start and after the run: `/work`, reports (`/opt/testcenter/reports`), staged checkouts (`/opt/testcenter/repos`); `/tmp` is a tmpfs |
| One job per start | `AZP_ONCE=true` by default; the restart policy starts the container again for the next job |
| Network | own network `ci-agent-net`, not `devsecops-net`: no route to the registry, the reports server, the ZAP API or the databases of the other profiles |
| Caches | host directory (`AGENT_CACHE_HOST_DIR`): Trivy and OSV databases, NVD data, NuGet, npm |
| Token | `AZP_TOKEN` only from the environment; no process a pipeline step can read has it in its environment (see below) |

Image contents (all pinned by version and SHA256 or SHA512 in `agent/Dockerfile`, checked while building;
base image by digest): Azure Pipelines agent, Trivy, OSV-Scanner, Gitleaks, OWASP
Dependency-Check, sonar-scanner, SonarScanner for .NET (`dotnet-sonarscanner`), .NET SDK 10 (LTS),
JDK 21, Node.js LTS, Python 3.12. Packages from the Ubuntu archive (git, Python, ...) are
verified by apt; their versions are those of the pinned base image's archive. The image is
for `linux/amd64`; its size is checked below 4 GB.

The image is not built by the public CI workflow (it is large and every pull request would
pay for it). Build it where the agent runs (`docker compose --profile ci-agent build
ci-agent`, or `tests/dotnet_smoke.sh` for a full check).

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

`AZP_ONCE=true` (the default) takes exactly one job, deregisters and exits; with a restart
policy (set in `docker-compose.local.yml` and `docker-compose.prod.yml`) the container then
starts again and registers anew with an empty workspace. Set `AZP_ONCE=false` only for a
trusted pool: a long-lived agent keeps what a job leaves in the caches and in its home
directory. On `docker compose stop` the agent deregisters itself (60 s grace period).
Renew the token before it expires; the agent cannot register again without it. Do not set
the same `AZP_AGENT_NAME` for two agents: registration uses `--replace` and takes over an
agent of the same name.

### How the token is kept from pipeline steps

`start.sh` hands the token over a pipe to a supervisor process that replaces it as PID 1,
with an environment that no longer contains the token. The supervisor marks itself as not
dumpable, so `/proc/<pid>/environ` and `/proc/<pid>/mem` of PID 1 are not readable for the
jobs (same user, no `CAP_SYS_PTRACE`), uses the token for the registration and the
deregistration only, and starts the agent without it. For this the service must not use
`init: true` (the init process would keep the original environment); the supervisor reaps
orphaned processes itself. The guarantee holds against pipeline steps, not against the
host administrator (`docker inspect` shows the environment the container was created with).
`NVD_API_KEY` stays in the container environment and is visible to jobs. The agent's own
credentials (`/opt/azp-agent` is writable for the agent user) can be read by jobs as well,
which is one more reason to run only trusted pipelines on this agent.

## Pipeline step

```yaml
pool: self-hosted-scanners
steps:
  - checkout: self
  - script: >
      python /opt/testcenter/scripts/scan.py --ci-pr --source "$(Build.SourcesDirectory)"
      --project my-app
    displayName: Scan
```

Secrets reach the scan step only as files, never as `env:` of the step: a variable mapped
into the step is also in the environment of the shell that starts the scan, and the build
(foreign code, same user) can read `/proc/<pid>/environ` of that shell. Write each secret to
a private file in a step before the scan and name it (`SONAR_TOKEN_FILE`,
`NVD_API_KEY_FILE`, or one `--secrets-file` with `NAME=value` lines; see `ci-mode.md`):

```yaml
  - script: |
      umask 077
      printf '%s' "$SONAR" > "$(Agent.TempDirectory)/sonar-token"
    env:
      SONAR: $(SonarToken)
    displayName: Hand over secrets
  - script: >
      SONAR_TOKEN_FILE="$(Agent.TempDirectory)/sonar-token"
      python /opt/testcenter/scripts/scan.py --ci-pr ...
```

The first step ends before the scan starts, so no process of the scan step has the secret in
its environment. `scan.py` reads the file, deletes it and marks itself undumpable. A pull
request run needs no `NVD_API_KEY` (it is removed there); do not hand it over in that run.
Checkout steps must not keep the job token in the checkout (`persistCredentials` off; on
GitHub `persist-credentials: false`): the build could read it from `.git/config`.

Reports end up in `/opt/testcenter/reports/<project>/` (including `merged.sarif`); copy them
out with a pipeline artifact step. They are removed when the container starts again, like
the staged copy of the checkout (which is also removed after every scan).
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

Change the `*_VERSION` and `*_SHA256` (`*_SHA512` for the .NET SDK) build arguments of `agent/Dockerfile` together (the
vendor's release page lists the checksum); a wrong checksum fails the build. After a change
of `uv.lock`, regenerate `agent/requirements.lock`:

```bash
uv export --frozen --no-dev --no-emit-project --hashes --no-header -o agent/requirements.lock
```

`tests/test_agent_image.py` fails if the two differ.
