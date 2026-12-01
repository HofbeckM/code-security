# CI agent (self-hosted Azure Pipelines agent)

The `ci-agent` compose profile runs an Azure Pipelines agent that scans the checkout of a
pipeline run with the testcenter, using the scanners as **local programs**
(`SCAN_EXECUTOR=native`, see [ci-mode.md](ci-mode.md)). It needs no Docker daemon.

| Property | Value |
|---|---|
| Docker socket | not mounted, the image has no Docker client |
| Privileges | `privileged: false`, all capabilities dropped, `no-new-privileges` |
| User | not root: `user: AGENT_UID:AGENT_GID` (default 1000:1000) |
| File system | read-only root (`read_only: true`). Everything a job can write is a tmpfs that is gone with every container start, restart included: `/work`, reports (`/opt/testcenter/reports`), staged checkouts (`/opt/testcenter/repos`), the home directory, `/tmp`, and the agent's own directory `/run/azp-agent` |
| Agent program | `/opt/azp-agent` is a root-owned template the job user cannot write; `start.sh` rebuilds `/run/azp-agent` from it at every start. Whatever a job changes in the copy (`run.sh`, binaries, the registration) does not survive the next start |
| Two agents | `ci-agent` (pull request pool, `AZP_POOL`) and `ci-agent-main` (main and Renovate pool, `AZP_POOL_MAIN`), each with its own cache directory; see "Pull request and main agents" |
| One job per start | `AZP_ONCE=true` by default; the restart policy starts the container again for the next job |
| Network | own network `ci-agent-net`, not `devsecops-net`: no route to the registry, the reports server, the ZAP API or the databases of the other profiles |
| Caches | one host directory (`AGENT_CACHE_HOST_DIR_MAIN`), writable for `ci-agent-main` only and mounted **read-only** into `ci-agent`: Trivy and OSV databases, NVD data, NuGet, npm. The only state that survives a restart |
| NVD key | not in the container environment (every job can read it); `start.sh` refuses to start if `NVD_API_KEY` is set. Main jobs hand it over in the secrets file of their scan step |
| Token | `AZP_TOKEN` only from the environment; no process a pipeline step can read has it in its environment (see below) |

Image contents (all pinned by version and SHA256 or SHA512 in `agent/Dockerfile`, checked while building;
base image by digest): Azure Pipelines agent, Trivy, OSV-Scanner, Gitleaks, OWASP
Dependency-Check, sonar-scanner, SonarScanner for .NET (`dotnet-sonarscanner`), .NET SDK 11,
JDK 25 LTS, Node.js 26 LTS, Python from Ubuntu 26.04 LTS. Packages from the Ubuntu archive (git, Python, ...) are
verified by apt; their versions are those of the pinned base image's archive. The image is
for `linux/amd64`; its size is checked below 4 GB.

The image is not built by the public CI workflow (it is large and every pull request would
pay for it). Build it where the agent runs (`docker compose --profile ci-agent build
ci-agent`, or `tests/dotnet_smoke.sh` for a full check).

## Start

1. Create two agent pools in Azure DevOps: one for pull request jobs (for example
   `self-hosted-scanners-pr`) and one for main and Renovate jobs
   (`self-hosted-scanners-main`).
2. Create a personal access token with the scope **Agent Pools (read & manage)** and
   nothing else.
3. Create the cache directory and give it to the agent user:

   ```bash
   mkdir -p agent-cache-main \
     && sudo chown 1000:1000 agent-cache-main   # AGENT_UID:AGENT_GID
   ```

4. Start (the values come from the environment, they are not stored in the repository):

   ```bash
   export AZP_URL=https://dev.azure.com/<organization>
   export AZP_POOL=self-hosted-scanners-pr
   export AZP_POOL_MAIN=self-hosted-scanners-main
   export AZP_TOKEN=<token>
   docker compose --profile ci-agent up -d --build ci-agent ci-agent-main
   ```

   Start only `ci-agent-main` if the project has no pull request jobs, and only
   `ci-agent` if it has no main job; never one agent for both.

`agent/start.sh` stops with a non-zero exit code, before anything is sent to Azure DevOps, if
`AZP_URL`, `AZP_POOL` or `AZP_TOKEN` is missing, the URL is not `https://`, a cache directory is
not writable, the agent template is missing, or `NVD_API_KEY` is set in the environment (see
the table). Set `AZP_DRY_RUN=true` to run all checks and preparations without registering:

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
The agent's own credentials (its registration in `/run/azp-agent`, a tmpfs) can be read by
jobs of the same container, which is one more reason to run only trusted pipelines on a
given agent.

**Accepted limit: the agent's credentials are readable for jobs.** A job runs as the same
user as the agent process and can read the registration data of its own agent. This is
accepted for these conditions, which are all required:

- The registration is short-lived: keep `AZP_ONCE=true` so that every job gets a fresh
  registration and the container starts clean, and use a token that expires soon.
- No pull requests from forks run on the pool (see "Rules for the local agent").
- The agent sits in its own network (`ci-agent-net`) and holds no tracker write credentials,
  no `NVD_API_KEY` and no cloud credentials; pull request jobs run on a separate agent and pool.

### Pull request and main agents

A job can do anything its user can do while it runs, but must not change what a later job
runs. Therefore the agent program is root-owned and read-only, and everything writable is a
tmpfs that is empty again after every container start (`restart: unless-stopped` starts the
same container, but a fresh tmpfs). The only state that survives is the cache directory, and
that is why pull request jobs and main jobs have separate agents and pools, and why the cache is
writable for the main agent only:
`ci-agent` (pool `AZP_POOL`) for pull request jobs, which run foreign code, and
`ci-agent-main` (pool `AZP_POOL_MAIN`) for the main branch and Renovate, which hold the
DefectDojo key and the Renovate token. Do not register both in one pool. Pull requests from
forks do not run on either of them.

#### Read-only scanner cache for pull request jobs

A poisoned scanner database (Trivy, OSV, NVD) could turn later pull request gates green. The
pull request agent therefore mounts the cache directory of the main agent **read-only**
(`/cache:ro`) and runs with `AGENT_CACHE_READONLY=true`:

- A job cannot write into the cache: `touch /cache/trivy/x` fails with "Read-only file system".
- Pull request runs always use frozen databases, with or without a baseline
  (`--skip-db-update --offline-scan`, `--noupdate` without online analyzers, offline OSV
  without download; see `docs/ci-mode.md`). OSV-Scanner's own error exit (for example a
  missing database, which it reports next to an empty result) fails the scan.
- If a database is missing in the cache (`trivy/db/trivy.db`, `xdg/osv-scanner`,
  `dependency-check/odc.mv.db`), `agent/start.sh` stops with a clear message before the agent
  registers (fail closed). It never downloads a database itself. Start `ci-agent-main` and run
  one scan on it first; it fills the shared directory.
- Package caches (NuGet, npm, .NET) of pull request jobs live in the home tmpfs and are gone at
  the next start. The Dependency-Check data is copied there at every start (its database is
  opened for writing), which counts against the memory limit of the container.

## Pipeline step

```yaml
pool: self-hosted-scanners-pr   # pull request jobs; main jobs use the main pool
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

Change the version/checksum pairs in `config/versions.yaml` together and run `make versions` to render `agent/Dockerfile` (the
vendor's release page lists the checksum); a wrong checksum fails the build. Then record the
pair with `python -m scripts.dependency_updates --update-lock` (appends a line to
`agent/versions.lock`; never edit an existing line). The lint job fails for a version that
is not recorded with its checksum, so a Renovate pull request that only raises the version
is red until a person adds the checksum. After a change
of `uv.lock`, regenerate `agent/requirements.lock`:

```bash
uv export --frozen --no-dev --no-emit-project --hashes --no-header -o agent/requirements.lock
```

`tests/test_agent_image.py` fails if the two differ.
