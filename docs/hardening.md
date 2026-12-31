# Container hardening

## What is pinned and restricted

- **Digest pins.** Every `FROM` in `scanners/*/Dockerfile` and `deployment/*/Dockerfile`, every
  third-party `image:` in `docker-compose.yml` and the default `SONAR_SCANNER_IMAGE` carry
  `name:tag@sha256:...`. The tag stays for readability, the digest decides. To update, resolve
  the new digest with `docker buildx imagetools inspect <name:tag>` and replace both parts.
  `tests/test_hardening.py` fails if an unpinned base image is added.
- **Read-only source tree.** The scanner containers mount `repos/` read-only (`./repos:/scan:ro`);
  the SonarScanner container gets the checkout with `:ro` and writes its working files to
  `/tmp/.scannerwork` (`-Dsonar.working.directory`).
- **Unprivileged scanners.** The trivy, osv-scanner, gitleaks, dependency-check and zap
  containers run as `SCANNER_UID:SCANNER_GID` (default `1000:1000`, set both to the owner of
  `reports/`, i.e. `id -u` / `id -g` of the deploy user). The writable places of the images
  (Trivy cache `/cache/trivy`, OSV cache `/cache/osv-scanner`, the Dependency-Check data
  directory and ZAP's home `/zap/home`) are world-writable inside the image, so any UID works;
  ZAP is started with `-dir /zap/home` for that reason.
- **Report directories are created on the host.** Before a scanner runs, the executor creates
  `reports/<project>/<scanner>/` as the host user with mode `0777`. No `docker exec -u 0` is
  needed any more, and the files written by the containers can be removed by the next run
  (`--ci` empties the report directory at the start).
- **Secrets stay out of the argument list.** The SonarQube token is passed as `SONAR_TOKEN` in
  the environment (`docker run -e SONAR_TOKEN`, no value on the command line). The
  Dependency-Check wrapper hands the NVD key to the scanner through a property file with mode
  `0600` that is removed on exit; the key is never logged.
- **Upstream configuration is loaded.** `TRIVY_CONFIG` and `GITLEAKS_CONFIG` point to
  `scanners/trivy/config/trivy.yaml` and `scanners/gitleaks/config/gitleaks.toml`
  (for gitleaks the mounted copy in `/config`).

## Migration notes

The pipeline image retains Node and the installed depcheck scanner, but removes
npm/npx/corepack after the build. Runtime scans use the installed CLI directly;
installing project packages belongs in an isolated build environment. This
removes unused package-manager dependencies from the worker and broker without
hiding their remaining installed packages from image scans.

The depcheck runtime uses `deployment/pipeline/node/package-lock.json` with
`npm ci --ignore-scripts`. Its targeted minimatch override uses the modern
patched release; `cli.js` adapts its named function to depcheck's older callable
API in that CLI process. Installed third-party sources are not modified. The
runtime smoke test checks JS, TypeScript, JSX and gulp plugin matching without
network access or npm/npx. Dependency updates for this lock are managed through
the `pipeline-node` area of `config/dependency-updates.yaml`; an upgrade must
pass the adapter and scanner behavior checks.

- Report directories left behind by earlier root containers belong to root. Fix once with
  `sudo chown -R "$(id -u):$(id -g)" reports` (or remove the affected project directory).
- The trivy cache moved to the volume `trivy_cache_scanner` (mounted at `/cache/trivy`, writable
  for any `SCANNER_UID`). The old `trivy_cache` volume is not used any more and is not removed
  automatically; the vulnerability database is downloaded again on the first run.
- The OSV database lives in the volume `osv_cache_scanner` (`/cache/osv-scanner`), the
  Dependency-Check data in `dependency_check_data`. A volume that an earlier run filled as
  another user keeps its owner: with a changed `SCANNER_UID` remove that volume once (or
  `chown` its content), the databases are downloaded again.
  Volume ownership is decided when the volume is first filled: check with
  `docker run --rm -v <volume>:/d alpine ls -ln /d` which UID owns it, and remove it after
  changing `SCANNER_UID`/`SCANNER_GID` (never remove volumes whose data you cannot download
  again).
- Registry credentials for image scans are mounted at `/scanner/.docker` (`DOCKER_CONFIG`).
- `DOCKER_GID` must match the group that owns the actual Docker socket
  (`stat -c %g /var/run/docker.sock`). Only the broker receives that group;
  Trivy receives exported local image archives instead of daemon access.

## Docker host boundary

The default worker and Trivy no longer mount the host Docker socket. A private,
semantic broker validates the finite scanner/status operations, scopes container
identities to this Compose project and owns all temporary Sonar mounts. Local
images reach Trivy as read-only archives. See [Docker isolation](docker-isolation.md)
for policy, migration and adversarial/runtime checks.

Only docker-broker retains full host Docker API authority, including with a
read-only socket mount. Keep its Unix socket private and its code/policy
immutable. Broker or daemon compromise can still affect the host; a dedicated
or rootless Docker host adds another boundary for hostile workloads.

## Production acceptance

Passing CI is evidence for its tested Linux/Compose setup, not approval of an
existing production installation. Before enabling scan producers:

1. Review the current PR's checks, security alerts and
   [known limitations](known-limitations.md). A skipped or stubbed integration
   is not a successful live integration. Test the actual Azure registration,
   .NET build profile, tracker permissions and private registries you will use.
2. Verify Docker/Compose prerequisites, application-directory ownership and
   broker policy using the [isolation migration guide](docker-isolation.md).
   Keep the broker's socket and the Docker host restricted to trusted operators.
3. Generate installation-specific passwords and tokens, restrict their scopes,
   and configure TLS and authentication before exposing an endpoint. Keep raw
   reports private: they contain source paths and security findings.
4. Back up application databases, media, configuration and required secrets;
   restore into a separate instance and verify application access and findings.
   The [DefectDojo backup helper](backup.md) covers DefectDojo only. Follow the
   [database upgrade procedure](upgrading.md) for SonarQube and Faraday, and
   preserve the previous images and volumes for rollback.
5. Run representative source/image scans, inspect normalized findings and
   failing quality gates, verify restart/recovery, and measure disk, memory and
   concurrent-job limits under the intended load. Monitor failed scans, database
   freshness and free space; define who reviews alerts and updates dependencies.

These are deployment acceptance steps. They do not claim that a production
rollout, restore drill or every optional external integration has already run.
