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
- `DOCKER_GID` must be the group id of the Docker socket (`getent group docker`), otherwise
  Trivy image scans cannot reach the daemon.

## Accepted risk: Docker socket mounts

The `trivy` and `arq-worker` services mount `/var/run/docker.sock`. This is the full Docker API,
also with `:ro` (the flag only protects the socket file, not what can be done through it): a
process in these containers that is compromised can start privileged containers and take over
the host. The mounts stay because Trivy image scans (local daemon source) and the worker's
`docker run` of the SonarScanner container need them. Mitigations in place: both containers
have no published ports, scan only repositories configured by the operator, and Trivy itself now
runs as an unprivileged user. Do not expose these services to untrusted networks, and do not
add more services with a socket mount. A socket proxy with a restricted API or rootless
Docker would remove the risk; both are out of scope for the current version.
