# Docker isolation

The default Compose worker, Trivy and MCP server have no host Docker socket.
The worker runs as `SCANNER_UID:SCANNER_GID` with a read-only image, no Linux
capabilities, `no-new-privileges`, PID/CPU/memory limits and a temporary home.
Application code comes from the image. Only repository, report and run-history
directories are writable; configuration is read-only.

`docker-broker` is the single trusted component with daemon access. It listens
only on a Unix socket in a dedicated named volume. The worker mounts that
volume read-only: it can connect but cannot replace the listener. There is no
TCP listener, published port or general Docker API forwarding.

| Operation | Enforced boundary |
| --- | --- |
| Scanner execution | Fixed programs/options; Compose project and service labels; inspected immutable container ID; forced non-root UID/GID. Root, privileged, host-network and host-PID scanners are rejected. |
| Status | Only fixed installation services; only state, start time and health fields. No environment, mount or credential metadata is returned. |
| Local image scan | Explicit namespaces and size limit in `config/docker-broker.yaml`. Immutable image ID is exported as a temporary archive; Trivy mounts only the archive volume read-only. Other references use their registry. |
| Sonar | Operator-configured image/server, immutable image ID, private source snapshot and work subdirectories of a named volume. No caller-selected image, entrypoint, Docker flags, environment or host bind path. |
| Worker restart | Existing authenticated MCP/Redis request and worker `SIGTERM`; no Docker restart API is exposed. |

The closed JSON schema bounds names, filenames, URLs, timeouts and message
sizes. Unknown operations/fields fail closed. Logs omit request bodies and
tokens. Concurrent operations are bounded, with capacity reserved for health
probes. Source snapshots use directory descriptors and `O_NOFOLLOW`; root
symlinks, special files and size/file-count overflows are rejected. Internal
symlinks remain links and are never followed while copying. The worker cannot
race a checked path into a privileged host bind: Sonar only mounts broker-owned
named-volume subdirectories, never the worker's mutable host paths.

Sonar source is read-only; only its own work subdirectory is writable. The
mounts disable image-to-volume copying so Docker preserves the broker-created
subdirectories and their configured UID/GID ownership. The broker reads
`report-task.txt` without following links and returns it for the
existing own-analysis verification/export. Timed-out Sonar containers and
temporary snapshots/archives are removed. Trivy does not mount the private
Sonar work volume.

Sonar's temporary cache is non-executable. Java and Node come from the pinned
scanner image; JRE and Node auto-provisioning are disabled. A custom scanner
image must supply compatible Java and Node binaries on its `PATH`. The runtime
smoke fixture includes Python and JavaScript so these restrictions are exercised
by real analyzers.

## Configuration and migration

- Require Docker Engine **26 or newer** (named-volume subpaths) and a current
  Compose plugin. CI uses the standard GitHub runner's Docker Engine.
- Set `SCANNER_UID`, `SCANNER_GID` and `DOCKER_GID` in the installation's `.env`
  file. The first two identify the owner of `repos`, `reports` and `data`;
  only the broker receives the host socket's group.
- Migrate older root-owned application directories to that UID/GID before
  starting the worker. Do not change database-volume ownership or open access
  to credentials. The worker no longer mounts the whole installation folder.
- Manage local image namespaces, concurrency, timeout, snapshot limits and
  Sonar resources in `config/docker-broker.yaml`, then restart the broker.
  Add a custom `IMAGE_PREFIX` namespace explicitly; wildcards are not allowed.
- `SONAR_HOST_URL`, `SONAR_SCANNER_IMAGE` and `NETWORK_NAME` remain operator
  settings. The network and private work volume must belong to this Compose
  project. The default scanner image is digest-pinned; a configured local image
  is resolved to its immutable ID. Tokens travel only via private RPC and the
  process environment, never command arguments.
- Rebuild/recreate the worker, Trivy and broker together. No paid component is
  needed. `HOST_PROJECT_ROOT` is no longer needed for the default worker.
  Direct `docker` execution remains available for an operator's host CLI with
  that user's existing Docker authority; the Compose worker uses `broker`.

## Verification and trust

Unit tests cover forbidden commands/mounts/privilege flags, foreign projects,
immutable IDs, symlinks, special files, bounded snapshots, local exports and
Unix framing. Full-stack CI runs the real source scanners through the broker,
scans a local-only image, checks rejected requests and performs a real
SonarQube CLI analysis and own-task export. It checks the worker's UID/socket.

The broker remains trusted code with full host-daemon authority. A read-only
socket mount does not reduce that authority. Broker/daemon/kernel compromise
is outside this API boundary; a dedicated or rootless Docker host adds another
boundary for hostile workloads. Scanners still share installation source/report
mounts, so this is not per-tenant data isolation. Verify production host
prerequisites and existing data ownership before rollout; CI is disposable.

Docker references: [volume subdirectories](https://docs.docker.com/engine/storage/volumes/),
[Engine 26 support](https://docs.docker.com/engine/release-notes/26.0/),
[daemon security](https://docs.docker.com/engine/security/).

## Disk budget and alerting

The default broker policy permits 3 concurrent operations and image archives up
to 2 GiB each: reserve **6 GiB** for simultaneous image exports alone. Also reserve
space for scanner caches, Docker layers, report retention and Sonar snapshots
(up to 128 MiB per concurrent snapshot). Monitor the Docker data filesystem and
the `docker_broker_images` volume; alert before free space falls below that export
budget plus the host's normal operating margin. For a smaller host reduce
`max_concurrent` / `max_image_bytes` in `config/docker-broker.yaml`. Cleanup runs
after each export, including failures; disk exhaustion must fail the scan, never
be interpreted as a clean result. Do not remove active archive files manually.
