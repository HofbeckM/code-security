# Local ARQ deployment on Windows and WSL2

Run the Docker CLI and Compose from the same WSL distribution. Keep the Git
checkout wherever the editor needs it, but place runtime config, secrets, cloned
repositories, reports and data on the distribution's Linux filesystem. Windows
mounts do not provide the same ownership and mode semantics as Linux paths.
Use the deployment account's UID/GID for every shared bind mount, restrict the
runtime directory to 0700 and credential files to 0600, and restrict Windows-side
credential copies with ACLs. Never commit workstation overlays or credentials.

Initialize fresh credentials as described in [setup security](setup-security.md).
Use the existing base and local Compose files plus a private override for absolute
Linux runtime paths. Set `COMPOSE_PROFILES=mcp,sonarqube,dependency-check,zap,reports`
when all optional scanners and the reports server are required. ARQ is the
default; do not append the Airflow overlay for an ARQ deployment.

Keep all published ports on `127.0.0.1`, remove database host ports when they are
not needed, and retain the existing non-root users, read-only filesystems and
semantic Docker broker. Determine `DOCKER_GID` from the daemon socket in WSL;
only the broker gets socket access. Match `SONAR_SCANNER_IMAGE` to the scanner
image actually built or pulled for the deployment. Enable a scanner in both the
Compose profiles and the central `global.scanners` / repository `scan_types`.
ZAP's deployment URL must name an explicitly authorized local application.

## Persistent DefectDojo

Deploy the open-source edition from a pinned release of the
[official DefectDojo Compose configuration](https://docs.defectdojo.com/get_started/open_source/installation/)
in a separate Compose project. The file under `tests/e2e/` is a disposable test
fixture and is not the persistent installation. Generate independent database,
application, encryption, cache and administrator credentials; retain the database
and media volumes. Complete the initializer before enabling the pipeline.

Expose only the Dojo web endpoint on loopback. A shared private Docker network
lets CodeAnalytics use Dojo's internal service name instead of a Windows host
port. The broker verifies network ownership before starting SonarScanner. If an
operator creates the shared network explicitly, label it accordingly:

```sh
docker network create \
  --label com.docker.compose.project=<codeanalytics-compose-project> \
  --label com.docker.compose.network=devsecops-net \
  <private-network-name>
```

Set `NETWORK_NAME` to that network and reference it as an external network in the
private overlays for both projects. Attach only the Dojo web frontend to it;
Dojo's database and cache stay on its own network. Do not remove and recreate an
in-use network to change labels. Start with a correctly labelled network or move
the operator-owned services to a new one without deleting data volumes.

Create a separate non-administrator pipeline user limited to the intended
product, then configure `DEFECTDOJO_URL`, `DEFECTDOJO_API_KEY` and
`trackers.default: [defectdojo]`. See [branch isolation and permissions](defectdojo-integration.md).
The administrator username and password belong in the operator's private
runbook/password manager. The URL itself does not imply a default login.

Keep GitHub issue synchronization disabled until a private issue repository and
its scoped token are available; a public source repository is still a valid scan
target. Do not reuse source-control credentials or GitHub App private keys for
the pipeline.

## MCP and reports

Create personal read/triage/admin tokens with the existing token CLI. Use the
least privileged role needed by each client. Configure Codex's Streamable HTTP
server with a credential helper; the helper emits a JSON map of HTTP headers:

```toml
[mcp_servers.codeanalytics]
url = "http://127.0.0.1:8765/mcp"
http_headers_helper = 'powershell.exe -NoProfile -NonInteractive -File C:/private/get-codeanalytics-headers.ps1'
startup_timeout_sec = 30
tool_timeout_sec = 120
```

The helper should load a credential protected for the current Windows user, for
example with DPAPI, and output only the `Authorization` header JSON. Do not put
the token in TOML, command arguments or logs. Verify the registration with
`codex mcp get codeanalytics`, then test real tool calls and authorization.
See the [Codex MCP documentation](https://developers.openai.com/codex/mcp/).
Keep `MCP_EXCLUDED_TOOLS=sonarqube` unless the concrete analyzer license permits
sharing its output with an AI client.

The reports server requires its own generated login. `/health` is public;
directory listings and report files must reject unauthenticated requests. Treat
all reports as private and preserve their sandbox/no-store response headers.

## Verification and maintenance

Validate the merged Compose configuration without logging its expanded secrets.
Build the required images, check service health, then verify the real scanner,
tracker, scheduler and MCP interactions. The E2E suite owns temporary containers
with the same scanner names as the persistent stack: stop the worker and remove
only those scanner containers before the test, then recreate them afterwards.
Never remove the persistent data volumes. Reuse scanner databases only when
images, ownership and cache formats are compatible.

Record the scanned commit, selected scanners, failed steps and tracker import
counts. A successful partial scan is not evidence that every scanner ran. The
optional Trivy image scan and source scan can be verified separately; preserve
the image reference/digest and test the broker's archive path for local images.

Back up both databases, Dojo media and private configuration before upgrades;
verify a restore into new isolated volumes. Restart services and verify that
tokens, findings, reports and schedules persist. Use Compose `stop`/`start` for
routine operation. Follow [upgrading](upgrading.md) and [backup](backup.md) before
changing database images or deleting any state.
