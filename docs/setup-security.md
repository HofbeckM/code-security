# Credentials and network access

For a complete local ARQ installation with persistent DefectDojo on Windows,
see the [WSL deployment notes](local-wsl.md).

Root Docker build contexts use an allowlist in `.dockerignore`. Local env files,
credentials, cloned repositories, reports, runtime data and backups are excluded,
including registry credentials under `deployment/trivy/docker/`. Public CA
certificates under `deployment/certs/` remain available to image builds; private
key files are excluded. Keep installation-specific credentials outside Git and
the build context even when using a remote Docker builder.

Run `uv sync --frozen --all-extras`, then initialize a fresh installation:

```sh
uv run python -m scripts.setup_env --output .env.local
# For production use a separate output and secrets directory:
# uv run python -m scripts.setup_env --output .env.prod --secrets-dir secrets-prod
```

This generates independent random PostgreSQL, Faraday, Redis, ZAP, MCP and
Airflow credentials. The env file and reports login file are owner-readable
(mode 0600). Existing destinations are refused; this command never rotates an
existing database password. Store credentials in your password manager and keep
these files out of version control. `openssl` is required for the nginx hash.

`POSTGRES_PASSWORD`, `FARADAY_DB_PASSWORD`, `FARADAY_PASSWORD`, `REDIS_PASSWORD`
and `ZAP_API_KEY` have no Compose fallback: `${NAME:?...}` rejects unset/empty
values. Compose interpolates all service definitions, including inactive
profiles, so initialize all five values even in a lite deployment. Make startup
targets additionally reject short/example values. Direct Compose calls enforce
presence; operators remain responsible for choosing strong values. A user name
such as `sonar` or `postgres` is not a password and can retain its default.

For an existing deployment, preserve its current credentials, add missing values
and follow each application's password rotation procedure. Changing an env file
does not change a password already stored in PostgreSQL or Faraday. SonarQube's
vendor first-login admin password must still be changed during initial setup;
keep it loopback-only until that step is complete.

## Reports

nginx itself requires HTTP Basic authentication for reports, directory indexes
and errors. Only the exact `/health` endpoint is public and returns a fixed
string. `REPORTS_HTPASSWD_FILE` points to the generated hash file; a missing file
fails the bind mount instead of silently creating a directory. The generated
login is in `secrets/reports-login.txt`. The hash, plaintext login and environment
file are all **0600**; the credentials directory is **0700**. nginx runs as
`SCANNER_UID:SCANNER_GID`, matching the deployment user, with only its temporary
cache writable. The generator records a non-root caller's UID/GID automatically.
Initialize as that deployment user. If root created existing files, assign their
ownership to the configured non-root deployment account and keep mode 0600;
do not make the hash world-readable. For older setups, change the existing hash
file from 0644 to 0600 before restarting the reports profile. Windows operators
must also restrict the host files through their filesystem ACLs. The optional
profile must not be enabled until the credential file exists.

Setup prints a constant completion message; it never prints credentials or their
custom storage paths. CodeQL's earlier log warning referred to a path expression,
not a printed password. No alert is dismissed or suppressed by this change.

Local ports default to `127.0.0.1`. Existing `LOCAL_BIND_ADDRESS` is an explicit
operator override; setting it to `0.0.0.0` broadens exposure. Production access
requires TLS on the reverse proxy; HTTP Basic authentication must not cross an
untrusted network without TLS. The proxy is an additional boundary, while nginx
now checks credentials itself. Same-origin access, sandboxed HTML, no-store and
protected error headers remain enforced. Keep access restricted: reports contain
source paths and vulnerability details.

## ZAP and Docker

The ZAP API binds only to `127.0.0.1` **inside its container**, with an exact
loopback API allowlist and a required key. Its local host-port mapping is removed.
The broker runs the fixed scanner script inside ZAP, where loopback remains
reachable. Other containers cannot directly drive its API. The health probe
reads the key from the container environment and sends it in a header.
The scan wrapper also authenticates with a header and omits request exception
details from diagnostics. It uses IPv4 loopback, serializes access to the
automation daemon and creates a separate named session per target run. The
daemon is reserved for automation; do not share its session with interactive
work. Reports are written only after passive processing completes. Failed scan
starts, unavailable status/alerts and incomplete configured authentication fail
the scan instead of producing an empty success report. Session files stay under
ZAP's writable home; retain the generated reports for durable history.

Worker and Trivy have no Docker socket. Only the semantic Unix broker has host
daemon authority. It is more restrictive than an HTTP socket proxy that allows
arbitrary container creation. See [Docker isolation](docker-isolation.md) for its
closed operations, resource/disk budgets and remaining trusted-host boundary.

## Personal MCP tokens and audit files

`make mcp-token-create NAME=alice ROLE=triage DAYS=90` writes the credential to
`data/token-exports/alice.txt`, never to stdout or container logs. The export is
0600 in a 0700 directory. Copy it securely into the client or password manager,
then delete the plaintext export. A second creation refuses an existing export;
the native CLI also accepts `create --output <fresh-path>`. Token listing shows
only metadata; the server database contains hashes. Existing credentials remain
valid until expiration or explicit revocation.

Audit files and their rotated backups now use 0600, as do shared run/config
locks. Every participating service must run as the deployment UID. Before an
upgrade, assign any legacy root-owned lock/audit files to that account; do not
broaden their permissions. Windows operators must enforce equivalent host ACLs.
CI diagnostics use fixed messages instead of credential names, paths or values.
