# Credentials and network access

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
login is in `secrets/reports-login.txt`. The hash file must be readable by the
nginx container user (0644 is sufficient for its generated high-entropy password).
The plaintext login remains 0600. The optional profile must not be enabled until
the credential file exists.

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

Worker and Trivy have no Docker socket. Only the semantic Unix broker has host
daemon authority. It is more restrictive than an HTTP socket proxy that allows
arbitrary container creation. See [Docker isolation](docker-isolation.md) for its
closed operations, resource/disk budgets and remaining trusted-host boundary.
