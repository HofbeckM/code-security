# Corporate Root Certificates

Place additional root CA certificates in this directory if the images are built
or run behind a proxy with TLS inspection (a "TLS-intercepting" corporate
proxy). Every `*.crt` file here is added to the trust store of the images
during `docker compose build`:

| Image | Dockerfile |
| ----- | ---------- |
| pipeline runner / arq-worker / scheduler | `deployment/pipeline/Dockerfile` |
| MCP server | `deployment/mcp/Dockerfile` |
| SonarQube | `deployment/sonarqube/Dockerfile` |
| Sonar Scanner CLI | `scanners/sonar-scanner/Dockerfile` |
| OSV Scanner | `scanners/osv/Dockerfile` |
| Dependency-Check (also imported into the JVM trust store) | `scanners/dependency-check/Dockerfile` |

The OSV scanner additionally mounts this directory at runtime
(`SSL_CERT_DIR=/certs`), so new CAs take effect there without a rebuild.

Without the root CA, `apt-get` fails with
`Redirection from https to 'http://...' is forbidden`, and `pip`, `go`,
`npm` or the NVD/OSV downloads fail with certificate errors such as
`x509: certificate signed by unknown authority`, because the proxy re-signs the
TLS connection and the container does not trust the presented certificate.

## Adding a CA

1. Export the root certificate in PEM format (Base64, starting with
   `-----BEGIN CERTIFICATE-----`), one certificate per file.
2. Save it here with the extension `.crt`, e.g. `corporate-root.crt`.
   Use LF line endings.
3. Rebuild the images: `docker compose build` (or `make build`).

Notes:

- Root certificates are public and contain no secrets; they may be committed.
- Without TLS inspection, leave this directory as it is: when it contains only
  this README, the CA steps in the Dockerfiles are no-ops.
- Only `*.crt` files are picked up; other files are ignored (Alpine-based
  builds print a harmless "does not contain exactly one certificate" warning
  for this README).

Export on Windows (PowerShell), replace `My Corporate Root CA` with the subject
of your CA:

```powershell
$c = Get-ChildItem Cert:\LocalMachine\Root |
    Where-Object { $_.Subject -match 'My Corporate Root CA' }
$pem = "-----BEGIN CERTIFICATE-----`n" +
    [Convert]::ToBase64String($c.RawData, 'InsertLineBreaks') +
    "`n-----END CERTIFICATE-----`n"
[IO.File]::WriteAllText("$PWD\deployment\certs\corporate-root.crt",
    ($pem -replace "`r`n", "`n"))
```

Export on Linux/macOS from a running connection:

```sh
openssl s_client -connect pypi.org:443 -showcerts </dev/null 2>/dev/null \
  | awk '/BEGIN CERTIFICATE/{c=""} {c=c $0 "\n"} /END CERTIFICATE/{last=c} END{printf "%s", last}' \
  > deployment/certs/corporate-root.crt
```

The last certificate in the chain presented by the proxy is usually its root
CA; verify it with `openssl x509 -in deployment/certs/corporate-root.crt -noout -subject -enddate`.
