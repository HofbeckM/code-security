# Configuration guide

Start here when changing the installation. Keep credentials in the ignored
`.env.local` / `.env.prod` files or private secret files; never put them in YAML.

| Setting | Authoritative file | Apply / validate |
|---|---|---|
| Images, tool versions, checksums, Actions, local toolchain | [`versions.yaml`](versions.yaml) | `make versions`, `make versions-check` |
| Who opens dependency updates, schedules, groups and limits | [`dependency-updates.yaml`](dependency-updates.yaml) | `make deps-config`; CI checks generated files |
| Repositories, scanners, trackers, schedules and quality gates | [`repositories.yaml`](repositories.yaml) | Examples document every field; restart the ARQ worker after changes |
| Credentials, profiles, ports, users, queues, memory limits | [`.env.example`](../.env.example) copied to `.env.local` / `.env.prod` | `docker compose --env-file ... config -q` |
| Service topology and secure runtime defaults | [`docker-compose.yml`](../docker-compose.yml), local/prod overlays | Both overlays are validated by CI |
| Scanner rules and justified exceptions | [`scanners/`](../scanners) | Scanner-specific config directories; regression tests |
| Report UI headers and HTML isolation | [`deployment/nginx/reports.conf`](../deployment/nginx/reports.conf) | Full-stack CI checks CORS, CSP, MIME safety and error responses |
| Allowed Docker operations, local images, snapshots and Sonar limits | [`docker-broker.yaml`](docker-broker.yaml) | Restart docker-broker; see [Docker isolation](../docs/docker-isolation.md) |
| TLS proxy and trusted certificate authorities | [`deployment/proxy/`](../deployment/proxy), [`deployment/certs/`](../deployment/certs) | See their installation guides |
| Branch rules, collaborators, Actions policy and spending budgets | [Repository settings guide](../docs/repository-settings.md) and GitHub settings | Maintainer-only; account budgets cannot be enforced by repository files |

## Version changes

Edit `versions.yaml`, then run `make versions` and `make check`. Dockerfiles
retain literal `FROM name:version@sha256:...` references so Dependabot can read
them directly, including `agent/Dockerfile`. The generator does not fetch or
execute anything from the network and never changes lockfile dependency ranges.

For a Dependabot image PR, review its image/tag/digest, then run:

```sh
make versions-import FILE=deployment/sonarqube/Dockerfile
make check
```

This imports that reviewed Dockerfile pin into the central manifest and updates
matching references elsewhere. CI deliberately fails on a stale manifest; a bot
PR cannot silently overwrite a reviewed central pin. Agent binary upgrades also
need a vendor checksum and an append-only `agent/versions.lock` entry. Python
packages use `uv lock --upgrade`; export `agent/requirements.lock` afterwards as
documented in [ci-agent.md](../docs/ci-agent.md).

New external Docker base images, Compose images and Actions must also be listed
in the central manifest. The check rejects floating tags, missing image digests
and unmanaged dependencies. Local Docker stages and locally built Compose image
tags are allowed; they do not represent downloads from an upstream registry.

Image digests identify upstream images. Locally built application images cannot
have a reproducible registry digest before they are built and published; their
Compose tags remain controlled through `IMAGE_PREFIX` / `IMAGE_TAG`.

## Safe defaults

Local published services bind to `127.0.0.1`. Set `LOCAL_BIND_ADDRESS` explicitly
only for an intentionally shared development installation. Production binds
to loopback and uses the documented TLS reverse proxy. Runtime memory limits
are centrally adjustable through the environment file; their existing defaults
are kept in the production overlay.

`trackers.default: []` disables ticket synchronization. Use it for standalone
self-scans. Keep `trackers.github.allow_public_repositories: false` for normal
security scanning so findings are not accidentally published as public issues.

Repository names become directory names and must begin with a letter or digit,
followed by letters, digits, dots, underscores or hyphens (64 characters maximum).
Directory names must be unique, ignoring case. Reloading the configuration drops
deleted repositories and quality gates instead of retaining their previous values.

The optional report UI is same-origin only. HTML reports are sandboxed static
documents; embedded scripts and forms are disabled. Keep it on loopback or behind
an authenticated reverse proxy. These headers do not add authentication to the UI.

See [repository architecture](../docs/architecture.md),
[upgrade procedure](../docs/upgrading.md), and
[known limitations](../docs/known-limitations.md).

Trivy keeps TLS verification enabled. Install internal root certificates through
`deployment/certs/` instead of disabling certificate validation. The Python Redis
client stays at 5.3.1 because the current ARQ release requires `redis<6`; it is the
only installed Python package below its newest upstream major release.
