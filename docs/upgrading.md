# Upgrade procedure

Versions reviewed on 2026-12-01 are recorded in `config/versions.yaml` and
`uv.lock`. Use the latest supported stable release; prereleases are excluded.
Vendor application images retain their vendor-tested dependency sets.
The follow-up review on 2026-12-09 updates SonarQube to 26.12, Alpine to 3.25,
Trivy to 0.77 (including the verified agent binary), the Ubuntu 26.04 digest and
the setup-uv Action. The remaining pins retain their recorded review history.

## PostgreSQL 16 to 18

The new installation uses PostgreSQL 18.7, the newest PostgreSQL major supported
by SonarQube Community Build 26.12. PostgreSQL 19 is therefore intentionally not
selected. See the [vendor database requirements](https://docs.sonarsource.com/sonarqube-community-build/server-installation/installing-the-database).

PostgreSQL 18 changed the official image's volume layout. Compose now mounts
new `postgresql18_data` and `faraday_postgres18` volumes at
`/var/lib/postgresql`. Old PostgreSQL 16 volumes are neither reused nor deleted.
Starting an existing deployment directly with the new files creates empty
databases, so migrate deliberately before switching it over:

1. Stop scan producers and application containers while keeping the old
   PostgreSQL 16 database containers running.
2. Make verified logical dumps of both databases, including ownership/roles
   needed for restoration. Preserve the old Compose files, pinned images and
   named volumes for rollback.
3. Start only the new PostgreSQL 18 services with the new volumes. Restore
   the dumps and verify record counts, ownership and application access.
4. Start the new application images. Review Faraday's migration output and
   complete SonarQube's documented database upgrade step if requested.
5. Check login, existing workspaces/projects, a test scan, ticket sync and
   background maintenance before resuming producers.

No migration or production volume deletion is performed by CI or by this PR.
Do not use `make down-clean` during an upgrade.

## Faraday 5.26

Obsolete 5.22 patches are removed. A validated entrypoint hook refreshes Redis
credentials for the server and explicit commands. Exactly one `faraday-beat`
scheduler runs alongside the worker. The pinned upstream image was inspected: it contains Celery 5.4.0, Kombu 5.4.2
and redis-py 7.1.0, outside Celery's `redis<6` extra constraint. The wrapper
installs redis-py **5.3.1** into `/src/.venv`; its build prints all three versions
and refuses redis-py >=6. This repairs a measured dependency incompatibility;
it does not prove that redis-py caused every previous CLOSE_WAIT leak. The
worker watchdog remains enabled.

## Verification

```sh
uv sync --frozen --all-extras
make check
make build
make up-lite
make e2e
```

The integration workflow uses disposable databases and generated test passwords,
standard Linux runners and no deployment credentials. The large CI agent image
is built separately from the normal image matrix. Passing source scans does not
prove every optional deployment or every upstream image has zero findings; keep
the scanner scope and runtime results with the review.
