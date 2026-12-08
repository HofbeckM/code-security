# Choose ARQ or Apache Airflow

ARQ remains the lightweight default. Choose Airflow explicitly for the same
configured scans, UTC schedules, reports, tracker synchronization and run history:

```sh
# Initialize credentials once; preserve existing installations' passwords.
uv run python -m scripts.setup_env --output .env.local
make ORCHESTRATOR=airflow build
make ORCHESTRATOR=airflow up-local
make ORCHESTRATOR=airflow status
make ORCHESTRATOR=airflow down-local
```

Use the same `ORCHESTRATOR` selection for every lifecycle command. The opt-in
`docker-compose.airflow.yml` overlay disables ARQ's service, preventing duplicate
schedules, and sets MCP dispatch to Airflow. Direct Compose callers append this
overlay after the base and the local/production overlay. Do not explicitly enable
the `arq-inactive` profile. Returning to ARQ requires stopping the Airflow stack
first; persistent Airflow metadata/logs are retained.

The Airflow 3.4.0 Python 3.12 base has a literal tag and digest in its Dockerfile
and `config/versions.yaml`. Its runtime is installed in a clean virtual environment,
so optional providers preinstalled in the base image cannot introduce dependency
conflicts. The environment is independently hash-locked
in `deployment/airflow/requirements.txt`, generated from `requirements.in`:

```sh
uv pip compile --python-version 3.12 --generate-hashes --no-emit-index-url \
  deployment/airflow/requirements.in -o deployment/airflow/requirements.txt
```

Dependabot owns that pip directory. Keep image/core versions aligned when
updating the lock. The scanner environment still comes from the main `uv.lock`;
Airflow cannot silently change ARQ's Redis constraints or the scanner SDKs.
The image build runs `uv pip check` against the Airflow environment and fails on
inconsistent requirements.

## Services and access

The overlay uses a separate PostgreSQL database, an idempotent init job,
API server, scheduler with LocalExecutor and the required DAG processor. UI/API
bind to `127.0.0.1:8080` (`AIRFLOW_PORT` changes only the port). FAB authentication
is enabled; init creates the named operator from `AIRFLOW_API_USER` and
`AIRFLOW_API_PASSWORD` without putting its password in command arguments. No
anonymous/default admin login is enabled. Re-running init does not reset an
existing account's password. Rotate that account through Airflow administration.

All components run without root, capabilities or Docker sockets; root filesystems
are read-only. Only logs, scanner source/report/data paths and temporary storage
are writable. The scheduler calls the semantic broker through its private Unix
socket. Budget additional RAM for the three Airflow services (default maximum
2 GiB each), PostgreSQL, logs and scanner work; use the central env limits.
`AIRFLOW_PARALLELISM` defaults to 3; each repository DAG allows one active run.

DAGs come from `config/repositories.yaml`. Repository schedule overrides the
custom schedule, then the global schedule, just as with ARQ. Catch-up and task
retries are disabled to avoid unexpected historical/repeated scans. Disabled
repositories do not create DAGs. Removing/renaming a repository does not delete
old Airflow metadata; retire the stale DAG in the UI. The execution entrypoint
checks that the repository is still enabled before scanning.

MCP `start_scan` dispatches its existing run ID and validated scan options through
the Airflow 3 API; a cancelled queued record is skipped. Unknown conf fields,
commands, paths and untyped options are rejected. Failed/partial scanner runs
fail the Airflow task. Status/log queries use the shared CodeAnalytics run history.
`get_system_status` shows Airflow health. ARQ restart/data-deletion queue commands
fail explicitly in Airflow mode: use Compose for service restarts and the normal
operator data-retention procedure. Restarting a scheduler is not a clean way to
cancel running scans; let them finish or mark an interrupted run for review.

Airflow DAG authors and the initial Admin operator are trusted administrators,
not untrusted repository contributors. Before a production rollout, use a
separate least-privilege API account for MCP, TLS and your organization's FAB/SSO
policy, validate on the target host and back up the Airflow database. The example
is single-host orchestration, not tenant isolation. Official references:
[Airflow Docker](https://airflow.apache.org/docs/apache-airflow/stable/howto/docker-compose/)
and [auth managers](https://airflow.apache.org/docs/apache-airflow/stable/core-concepts/auth-manager/index.html).
