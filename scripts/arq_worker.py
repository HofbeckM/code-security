#!/usr/bin/env python3
"""
ARQ Worker - automatic, scheduled scans per repository.

Reads the cron schedules from config/repositories.yaml
(schedule.default / schedule.custom_schedules, see
ConfigManager.get_schedule_for_repo) and registers a separate arq cron job
for every enabled repository. Each job runs the existing scan workflow
(scripts.scan.scan_project incl. ticket tracker sync).

Starting the worker (requires a running Valkey/Redis instance, see
docker-compose.yml service "valkey"):
  arq scripts.arq_worker.WorkerSettings
  # or:
  make worker

Health check:
  arq --check scripts.arq_worker.WorkerSettings

Manually enqueue a single scan (e.g. for testing) without waiting for the
next cron time - requires a running worker:
  python scripts/arq_worker.py enqueue my-app
"""

# Project imports deliberately follow the sys.path bootstrap below so the
# script can also be run directly (not only as a module).
# pylint: disable=wrong-import-position

import asyncio
import json
import os
import shutil
import signal
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import ClassVar

from arq import create_pool, cron
from arq.connections import RedisSettings
from dotenv import load_dotenv

load_dotenv()

sys.path.insert(0, str(Path(__file__).parent.parent))

from scripts import scan_runs, worker_control
from scripts.config_manager import get_config
from scripts.docker_broker.client import BrokerError
from scripts.docker_broker.client import request as broker_request
from scripts.scan import REPORTS_DIR, REPOS_DIR, find_repo_config
from utils.helpers import setup_logging

logger = setup_logging("arq-worker")

ARQ_REDIS_URL = os.getenv("ARQ_REDIS_URL", "redis://localhost:6379/1")
ARQ_MAX_JOBS = int(os.getenv("ARQ_MAX_JOBS", "3"))
# A complete repo run (all scanners incl. SonarQube processing and the
# ticket sync) measurably takes 15-25 min; Dependency-Check alone may run up to
# DC_TIMEOUT=3600s. 1800s cut the job off midway.
ARQ_JOB_TIMEOUT = int(os.getenv("ARQ_JOB_TIMEOUT", "7200"))


# ==========================================================================
# Cron expression (5 fields, as in config/repositories.yaml) -> arq kwargs
# ==========================================================================


def _parse_cron_field(expr: str, min_val: int, max_val: int) -> set[int] | None:
    """
    Parses a single standard cron field.

    Supports: '*', '*/n', 'a', 'a-b', 'a-b/n' and comma-separated lists of them.
    Returns None for '*' (arq convention for "every value").
    """
    if expr == "*":
        return None

    values: set[int] = set()
    for part in expr.split(","):
        step = 1
        base = part
        if "/" in part:
            base, step_str = part.split("/", 1)
            step = int(step_str)

        if base == "*":
            lo, hi = min_val, max_val
        elif "-" in base:
            lo_str, hi_str = base.split("-", 1)
            lo, hi = int(lo_str), int(hi_str)
        else:
            lo = hi = int(base)

        values.update(range(lo, hi + 1, step))

    return values or None


def cron_expr_to_kwargs(expr: str) -> dict:
    """
    Converts a 5-field cron expression (minute hour day month weekday,
    as used in config/repositories.yaml) into keyword args for
    arq.cron.cron().

    Standard cron numbers weekdays 0/7=Sunday, 1=Monday ... 6=Saturday.
    arq follows the Python convention (0=Monday ... 6=Sunday), so they
    are converted here.
    """
    fields = expr.split()
    if len(fields) != 5:
        raise ValueError(
            "Cron expression must have 5 fields (minute hour day month "
            f"weekday), got: {expr!r}"
        )

    minute, hour, day, month, weekday = fields
    kwargs: dict = {
        "minute": _parse_cron_field(minute, 0, 59),
        "hour": _parse_cron_field(hour, 0, 23),
        "day": _parse_cron_field(day, 1, 31),
        "month": _parse_cron_field(month, 1, 12),
    }

    weekday_set = _parse_cron_field(weekday, 0, 7)
    if weekday_set is not None:
        kwargs["weekday"] = {(value + 6) % 7 for value in weekday_set}

    return kwargs


# ==========================================================================
# Scan execution
# ==========================================================================
# scan_project() makes blocking subprocess calls, so it runs in a thread
# to avoid blocking the arq event loop.


async def scan_repository(
    _ctx,
    repo_key: str,
    *,
    run_id: str | None = None,
    scanners: list[str] | None = None,
    skip_clone: bool = False,
    skip_sonarqube: bool = False,
    import_only: bool = False,
    trigger: str = "queue",
) -> dict:
    """
    ARQ job function: runs the full scan workflow for a repository
    (git clone/pull, scanners, SonarQube, ticket tracker sync).

    Can be invoked automatically via the generated cron jobs or manually:
        await redis.enqueue_job("scan_repository", repo_key="my-app")

    run_id: an already created run (scripts/scan_runs.py, e.g. from the
    MCP server). Without run_id the run is created here so that cron and
    CLI runs also show up in the history.
    """
    if run_id is None:
        # Re-read for every job so repos added via the MCP server can be
        # scanned without restarting the worker.
        config = get_config(reload=True)
        repo = config.get_repository(repo_key) or find_repo_config(config, repo_key)
        if not repo:
            logger.error("Unknown repository for ARQ job: %s", repo_key)
            return {"repo_key": repo_key, "error": "unknown repository"}
        run_id = scan_runs.create_run(
            repo,
            options={
                "scanners": scanners,
                "skip_clone": skip_clone,
                "skip_sonarqube": skip_sonarqube,
                "import_only": import_only,
            },
            trigger=trigger,
            executor="arq",
        )["run_id"]

    logger.info("=== ARQ scan started: %s (run %s) ===", repo_key, run_id)
    record = await asyncio.to_thread(scan_runs.execute_run, run_id)
    logger.info(
        "=== ARQ scan finished: %s -> %s (run %s) ===",
        repo_key,
        record.get("status"),
        run_id,
    )
    return record


def _make_cron_coroutine(repo_key: str):
    """
    Creates a repository-specific coroutine for arq.cron.cron().

    arq calls cron coroutines with `ctx` only (no additional arguments),
    so every repository needs its own wrapper function with a distinct
    name.
    """

    async def _cron_scan(ctx):
        return await scan_repository(ctx, repo_key, trigger="cron")

    _cron_scan.__name__ = f"cron_scan_{repo_key}"
    _cron_scan.__qualname__ = f"cron_scan_{repo_key}"
    return _cron_scan


def _build_cron_jobs() -> list:
    """Builds the arq cron jobs dynamically from config/repositories.yaml."""
    config = get_config(reload=True)
    jobs = []

    for repo in config.enabled_repositories:
        cron_expr = config.get_schedule_for_repo(repo.key)
        try:
            kwargs = cron_expr_to_kwargs(cron_expr)
        except ValueError:
            logger.exception(
                "Invalid cron expression for repository '%s' (%r) - skipping job",
                repo.key,
                cron_expr,
            )
            continue

        coroutine = _make_cron_coroutine(repo.key)
        jobs.append(
            cron(
                coroutine,
                name=f"scan_{repo.key}",
                timeout=ARQ_JOB_TIMEOUT,
                **kwargs,
            )
        )
        logger.info("Cron job registered: %s (%s) -> %s", repo.key, cron_expr, kwargs)

    return jobs


# ==========================================================================
# Control channel for the MCP server (scripts/worker_control.py)
# ==========================================================================
# MCP and the default worker have no Docker socket or root privileges.
# Status comes from the broker; restart and repository cleanup stay local
# worker operations triggered through the Redis queue.

_WORKER_STARTED = datetime.now(UTC).isoformat(timespec="seconds")


def _container_states() -> dict[str, dict]:
    if os.getenv("SCAN_EXECUTOR") == "broker":
        try:
            return broker_request("status")["states"]
        except (BrokerError, OSError, KeyError):
            return {
                name: {"state": "unknown"}
                for name in worker_control.MONITORED_CONTAINERS
            }
    states: dict[str, dict] = {}
    for name in worker_control.MONITORED_CONTAINERS:
        try:
            result = subprocess.run(
                [
                    "docker",
                    "inspect",
                    "-f",
                    (
                        "{{.State.Status}}|{{.State.StartedAt}}|"
                        "{{if .State.Health}}{{.State.Health.Status}}{{end}}"
                    ),
                    name,
                ],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            states[name] = {"state": "unknown"}
            continue
        if result.returncode != 0:
            states[name] = {"state": "not found"}
            continue
        state, started, health = (result.stdout.strip().split("|") + ["", ""])[:3]
        states[name] = {"state": state, "started_at": started, "health": health or None}
    return states


async def worker_housekeeping(ctx) -> None:
    """
    Every minute: publish the container status for the MCP server and carry
    out a pending restart request as soon as no scan is running anymore.
    """
    redis = ctx["redis"]
    status = {
        "updated": datetime.now(UTC).isoformat(timespec="seconds"),
        "worker_started": _WORKER_STARTED,
        "containers": await asyncio.to_thread(_container_states),
    }
    await redis.set(
        worker_control.STATUS_KEY,
        json.dumps(status),
        ex=worker_control.STATUS_TTL_SECONDS,
    )

    raw = await redis.get(worker_control.RESTART_KEY)
    if not raw:
        return
    request = json.loads(raw)
    busy = [
        key
        async for key in redis.scan_iter("arq:in-progress:*")
        if b"worker_housekeeping" not in key
    ]
    if busy and not request.get("force"):
        logger.info("Restart requested - waiting for %d running jobs", len(busy))
        return
    await redis.delete(worker_control.RESTART_KEY)
    logger.warning("Restart requested (%s) - worker shutting down", request)
    # The container's restart policy restarts the worker, which re-registers
    # the cron schedules from config/repositories.yaml.
    os.kill(os.getpid(), signal.SIGTERM)


async def delete_repository_data(
    _ctx, name: str, clone: bool = False, reports: bool = False
) -> dict:
    """Deletes repos/<name> and/or reports/<name> of a removed repository."""
    if not worker_control.REPO_DIR_NAME_RE.match(name or ""):
        return {"error": f"invalid name: {name!r}"}
    config = get_config(reload=True)
    if any(r.name == name for r in config.repositories.values()):
        return {"error": f"'{name}' is still configured - deletion refused"}

    deleted = []
    for enabled, base in ((clone, REPOS_DIR), (reports, REPORTS_DIR)):
        path = (base / name).resolve()
        if not enabled or path.parent != base.resolve() or not path.exists():
            continue
        await asyncio.to_thread(shutil.rmtree, path)
        deleted.append(str(path.relative_to(base.parent.resolve())))
    logger.info("Repo data deleted: %s", deleted)
    return {"name": name, "deleted": deleted}


# ==========================================================================
# ARQ Lifecycle Hooks
# ==========================================================================


# arq awaits both hooks - they must stay coroutines even though they
# await nothing themselves (hence SonarLint S7503 is suppressed).
async def startup(ctx):  # NOSONAR
    """Lifecycle hook: awaited by arq on worker start."""
    logger.info("ARQ worker starting - loading configuration ...")
    ctx["config"] = get_config(reload=True)


async def shutdown(_ctx):  # NOSONAR
    """Lifecycle hook: awaited by arq on worker stop."""
    logger.info("ARQ worker shutting down")


# ==========================================================================
# WorkerSettings - entry point for `arq scripts.arq_worker.WorkerSettings`
# ==========================================================================


class WorkerSettings:
    functions: ClassVar[list] = [scan_repository, delete_repository_data]
    cron_jobs: ClassVar[list] = [
        *_build_cron_jobs(),
        cron(
            worker_housekeeping,
            name="worker_housekeeping",
            second=0,
            run_at_startup=True,
            timeout=120,
        ),
    ]
    redis_settings = RedisSettings.from_dsn(ARQ_REDIS_URL)
    on_startup = startup
    on_shutdown = shutdown
    max_jobs = ARQ_MAX_JOBS
    job_timeout = ARQ_JOB_TIMEOUT
    keep_result = 3600


# ==========================================================================
# CLI: manually enqueue a scan (requires a running worker)
# ==========================================================================


async def _enqueue(repo_key: str) -> None:
    redis = await create_pool(RedisSettings.from_dsn(ARQ_REDIS_URL))
    try:
        job = await redis.enqueue_job("scan_repository", repo_key=repo_key)
        if job is None:
            print(
                f"Job for '{repo_key}' was already in the queue "
                "(job_id collision or still running)."
            )
        else:
            print(f"Scan for '{repo_key}' enqueued: job_id={job.job_id}")
    finally:
        await redis.aclose()


def main() -> None:
    if len(sys.argv) < 3 or sys.argv[1] != "enqueue":
        print(__doc__)
        sys.exit(1)

    repo_key = sys.argv[2]
    asyncio.run(_enqueue(repo_key))


if __name__ == "__main__":
    main()
