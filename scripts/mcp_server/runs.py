"""Start and track scan runs, control the worker (via the ARQ queue in Redis)."""

import asyncio
import json
import os
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

from arq import create_pool
from arq.connections import RedisSettings
from arq.jobs import Job

from scripts import airflow_orchestrator, scan_runs, worker_control

from . import config_store
from .common import (
    check_scan_types,
    clamp,
    load_config,
    next_runs,
    parse_ts,
    resolve_repo,
)
from .tickets import IMPORT_LABELS

EXECUTOR = os.getenv("MCP_SCAN_EXECUTOR", "arq").strip().lower()
ARQ_REDIS_URL = os.getenv("ARQ_REDIS_URL", "redis://localhost:6379/1")

_local_pool = ThreadPoolExecutor(
    max_workers=int(os.getenv("MCP_LOCAL_MAX_JOBS", "1")), thread_name_prefix="scan"
)


def _redis_settings() -> RedisSettings:
    return RedisSettings.from_dsn(ARQ_REDIS_URL)


async def _enqueue(run_id: str, repo_key: str, options: dict) -> None:
    redis = await create_pool(_redis_settings())
    try:
        job = await redis.enqueue_job(
            "scan_repository",
            repo_key=repo_key,
            run_id=run_id,
            _job_id=run_id,
            **options,
        )
        if job is None:
            raise RuntimeError(f"Job ID {run_id} already exists in the queue")
    finally:
        await redis.aclose()


def _dispatch(record: dict) -> dict:
    options = record["options"]
    try:
        if EXECUTOR == "local":
            _local_pool.submit(scan_runs.execute_run, record["run_id"])
        elif EXECUTOR == "airflow":
            airflow_orchestrator.dispatch(record)
        elif EXECUTOR == "arq":
            asyncio.run(_enqueue(record["run_id"], record["repo_key"], options))
        else:
            raise ValueError(f"Unknown scan orchestrator: {EXECUTOR}")
    # Enqueue errors are recorded in the run record
    # pylint: disable-next=broad-exception-caught
    except Exception as exc:
        error = f"Enqueue failed: {type(exc).__name__}: {exc}"

        def _fail(r: dict) -> None:
            r.update(
                status="failed",
                error=error,
                finished_at=scan_runs.iso(scan_runs.utc_now()),
            )

        return scan_runs.update_run(record["run_id"], _fail)
    return record


def start_scan(
    repo: str | None = None,
    all_enabled: bool = False,
    scanners: list[str] | None = None,
    skip_clone: bool = False,
    skip_sonarqube: bool = False,
    import_only: bool = False,
    force: bool = False,
) -> dict:
    if bool(repo) == bool(all_enabled):
        raise ValueError("Specify either repo or all_enabled=true")
    config = load_config()
    targets = [resolve_repo(repo, config)] if repo else config.enabled_repositories
    if not targets:
        raise ValueError("No enabled repositories configured")
    options = {
        "scanners": check_scan_types(scanners),
        "skip_clone": skip_clone,
        "skip_sonarqube": skip_sonarqube,
        "import_only": import_only,
    }

    started, skipped = [], []
    for target in targets:
        active = scan_runs.active_runs(target.key)
        if active and not force:
            skipped.append(
                {
                    "repo": target.key,
                    "reason": f"Run {active[0]['run_id']} is already "
                    f"{active[0]['status']}",
                }
            )
            continue
        record = scan_runs.create_run(target, options, trigger="mcp", executor=EXECUTOR)
        record = _dispatch(record)
        started.append(
            {
                "run_id": record["run_id"],
                "repo": target.key,
                "branch": target.branch,
                "status": record["status"],
                "error": record.get("error"),
                "enabled": target.enabled,
            }
        )
    return {
        "executor": EXECUTOR,
        "started": started,
        "skipped": skipped,
        "hint": "Track progress with get_scan_run/get_scan_log; a complete run "
        "typically takes 5-25 minutes.",
    }


async def _job_status(run_id: str) -> str | None:
    redis = await create_pool(_redis_settings())
    try:
        return (await Job(run_id, redis).status()).value
    finally:
        await redis.aclose()


def _read_log(run_id: str) -> list[str]:
    path = scan_runs.log_path(run_id)
    if not path.exists():
        return []
    return path.read_text(encoding="utf-8", errors="replace").splitlines()


def get_run(run_id: str, log_tail: int = 30) -> dict:
    record = scan_runs.get_run(run_id)
    if record is None:
        raise ValueError(f"Run '{run_id}' not found")
    record["stale"] = scan_runs.is_stale(record)
    if (
        record["status"] in scan_runs.ACTIVE_STATUSES
        and record.get("executor") == "arq"
    ):
        try:
            record["queue_status"] = asyncio.run(_job_status(run_id))
        # Queue status is only supplementary information
        # pylint: disable-next=broad-exception-caught
        except Exception as exc:
            record["queue_status"] = f"unknown ({type(exc).__name__})"
    if log_tail:
        record["log_tail"] = _read_log(run_id)[-clamp(log_tail, 1, 500) :]
    return record


def list_runs(
    repo: str | None = None,
    statuses: list[str] | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    limit: int = 20,
) -> dict:
    repo_key = resolve_repo(repo).key if repo else None
    bad = set(statuses or []) - set(
        scan_runs.ACTIVE_STATUSES + scan_runs.FINAL_STATUSES
    )
    if bad:
        raise ValueError(f"Unknown status {sorted(bad)}")
    runs = scan_runs.list_runs(
        repo_key, statuses, since, until, limit=clamp(limit, 1, 500)
    )
    return {
        "runs": [
            {
                k: r.get(k)
                for k in (
                    "run_id",
                    "repo_key",
                    "branch",
                    "status",
                    "stale",
                    "trigger",
                    "executor",
                    "queued_at",
                    "started_at",
                    "finished_at",
                    "duration_seconds",
                    "scans",
                    "import_ok",
                    "error",
                )
            }
            | {
                "commit": (r.get("commit") or {}).get("sha"),
                "import": {
                    k: (r.get("import_stats") or {}).get(k) for k in IMPORT_LABELS
                },
            }
            for r in runs
        ]
    }


def get_log(
    run_id: str, tail: int = 200, contains: str | None = None, level: str | None = None
) -> dict:
    if scan_runs.get_run(run_id) is None:
        raise ValueError(f"Run '{run_id}' not found")
    lines = _read_log(run_id)
    total = len(lines)
    if level:
        marker = f" - {level.upper()} - "
        lines = [line for line in lines if marker in line]
    if contains:
        lines = [line for line in lines if contains.lower() in line.lower()]
    tail = clamp(tail, 1, 2000)
    return {
        "run_id": run_id,
        "total_lines": total,
        "matched": len(lines),
        "lines": lines[-tail:],
    }


def cancel(run_id: str) -> dict:
    record = scan_runs.get_run(run_id)
    if record is None:
        raise ValueError(f"Run '{run_id}' not found")
    stale = scan_runs.is_stale(record)
    if record["status"] == "running" and not stale:
        raise ValueError(
            "Run has already started - running scanner processes cannot be "
            "cancelled cleanly. Wait or (emergency) restart_worker(force=true)."
        )
    if record["status"] not in scan_runs.ACTIVE_STATUSES:
        raise ValueError(f"Run is already finished ({record['status']})")

    # The worker checks the status before starting and skips cancelled runs.
    def _cancel(r: dict) -> None:
        r.update(
            status="cancelled",
            finished_at=scan_runs.iso(scan_runs.utc_now()),
            error="stale - cancelled manually" if stale else "cancelled via MCP",
        )

    return scan_runs.update_run(run_id, _cancel)


# ==========================================================================
# Worker / System
# ==========================================================================


async def _redis_call(fn):
    redis = await create_pool(_redis_settings())
    try:
        return await fn(redis)
    finally:
        await redis.aclose()


def enqueue_job(function: str, **kwargs) -> str:
    """Enqueues a worker job (e.g. delete_repository_data), returns the job ID."""

    if EXECUTOR == "airflow":
        raise ValueError(
            "ARQ maintenance jobs are unavailable with Airflow; "
            "use the documented operator commands"
        )

    async def _run(redis):
        job = await redis.enqueue_job(function, **kwargs)
        if job is None:
            raise RuntimeError(f"Job {function} could not be enqueued")
        return job.job_id

    return asyncio.run(_redis_call(_run))


async def _queue_info(redis) -> dict:
    queued = await redis.zcard("arq:queue")
    in_progress = [
        k.decode() if isinstance(k, bytes) else k
        async for k in redis.scan_iter("arq:in-progress:*")
    ]
    health = await redis.get("arq:queue:health-check")
    status = await redis.get(worker_control.STATUS_KEY)
    restart = await redis.get(worker_control.RESTART_KEY)
    return {
        "queued_jobs": queued,
        "in_progress_jobs": [k.removeprefix("arq:in-progress:") for k in in_progress],
        "health_check": health.decode() if isinstance(health, bytes) else health,
        "worker_status": json.loads(status) if status else None,
        "restart_pending": json.loads(restart) if restart else None,
    }


def system_status() -> dict:
    if EXECUTOR == "airflow":
        return {
            "executor": "airflow",
            "health": airflow_orchestrator.api("GET", "/monitor/health"),
            "hint": "Airflow UI manages DAG runs and scheduler health; "
            "ARQ controls are unavailable",
        }
    try:
        info = asyncio.run(_redis_call(_queue_info))
    # Redis being unreachable is a valid result of the status query
    # pylint: disable-next=broad-exception-caught
    except Exception as exc:
        info = {"error": f"{type(exc).__name__}: {exc}"}
    worker_status = info.pop("worker_status", None) or {}
    config = load_config()
    config_mtime = datetime.fromtimestamp(
        config_store.config_path().stat().st_mtime
    ).astimezone()
    worker_started = parse_ts(worker_status.get("worker_started"))
    return {
        "executor": EXECUTOR,
        "worker": {
            "started_at": worker_status.get("worker_started"),
            "status_updated": worker_status.get("updated"),
            # The worker reports every minute; no report means it is not running.
            "reachable": bool(worker_status),
        },
        "queue": info,
        "schedule_reload_needed": bool(
            worker_started and config_mtime > worker_started
        ),
        "schedules": [
            {
                "repo": r.key,
                "cron_utc": config.get_schedule_for_repo(r.key),
                "next_run_utc": (
                    next_runs(config.get_schedule_for_repo(r.key)) or [None]
                )[0],
            }
            for r in config.enabled_repositories
        ],
        "active_runs": [
            {
                "run_id": r["run_id"],
                "repo": r["repo_key"],
                "status": r["status"],
                "stale": r["stale"],
            }
            for r in scan_runs.list_runs(
                statuses=list(scan_runs.ACTIVE_STATUSES), limit=None
            )
        ],
        "containers": [
            {"container": name, **state}
            for name, state in (worker_status.get("containers") or {}).items()
        ],
    }


def restart_worker(force: bool = False) -> dict:
    """
    Requests a worker restart. The worker performs it itself within a minute
    (without force only once no job is running anymore); the container's
    restart policy starts it again.
    """
    if EXECUTOR == "airflow":
        raise ValueError(
            "Use docker compose restart airflow-scheduler; "
            "ARQ restart RPC is unavailable"
        )
    running = [
        r
        for r in scan_runs.list_runs(statuses=["running"], limit=None)
        if not r["stale"] and r.get("executor") == "arq"
    ]
    if running and not force:
        raise ValueError(
            f"Worker is currently executing {len(running)} run(s) "
            f"({', '.join(r['run_id'] for r in running)}) - "
            "a restart aborts them. "
            "Wait or set force=true."
        )
    request = {
        "force": force,
        "requested_at": scan_runs.iso(scan_runs.utc_now()),
    }

    async def _request(redis):
        await redis.set(worker_control.RESTART_KEY, json.dumps(request), ex=900)

    asyncio.run(_redis_call(_request))
    for r in running:
        scan_runs.update_run(
            r["run_id"],
            lambda rec: rec.update(
                status="failed",
                error="aborted by worker restart",
                finished_at=scan_runs.iso(scan_runs.utc_now()),
            ),
        )
    return {
        "requested": request,
        "aborted_runs": [r["run_id"] for r in running],
        "hint": "The worker restarts within about a minute; "
        "get_system_status shows the new start time.",
    }
