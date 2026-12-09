"""
Scan runs: persistent history and execution.

Every scan run (triggered by cron, by the queue or by the MCP server) gets
a record under data/scan_runs/<run_id>.json and its own log <run_id>.log.
The ARQ worker and the MCP server share the directory (both mount the
project to /workspace), so the MCP server sees status, result and import
statistics of every run - even beyond arq's result retention (keep_result).

Status values:
  queued     queued, not started yet
  running    running
  succeeded  all steps succeeded
  partial    ticket sync ok, but at least one scanner failed
  failed     Git or ticket sync failed, or an exception occurred
  cancelled  cancelled before start
"""

# pylint: disable=wrong-import-position

import json
import logging
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

try:
    import fcntl
except ImportError:  # Windows: in-process lock only
    fcntl = None  # type: ignore[assignment]
from typing import Any

sys.path.insert(0, str(Path(__file__).parent.parent))

from scripts.config_manager import ConfigManager, RepositoryConfig
from utils.private_files import open_private

logger = logging.getLogger("scan-runs")
# Without its own level the logger inherits WARNING from the root logger and
# the run log would stay empty.
logger.setLevel(logging.INFO)

PROJECT_ROOT = Path(__file__).parent.parent
RUNS_DIR = Path(os.getenv("SCAN_RUNS_DIR", str(PROJECT_ROOT / "data" / "scan_runs")))

ACTIVE_STATUSES = ("queued", "running")
FINAL_STATUSES = ("succeeded", "partial", "failed", "cancelled")

# Runs that are "active" for longer than job timeout + buffer are considered
# orphaned (worker restart mid-run) and do not block new scans.
STALE_AFTER_SECONDS = int(os.getenv("ARQ_JOB_TIMEOUT", "7200")) + 1800

_RUN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_thread_lock = threading.Lock()


def utc_now() -> datetime:
    return datetime.now(UTC)


def iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat(timespec="seconds")


def parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def _check_run_id(run_id: str) -> str:
    if not _RUN_ID_RE.match(run_id or ""):
        raise ValueError(f"Invalid run_id: {run_id!r}")
    return run_id


def run_path(run_id: str) -> Path:
    return RUNS_DIR / f"{_check_run_id(run_id)}.json"


def log_path(run_id: str) -> Path:
    return RUNS_DIR / f"{_check_run_id(run_id)}.log"


def open_lock_file(path: Path):
    """
    Opens a lock file read-only (flock does not need write permissions).

    All participating services use the configured deployment UID. Legacy
    root-owned locks require an ownership migration, not broader permissions.
    """
    fd = open_private(path, os.O_RDONLY | os.O_CREAT)
    return os.fdopen(fd, "rb")


@contextmanager
def _locked() -> Iterator[None]:
    """Cross-process and cross-thread lock for read-modify-write cycles."""
    RUNS_DIR.mkdir(parents=True, exist_ok=True)
    with _thread_lock, open_lock_file(RUNS_DIR / ".lock") as lock:
        if fcntl:
            fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            yield
        finally:
            if fcntl:
                fcntl.flock(lock, fcntl.LOCK_UN)


def _write(record: dict) -> None:
    path = run_path(record["run_id"])
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(record, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)


def _read(run_id: str) -> dict | None:
    path = run_path(run_id)
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        logger.warning("Run record not readable: %s", path)
        return None


def new_run_id(repo_key: str) -> str:
    safe_key = re.sub(r"[^A-Za-z0-9_-]", "-", repo_key)[:60]
    return f"{utc_now().strftime('%Y%m%dT%H%M%SZ')}-{safe_key}-{secrets.token_hex(3)}"


def create_run(
    repo: RepositoryConfig,
    options: dict[str, Any],
    trigger: str,
    executor: str,
) -> dict:
    """Creates a new run with status 'queued'."""
    record = {
        "run_id": new_run_id(repo.key),
        "repo_key": repo.key,
        "repo_name": repo.name,
        "branch": repo.branch,
        "faraday_workspace": repo.faraday_workspace or repo.name,
        "options": options,
        "trigger": trigger,
        "executor": executor,
        "status": "queued",
        "queued_at": iso(utc_now()),
        "started_at": None,
        "finished_at": None,
        "duration_seconds": None,
        "host": None,
        "commit": None,
        "scans": {},
        "import_ok": None,
        # Statistics of the primary tracker; all trackers under "trackers"
        "import_stats": {},
        "trackers": {},
        "tracker_keys": [],
        "quality_gate": None,
        "error": None,
    }
    with _locked():
        _write(record)
    return record


def get_run(run_id: str) -> dict | None:
    return _read(run_id)


def update_run(run_id: str, mutate: Callable[[dict], None]) -> dict:
    """Atomically modifies a run record via a callback function."""
    with _locked():
        record = _read(run_id)
        if record is None:
            raise KeyError(f"Run not found: {run_id}")
        mutate(record)
        _write(record)
        return record


def is_stale(record: dict) -> bool:
    """Active run without progress for longer than STALE_AFTER_SECONDS."""
    if record.get("status") not in ACTIVE_STATUSES:
        return False
    ref = parse_iso(record.get("started_at") or record.get("queued_at"))
    return ref is not None and (utc_now() - ref).total_seconds() > STALE_AFTER_SECONDS


def _run_matches(
    record: dict,
    repo_key: str | None,
    statuses: list[str] | None,
    since: datetime | None,
    until: datetime | None,
) -> bool:
    if repo_key and record.get("repo_key") != repo_key:
        return False
    if statuses and record.get("status") not in statuses:
        return False
    if not since and not until:
        return True
    queued = parse_iso(record.get("queued_at"))
    if queued is None:
        return False
    return (not since or queued >= since) and (not until or queued <= until)


def list_runs(
    repo_key: str | None = None,
    statuses: list[str] | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    limit: int | None = 50,
) -> list[dict]:
    """Runs, newest first. since/until refer to queued_at."""
    if not RUNS_DIR.exists():
        return []
    records = []
    for path in RUNS_DIR.glob("*.json"):
        record = _read(path.stem)
        if record and _run_matches(record, repo_key, statuses, since, until):
            record["stale"] = is_stale(record)
            records.append(record)
    records.sort(key=lambda r: r.get("queued_at") or "", reverse=True)
    return records[:limit] if limit else records


def active_runs(repo_key: str) -> list[dict]:
    """Non-orphaned runs of a repo with status queued/running."""
    return [
        r
        for r in list_runs(repo_key, list(ACTIVE_STATUSES), limit=None)
        if not r["stale"]
    ]


def last_run(repo_key: str, statuses: list[str] | None = None) -> dict | None:
    runs = list_runs(repo_key, statuses, limit=1)
    return runs[0] if runs else None


# ==========================================================================
# Execution
# ==========================================================================


class _ThreadFilter(logging.Filter):
    """Only lets through log records of the thread executing the scan."""

    def __init__(self, thread_ident: int):
        super().__init__()
        self.thread_ident = thread_ident

    def filter(self, record: logging.LogRecord) -> bool:
        return record.thread == self.thread_ident


@contextmanager
def capture_logs(path: Path) -> Iterator[logging.Handler]:
    """
    Additionally writes all log records of the current thread to path.

    The worker runs several scans in parallel threads - the filter prevents
    their logs from getting mixed up.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    handler = logging.FileHandler(path, encoding="utf-8")
    handler.setLevel(logging.INFO)
    handler.setFormatter(
        logging.Formatter(
            "%(asctime)s - %(name)s - %(levelname)s - %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
    )
    handler.addFilter(_ThreadFilter(threading.get_ident()))
    root = logging.getLogger()
    root.addHandler(handler)
    try:
        yield handler
    finally:
        root.removeHandler(handler)
        handler.close()


def head_commit(repo_dir: Path) -> dict | None:
    """Commit checked out in the clone (None: not a Git clone)."""
    if not (repo_dir / ".git").exists():
        return None
    try:
        result = subprocess.run(
            [
                "git",
                "-c",
                "safe.directory=*",
                "-C",
                str(repo_dir),
                "log",
                "-1",
                "--format=%H%x1f%cI%x1f%an%x1f%s",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    parts = result.stdout.strip().split("\x1f")
    if result.returncode != 0 or len(parts) != 4:
        return None
    return {"sha": parts[0], "date": parts[1], "author": parts[2], "subject": parts[3]}


def _final_status(results: dict) -> str:
    scans = results.get("scans", {})
    if scans.get("git") is False or not results.get("import"):
        return "failed"
    if all(scans.values()):
        return "succeeded"
    return "partial"


def execute_run(run_id: str, config_path: Path | None = None) -> dict:
    """
    Executes a queued run synchronously and updates the record.

    The configuration is re-read on every run so that newly added or changed
    repositories take effect without a worker restart.
    """
    # pylint: disable-next=import-outside-toplevel
    from scripts.scan import REPOS_DIR, find_repo_config, scan_project

    record = get_run(run_id)
    if record is None:
        raise KeyError(f"Run not found: {run_id}")
    if record["status"] != "queued":
        logger.info("Run %s is not started (status %s)", run_id, record["status"])
        return record

    started = utc_now()

    def _start(r: dict) -> None:
        r.update(status="running", started_at=iso(started), host=socket.gethostname())

    record = update_run(run_id, _start)
    options = record.get("options") or {}

    with capture_logs(log_path(run_id)):
        logger.info(
            "=== Run %s started: %s %s ===", run_id, record["repo_key"], options
        )
        results: dict = {}
        error = None
        try:
            config = ConfigManager(config_path)
            repo = config.get_repository(record["repo_key"]) or find_repo_config(
                config, record["repo_key"]
            )
            if repo is None:
                raise LookupError(
                    f"Repository '{record['repo_key']}' is not configured"
                )
            results = scan_project(
                repo,
                scanners=options.get("scanners") or None,
                skip_clone=bool(options.get("skip_clone")),
                skip_sonarqube=bool(options.get("skip_sonarqube")),
                import_only=bool(options.get("import_only")),
                config=config,
            )
            status = _final_status(results)
            commit = head_commit(REPOS_DIR / repo.name)
        # The run record must be finalized even on unexpected errors
        # pylint: disable-next=broad-exception-caught
        except Exception as exc:
            logger.exception("Run %s aborted", run_id)
            status, commit, error = "failed", None, f"{type(exc).__name__}: {exc}"

        finished = utc_now()
        stats = results.get("import_stats") or {}

        def _finish(r: dict) -> None:
            r.update(
                status=status,
                finished_at=iso(finished),
                duration_seconds=round((finished - started).total_seconds(), 1),
                commit=commit,
                scans=results.get("scans", {}),
                import_ok=results.get("import"),
                import_stats=stats,
                trackers=results.get("trackers", {}),
                tracker_keys=results.get("tracker_keys", []),
                quality_gate=results.get("quality_gate"),
                error=error,
            )

        record = update_run(run_id, _finish)
        logger.info(
            "=== Run %s finished: %s (new=%s, closed=%s, reopened=%s, "
            "errors=%s) ===",
            run_id,
            status,
            stats.get("created"),
            stats.get("closed"),
            stats.get("reopened"),
            stats.get("errors"),
        )
    return record
