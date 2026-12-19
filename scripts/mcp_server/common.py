"""Shared MCP server helpers: time specs, validation, repo resolution."""

import os
import re
from datetime import UTC, datetime, timedelta

from croniter import croniter

from scripts import git_providers
from scripts.config_manager import (
    PROVIDERS,
    SCANNERS,
    TRACKERS,
    ConfigManager,
    RepositoryConfig,
)

from . import config_store

SCAN_TYPES = SCANNERS

# Faraday stores "med"; externally "medium" is used consistently.
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info", "unclassified")
_SEVERITY_ALIASES = {"med": "medium", "moderate": "medium", "informational": "info"}

KEY_RE = re.compile(r"^[a-z0-9][a-z0-9_]{0,63}$")
# repo.name ends up in clone/report directory names and Docker paths.
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
BRANCH_RE = re.compile(r"^(?!-)(?!.*\.\.)(?!.*//)(?!.*@\{)[A-Za-z0-9._/-]{1,200}$")

_RELATIVE_RE = re.compile(r"^(\d+)\s*([mhdw])$")
_UNITS = {"m": "minutes", "h": "hours", "d": "days", "w": "weeks"}


def utc_now() -> datetime:
    return datetime.now(UTC)


def parse_when(value: str | None) -> datetime | None:
    """
    Time spec for filters: relative ("30m", "24h", "7d", "2w"), "today",
    "yesterday", date ("2026-11-01", 00:00 UTC) or ISO timestamp.
    """
    if value is None or not str(value).strip():
        return None
    text = str(value).strip().lower()
    now = utc_now()
    if match := _RELATIVE_RE.match(text):
        return now - timedelta(**{_UNITS[match.group(2)]: int(match.group(1))})
    if text == "today":
        return now.replace(hour=0, minute=0, second=0, microsecond=0)
    if text == "yesterday":
        return now.replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(
            days=1
        )
    try:
        parsed = datetime.fromisoformat(str(value).strip())
    except ValueError as exc:
        raise ValueError(
            f"Invalid time spec {value!r} - allowed: '7d', '24h', 'today', "
            "'2026-11-01' or ISO timestamp"
        ) from exc
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def parse_ts(value: str | None) -> datetime | None:
    """ISO timestamp from tracker/run data (None if empty/invalid)."""
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def in_window(
    ts: datetime | None, since: datetime | None, until: datetime | None
) -> bool:
    if since is None and until is None:
        return True
    if ts is None:
        return False
    return (since is None or ts >= since) and (until is None or ts <= until)


def norm_severity(value: str | None) -> str:
    sev = str(value or "unclassified").strip().lower()
    return _SEVERITY_ALIASES.get(sev, sev)


def norm_severities(values: list[str] | None) -> set[str] | None:
    if not values:
        return None
    result = {norm_severity(v) for v in values}
    unknown = result - set(SEVERITY_ORDER)
    if unknown:
        raise ValueError(
            f"Unknown severity {sorted(unknown)} - allowed: {SEVERITY_ORDER}"
        )
    return result


def check_scan_types(values: list[str] | None) -> list[str] | None:
    if values is None:
        return None
    unknown = [v for v in values if v not in SCAN_TYPES]
    if unknown:
        raise ValueError(f"Unknown scanners {unknown} - allowed: {list(SCAN_TYPES)}")
    return list(dict.fromkeys(values))


def check_branch(branch: str) -> str:
    branch = (branch or "").strip()
    if not BRANCH_RE.match(branch) or branch.endswith((".lock", "/", ".")):
        raise ValueError(f"Invalid branch name: {branch!r}")
    return branch


def check_url(url: str) -> str:
    """Repository URL of any provider (HTTPS or SSH, no credentials)."""
    return git_providers.validate_url(url)


def check_provider(provider: str | None) -> str | None:
    if not provider:
        return None
    if provider not in PROVIDERS:
        raise ValueError(f"Unknown provider '{provider}' - allowed: {list(PROVIDERS)}")
    return provider


def check_trackers(values: list[str] | None) -> list[str] | None:
    if values is None:
        return None
    unknown = [v for v in values if v not in TRACKERS]
    if unknown:
        raise ValueError(f"Unknown trackers {unknown} - allowed: {list(TRACKERS)}")
    return list(dict.fromkeys(values))


_ENV_NAME_RE = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}$")
_GITHUB_REPO_RE = re.compile(r"^[\w.-]+/[\w.-]+$", re.ASCII)


def check_token_env(name: str | None) -> str | None:
    if not name:
        return None
    if not _ENV_NAME_RE.match(name):
        raise ValueError(f"Invalid environment variable name: {name!r}")
    return name


def check_github_repository(value: str | None) -> str | None:
    if not value:
        return None
    if not _GITHUB_REPO_RE.match(value):
        raise ValueError(f"github_repository must be 'owner/name', got {value!r}")
    return value


def slug(value: str, pattern: str = r"[^A-Za-z0-9]+", sep: str = "-") -> str:
    return re.sub(pattern, sep, value).strip(sep)


def load_config() -> ConfigManager:
    """Fresh configuration - changes by other processes are visible immediately."""
    return ConfigManager(config_store.config_path())


def resolve_repo(ident: str, config: ConfigManager | None = None) -> RepositoryConfig:
    """Finds a repository by key or name (case-insensitive)."""
    config = config or load_config()
    wanted = (ident or "").strip().lower()
    for repo in config.repositories.values():
        if wanted in (repo.key.lower(), repo.name.lower()):
            return repo
    available = ", ".join(f"{r.key} ({r.name})" for r in config.repositories.values())
    raise ValueError(f"Repository '{ident}' not found. Available: {available or '-'}")


def clamp(value: int, low: int, high: int) -> int:
    return max(low, min(high, value))


def next_runs(cron_expr: str, count: int = 1) -> list[str]:
    """Next cron times (container time = UTC, as in the ARQ worker)."""
    try:
        executor = os.getenv("MCP_SCAN_EXECUTOR", "arq").strip().lower()
        # ARQ intersects day-of-month and weekday constraints. Airflow has
        # its own croniter 7 lock; preserve its wildcard-step behavior while
        # the application uses croniter 8.
        itr = croniter(
            cron_expr,
            utc_now(),
            day_or=executor != "arq",
            implement_cron_bug=executor == "airflow",
        )
        return [
            itr.get_next(type(utc_now())).isoformat(timespec="minutes")
            for _ in range(count)
        ]
    except (ValueError, KeyError):
        return []
