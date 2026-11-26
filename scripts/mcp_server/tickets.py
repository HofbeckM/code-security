"""
Tickets of the primary tracker of a repository (Faraday, GitHub Issues or
DefectDojo): read, filter, changes since X, status/comments, quality gate.

All functions take a Tracker (see scripts/trackers); tickets are normalized
dicts (scripts/trackers/base.ticket_item), so filters and reports work the
same for every tracker.

Findings of the tools in MCP_EXCLUDED_TOOLS (default: sonarqube) are never
returned - see THIRD_PARTY_NOTICES.md for the reason.
"""

# query() mirrors the filter parameters of the MCP tool list_findings.
# pylint: disable=too-many-arguments,too-many-positional-arguments

import logging
import os
import threading
import time
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import requests

from scripts import quality_gate as gate_module
from scripts import scan_runs
from scripts.config_manager import ConfigManager, RepositoryConfig
from scripts.findings import CVE_TOOLS
from scripts.trackers import Tracker, TrackerError
from scripts.trackers.base import ACTIVE, STATUSES, SYNC_LABELS

from .common import (
    SEVERITY_ORDER,
    clamp,
    in_window,
    norm_severities,
    parse_ts,
)

# Counters of a tracker sync (see import_findings_to_faraday / engine.new_stats).
IMPORT_LABELS = tuple(label for label in SYNC_LABELS if label != "filtered")
_IMPORT_LABELS = tuple(
    label for label in IMPORT_LABELS if label not in ("skipped", "unchanged")
)
_STATUS_ALIASES = {
    "active": list(ACTIVE),
    "all": list(STATUSES),
    "reopened": ["re-opened"],
}

logger = logging.getLogger("mcp-tickets")


def excluded_tools() -> set[str]:
    """Tools whose findings are hidden from AI clients (MCP_EXCLUDED_TOOLS)."""
    raw = os.getenv("MCP_EXCLUDED_TOOLS", "sonarqube").strip().lower()
    if raw in ("", "none", "-"):
        return set()
    return {t.strip() for t in raw.split(",") if t.strip()}


def visible(item: dict) -> bool:
    """False if all reporting tools of a ticket are excluded."""
    hidden = excluded_tools()
    return not hidden or not set(item.get("tools") or []) <= hidden


def check_tool_visible(tool: str) -> None:
    if tool in excluded_tools():
        raise ValueError(
            f"Findings of '{tool}' are not available to AI clients on this server "
            "(MCP_EXCLUDED_TOOLS)"
        )


def _http_error(exc: requests.HTTPError) -> str:
    resp = exc.response
    if resp is None:
        return str(exc)
    return f"HTTP {resp.status_code}: {resp.text[:300]}"


# ==========================================================================
# Cache
# ==========================================================================
# Trackers only return tickets as a whole per repository; with ~15,000
# tickets a Faraday fetch takes 15-20 s - too long for interactive MCP clients.
# Read-only tools are therefore served from a cache:
#   - younger than CACHE_TTL: directly
#   - older (up to CACHE_MAX_AGE): immediately from the cache, refresh runs
#     in the background
#   - after a tracker sync (scan run finished) or without cache: fresh
# Changes made via the MCP (status, severity, ...) are applied directly to the
# cache. A background thread keeps recently used ticket stores warm.

CACHE_TTL = int(os.getenv("MCP_CACHE_TTL", "300"))
CACHE_MAX_AGE = int(os.getenv("MCP_CACHE_MAX_AGE", "1800"))
_WARM_IDLE = 4 * 3600


@dataclass
class _Entry:
    items: list[dict] = field(default_factory=list)
    fetched: float = 0.0
    fetched_at: datetime | None = None
    used: float = 0.0
    lock: threading.Lock = field(default_factory=threading.Lock)
    refreshing: bool = False


_cache: dict[str, _Entry] = {}
_cache_lock = threading.Lock()


def _entry(key: str) -> _Entry:
    with _cache_lock:
        return _cache.setdefault(key, _Entry())


def _download(tracker: Tracker) -> list[dict]:
    """All tickets of a tracker (normalized)."""
    try:
        return tracker.download()
    except requests.HTTPError as exc:
        raise TrackerError(
            f"{tracker.location} not readable: {_http_error(exc)}"
        ) from exc


def _last_import(key: str) -> datetime | None:
    """End of the last successful scan run that synced to this ticket store."""
    finished = [
        parse_ts(r.get("finished_at"))
        for r in scan_runs.list_runs(
            statuses=list(scan_runs.FINAL_STATUSES), limit=None
        )
        if r.get("import_ok")
        and (
            key in (r.get("tracker_keys") or [])
            or f"faraday:{r.get('faraday_workspace')}" == key
        )
    ]
    finished = [f for f in finished if f]
    return max(finished) if finished else None


def _refresh(tracker: Tracker, entry: _Entry, if_unchanged_since: float | None = None):
    """
    Reloads the tickets. With if_unchanged_since it only loads if no parallel
    fetch has finished in the meantime (single flight).
    """
    with entry.lock:
        try:
            if if_unchanged_since is not None and entry.fetched != if_unchanged_since:
                return
            started = time.monotonic()
            started_at = datetime.now(UTC)
            entry.items = _download(tracker)
            entry.fetched, entry.fetched_at = started, started_at
        finally:
            entry.refreshing = False


def _refresh_async(tracker: Tracker, entry: _Entry) -> None:
    with _cache_lock:
        if entry.refreshing:
            return
        entry.refreshing = True

    def run():
        try:
            _refresh(tracker, entry)
        # Errors only cause the next fetch to load synchronously
        # pylint: disable-next=broad-exception-caught
        except Exception:
            logger.warning("Cache refresh failed: %s", tracker.cache_key, exc_info=True)

    threading.Thread(
        target=run, name=f"refresh-{tracker.cache_key}", daemon=True
    ).start()


def _outdated(key: str, entry: _Entry, fresh: bool) -> bool:
    """Must it be reloaded synchronously (no/too old cache, new import)?"""
    if fresh or not entry.fetched or entry.fetched_at is None:
        return True
    if time.monotonic() - entry.fetched > CACHE_MAX_AGE:
        return True
    imported = _last_import(key)
    return bool(imported and imported > entry.fetched_at)


def fetch(tracker: Tracker, fresh: bool = False) -> list[dict]:
    """All visible tickets of a tracker (normalized, possibly from the cache)."""
    key = tracker.cache_key
    entry = _entry(key)
    entry.used = time.monotonic()
    if _outdated(key, entry, fresh):
        # Parallel requests wait for the same fetch instead of repeating it.
        _refresh(tracker, entry, if_unchanged_since=entry.fetched)
    elif time.monotonic() - entry.fetched > CACHE_TTL:
        _refresh_async(tracker, entry)
    return [v for v in entry.items if visible(v)]


def data_as_of(tracker: Tracker) -> str | None:
    entry = _cache.get(tracker.cache_key)
    if not entry or not entry.fetched_at:
        return None
    return entry.fetched_at.isoformat(timespec="seconds")


def _store(tracker: Tracker, updated: dict) -> None:
    """Applies a ticket changed via the API to the cache."""
    entry = _cache.get(tracker.cache_key)
    if not entry or not entry.items:
        return
    entry.items = [updated if v["id"] == updated["id"] else v for v in entry.items]


def _needs_warming(entry: _Entry) -> bool:
    now = time.monotonic()
    recently_used = bool(entry.used) and now - entry.used < _WARM_IDLE
    stale = not entry.fetched or now - entry.fetched > CACHE_TTL
    return recently_used and stale


def _warm_once(trackers: Iterable[Tracker], everything: bool) -> None:
    for tracker in trackers:
        entry = _entry(tracker.cache_key)
        if not everything and not _needs_warming(entry):
            continue
        try:
            _refresh(tracker, entry)
        # Warming is optional; errors show up on the next fetch
        # pylint: disable-next=broad-exception-caught
        except Exception:
            logger.warning("Prewarming failed: %s", tracker.cache_key)


def warm(trackers_fn: Callable[[], Iterable[Tracker]], interval: int = 60) -> None:
    """
    Background thread: loads all ticket stores once and then keeps the ones
    used in the last hours up to date (trackers are not loaded unnecessarily).
    """

    def loop():
        _warm_once(trackers_fn(), everything=True)
        while True:
            time.sleep(interval)
            _warm_once(trackers_fn(), everything=False)

    threading.Thread(target=loop, name="ticket-cache-warm", daemon=True).start()


def status_by_dedup_key(tracker: Tracker) -> dict[str, dict]:
    """dedup_key -> {id, status} - links report findings to tickets."""
    return {
        v["dedup_key"]: {
            "id": v["id"],
            "status": v["status"],
            "resolution": v["resolution"],
            "tools": v["tools"],
        }
        for v in fetch(tracker)
        if v["dedup_key"]
    }


def _header(tracker: Tracker) -> dict:
    return {
        "tracker": tracker.name,
        "location": tracker.location,
        "data_as_of": data_as_of(tracker),
    }


# ==========================================================================
# Queries
# ==========================================================================


def expand_statuses(values: list[str] | None, default: str = "active") -> set[str]:
    result: set[str] = set()
    for value in values or [default]:
        value = str(value).strip().lower()
        if value in _STATUS_ALIASES:
            result.update(_STATUS_ALIASES[value])
        elif value in STATUSES:
            result.add(value)
        else:
            raise ValueError(
                f"Unknown status '{value}' - allowed: {list(STATUSES)}, "
                "'active', 'all'"
            )
    return result


def _sev_rank(item: dict) -> int:
    sev = item["severity"]
    return SEVERITY_ORDER.index(sev) if sev in SEVERITY_ORDER else len(SEVERITY_ORDER)


_SORTS = {
    "severity": lambda v: (_sev_rank(v), v.get("file") or "", v.get("line") or 0),
    "created": lambda v: v.get("created") or "",
    "updated": lambda v: v.get("updated") or "",
    "name": lambda v: v.get("name") or "",
    "file": lambda v: (v.get("file") or "", v.get("line") or 0),
    "id": lambda v: v.get("id") or 0,
}


def facets(items: list[dict]) -> dict:
    return {
        "by_status": dict(Counter(v["status"] for v in items)),
        "by_severity": {
            s: c
            for s in SEVERITY_ORDER
            if (c := sum(1 for v in items if v["severity"] == s))
        },
        "by_tool": dict(Counter(t for v in items for t in v["tools"])),
    }


def _contains(needle: str | None, haystack: str | None) -> bool:
    return (needle or "").lower() in (haystack or "").lower()


@dataclass
class FindingFilter:  # pylint: disable=too-many-instance-attributes
    """Filter for list_findings (None = no filter on this attribute)."""

    statuses: list[str] | None = None
    severities: list[str] | None = None
    tools: list[str] | None = None
    search: str | None = None
    file: str | None = None
    external_id: str | None = None
    ids: list[int] | None = None
    cve: str | None = None
    created_since: datetime | None = None
    created_until: datetime | None = None
    updated_since: datetime | None = None
    updated_until: datetime | None = None
    needs_recheck: bool | None = None

    def _attribute_checks(self) -> list[Callable[[dict], bool]]:
        statuses = expand_statuses(self.statuses)
        checks: list[Callable[[dict], bool]] = [lambda v: v["status"] in statuses]
        if severities := norm_severities(self.severities):
            checks.append(lambda v: v["severity"] in severities)
        if self.tools:
            tools = {t.lower() for t in self.tools}
            checks.append(lambda v: bool(tools & set(v["tools"])))
        if self.ids:
            ids = set(self.ids)
            checks.append(lambda v: v["id"] in ids)
        if self.needs_recheck is not None:
            checks.append(lambda v: v["needs_recheck"] == self.needs_recheck)
        return checks

    def _text_checks(self) -> list[Callable[[dict], bool]]:
        checks: list[Callable[[dict], bool]] = []
        if self.cve:
            cve = self.cve.strip().upper()
            checks.append(
                lambda v: cve in v["cves"] or cve == str(v["external_id"] or "").upper()
            )
        if self.external_id:
            wanted = self.external_id.lower()
            checks.append(lambda v: wanted == str(v["external_id"] or "").lower())
        if self.file:
            checks.append(lambda v: _contains(self.file, v["file"]))
        if self.search:
            checks.append(
                lambda v: _contains(
                    self.search, f"{v['name']} {v['file']} {v['external_id']}"
                )
            )
        return checks

    def _time_checks(self) -> list[Callable[[dict], bool]]:
        return [
            lambda v: in_window(
                parse_ts(v["created"]), self.created_since, self.created_until
            ),
            lambda v: in_window(
                parse_ts(v["updated"]), self.updated_since, self.updated_until
            ),
        ]

    def matcher(self) -> Callable[[dict], bool]:
        checks = self._attribute_checks() + self._text_checks() + self._time_checks()
        return lambda v: all(check(v) for check in checks)


def query(
    tracker: Tracker,
    finding_filter: FindingFilter | None = None,
    sort: str = "severity",
    descending: bool = False,
    limit: int = 50,
    offset: int = 0,
    group_by: str = "none",
) -> dict:
    if group_by not in ("none", "cve"):
        raise ValueError("group_by must be 'none' or 'cve'")
    if sort not in _SORTS:
        raise ValueError(f"sort must be one of {list(_SORTS)}")
    matches = (finding_filter or FindingFilter()).matcher()
    matched = sorted(
        (v for v in fetch(tracker) if matches(v)),
        key=_SORTS[sort],
        reverse=descending,
    )
    limit = clamp(limit, 1, 500)
    result = _header(tracker) | {
        "matched": len(matched),
        "offset": offset,
        "facets": facets(matched),
    }
    if group_by == "cve":
        advisory_items = [v for v in matched if _is_advisory_finding(v)]
        groups = group_by_cve(advisory_items)
        return result | {
            "without_cve": len(matched) - len(advisory_items),
            "groups_total": len(groups),
            "groups": groups[offset : offset + limit],
        }
    page = matched[offset : offset + limit]
    return result | {"returned": len(page), "findings": page}


def _is_advisory_finding(item: dict) -> bool:
    """CVE/advisory tickets of the SCA scanners (not e.g. Gitleaks/SonarQube)."""
    return bool(item["cves"]) or bool(set(item["tools"]) & set(CVE_TOOLS))


def group_by_cve(items: list[dict]) -> list[dict]:
    """
    Tickets per CVE (without CVE: per advisory ID). Each location (package, file)
    appears exactly once per CVE - with all tools that report it.
    """
    groups: dict[str, list[dict]] = {}
    duplicates: Counter = Counter()
    for item in items:
        key = (item["cves"] or [item["external_id"] or item["name"]])[0]
        if item["merged_duplicate"]:
            # Replaced legacy ticket: the location is already in the incident ticket.
            duplicates[key] += 1
            continue
        groups.setdefault(key, []).append(item)
    result = []
    for key, members in groups.items():
        worst = min(members, key=_sev_rank)
        result.append(
            {
                "cve": key,
                "severity": worst["severity"],
                "tickets": len(members),
                "by_status": dict(Counter(m["status"] for m in members)),
                "tools": sorted({t for m in members for t in m["tools"]}),
                "merged_duplicates": duplicates.get(key, 0),
                "locations": [
                    {
                        k: m[k]
                        for k in (
                            "id",
                            "status",
                            "severity",
                            "tools",
                            "package",
                            "file",
                        )
                    }
                    for m in sorted(
                        members, key=lambda m: (m["file"] or "", str(m["id"]))
                    )
                ],
            }
        )
    result.sort(key=lambda g: (_sev_rank(g), -g["tickets"], g["cve"]))
    return result


def get_finding(tracker: Tracker, ticket_id: int) -> dict:
    try:
        item = tracker.get(ticket_id)
    except requests.HTTPError as exc:
        raise ValueError(
            f"Finding {ticket_id} in {tracker.location} not retrievable: "
            f"{_http_error(exc)}"
        ) from exc
    if not visible(item):
        raise ValueError(f"Finding {ticket_id} not found")
    return item


def changes(
    tracker: Tracker,
    repo_key: str,
    since: datetime,
    until: datetime | None = None,
    limit: int = 50,
) -> dict:
    """
    What is new, closed, reopened, accepted in the time window?

    Based on the tickets' creation/update times: "closed in the window" means
    "closed now and last changed in the window". The exact counters per sync
    are additionally listed under runs[].import_stats.
    """
    items = fetch(tracker)
    limit = clamp(limit, 1, 500)

    def updated_in(v: dict) -> bool:
        return in_window(parse_ts(v["updated"]), since, until)

    new = [v for v in items if in_window(parse_ts(v["created"]), since, until)]
    closed = [v for v in items if v["status"] == "closed" and updated_in(v)]
    reopened = [v for v in items if v["status"] == "re-opened" and updated_in(v)]
    accepted = [v for v in items if v["status"] == "risk-accepted" and updated_in(v)]
    active = [v for v in items if v["status"] in ACTIVE]

    def section(values: list[dict]) -> dict:
        values = sorted(values, key=_SORTS["severity"])
        return {
            "count": len(values),
            **facets(values),
            "items": values[:limit],
            "truncated": len(values) > limit,
        }

    runs = scan_runs.list_runs(repo_key, since=since, until=until, limit=None)
    totals: Counter = Counter()
    for run in runs:
        for label in _IMPORT_LABELS:
            totals[label] += int((run.get("import_stats") or {}).get(label) or 0)
    return _header(tracker) | {
        "window": {
            "since": since.isoformat(),
            "until": until.isoformat() if until else None,
        },
        "new": section(new),
        "closed_fixed": section([v for v in closed if v["auto_closed"]]),
        "closed_manually": section(
            [v for v in closed if not v["auto_closed"] and not v["merged_duplicate"]]
        ),
        "merged_duplicates": section([v for v in closed if v["merged_duplicate"]]),
        "reopened": section(reopened),
        "risk_accepted": section(accepted),
        "active_now": {"count": len(active), **facets(active)},
        "runs": [
            {
                "run_id": r["run_id"],
                "status": r["status"],
                "trigger": r.get("trigger"),
                "queued_at": r.get("queued_at"),
                "finished_at": r.get("finished_at"),
                "import_stats": {
                    k: (r.get("import_stats") or {}).get(k) for k in _IMPORT_LABELS
                },
            }
            for r in runs
        ],
        "import_totals": dict(totals),
    }


# ==========================================================================
# Changes
# ==========================================================================


_STILL_DETECTED_WARNING = (
    "Still reported by the latest scan - the next sync will reopen it "
    "('Recheck'). Use status='risk-accepted' for deliberately accepted "
    "findings or false positives."
)


def _apply_status(
    tracker: Tracker,
    before: dict,
    status: str,
    resolution: str | None,
    comment: str | None,
    still_detected: set[str],
) -> dict:
    """Sets the status of a ticket and returns the result entry."""
    ticket_id = before["id"]
    try:
        _store(tracker, tracker.set_status(before, status, resolution))
        if comment:
            tracker.add_comment(ticket_id, comment)
    except requests.HTTPError as exc:
        return {"id": ticket_id, "ok": False, "error": _http_error(exc)}
    entry = {
        "id": ticket_id,
        "ok": True,
        "name": before["name"],
        "from": before["status"],
        "to": status,
    }
    if status == "closed" and before["dedup_key"] in still_detected:
        entry["warning"] = _STILL_DETECTED_WARNING
    return entry


def set_status(
    tracker: Tracker,
    ticket_ids: list[int],
    status: str,
    resolution: str | None = None,
    comment: str | None = None,
    still_detected: set[str] | None = None,
) -> dict:
    if status not in STATUSES:
        raise ValueError(f"status must be one of {list(STATUSES)}")
    if not ticket_ids:
        raise ValueError("Specify at least one finding ID")
    current = {v["id"]: v for v in fetch(tracker)}
    results = [
        (
            _apply_status(
                tracker,
                current[ticket_id],
                status,
                resolution,
                comment,
                still_detected or set(),
            )
            if ticket_id in current
            else {"id": ticket_id, "ok": False, "error": "not found"}
        )
        for ticket_id in dict.fromkeys(int(i) for i in ticket_ids)
    ]
    ok = sum(1 for r in results if r["ok"])
    return _header(tracker) | {
        "updated": ok,
        "failed": len(results) - ok,
        "results": results,
    }


def _visible_id(tracker: Tracker, ticket_id: int) -> None:
    if int(ticket_id) not in {v["id"] for v in fetch(tracker)}:
        raise ValueError(f"Finding {ticket_id} not found")


def update_fields(tracker: Tracker, ticket_id: int, fields: dict[str, Any]) -> dict:
    fields = {k: v for k, v in fields.items() if v is not None}
    if not fields:
        raise ValueError("No fields specified")
    if set(fields) - tracker.editable:
        raise ValueError(
            f"Not editable in {tracker.name}: {sorted(set(fields) - tracker.editable)}"
        )
    _visible_id(tracker, ticket_id)
    try:
        updated = tracker.update(int(ticket_id), fields)
    except requests.HTTPError as exc:
        raise ValueError(f"Update failed: {_http_error(exc)}") from exc
    _store(tracker, updated)
    return updated


def add_comment(tracker: Tracker, ticket_id: int, text: str) -> dict:
    if not text.strip():
        raise ValueError("Comment text is empty")
    _visible_id(tracker, ticket_id)
    try:
        comment_id = tracker.add_comment(int(ticket_id), text.strip())
    except requests.HTTPError as exc:
        raise ValueError(f"Comment failed: {_http_error(exc)}") from exc
    return {
        "tracker": tracker.name,
        "finding_id": int(ticket_id),
        "comment_id": comment_id,
    }


# ==========================================================================
# Quality gate / overview
# ==========================================================================


def quality_gate(
    repo: RepositoryConfig, config: ConfigManager, items: list[dict]
) -> dict:
    counts = Counter(v["severity"] for v in items if v["status"] in ACTIVE)
    return gate_module.evaluate(config.get_quality_gate(repo.quality_gate), counts)


def overview(
    tracker: Tracker, repo: RepositoryConfig, config: ConfigManager, since: datetime
) -> dict:
    items = fetch(tracker)
    active = [v for v in items if v["status"] in ACTIVE]
    hidden = sorted(excluded_tools())
    return _header(tracker) | {
        "total": len(items),
        "active": {"count": len(active), **facets(active)},
        "needs_recheck": sum(1 for v in items if v["needs_recheck"]),
        "since": since.isoformat(),
        "new_since": sum(
            1 for v in items if in_window(parse_ts(v["created"]), since, None)
        ),
        "closed_since": sum(
            1
            for v in items
            if v["status"] == "closed"
            and not v["merged_duplicate"]
            and in_window(parse_ts(v["updated"]), since, None)
        ),
        "reopened_since": sum(
            1
            for v in items
            if v["status"] == "re-opened"
            and in_window(parse_ts(v["updated"]), since, None)
        ),
        "quality_gate": quality_gate(repo, config, items),
        "excluded_tools": hidden,
    }
