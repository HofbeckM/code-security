"""
Shared parts of all ticket trackers.

Every tracker stores a finding as a ticket whose title is the finding name
("[Trivy][OSV] CVE-...") and whose text is the finding description plus the
location data and the dedup key. ticket_item() turns such a ticket into the
normalized dict used by the MCP server, independent of the tracker.
"""

import re
from abc import ABC, abstractmethod
from typing import Any

from scripts.config_manager import SCANNERS
from scripts.findings import (
    AUTO_CLOSE_MARKER,
    DEDUP_KEY_PREFIX,
    MERGED_MARKER,
    RECHECK_HINT,
    _repo_relative,
    _tool_label,
    _vuln_tools,
)

STATUSES = ("open", "re-opened", "closed", "risk-accepted")
ACTIVE = ("open", "re-opened")
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info", "unclassified")
_SEVERITY_ALIASES = {
    "med": "medium",
    "moderate": "medium",
    "informational": "info",
    "information": "info",
}
TOOL_ORDER = SCANNERS
# Counters of a tracker sync in display order (Faraday adds moved/adopted/merged)
SYNC_LABELS = (
    "created",
    "skipped",
    "unchanged",
    "updated",
    "moved",
    "closed",
    "reopened",
    "rechecked",
    "adopted",
    "merged",
    "filtered",
    "deferred",
    "errors",
)

_FILE_RE = re.compile(r"^\*\*(?:File|Target|Source):\*\* (.+)$", re.MULTILINE)
_LINE_RE = re.compile(r"^Line: (\d+)[ \t]*$", re.MULTILINE)
_PACKAGE_RE = re.compile(r"^\*\*Package:\*\* (.+)$", re.MULTILINE)
# Merged tickets: "**CVE:**"; older OSV tickets: "**Aliases:**".
_CVE_LINES_RE = re.compile(r"^\*\*(?:CVE|Aliases):\*\* (.+)$", re.MULTILINE)
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
DESC_MAX = 4000


class TrackerError(RuntimeError):
    """Tracker not usable (configuration, permissions, connectivity)."""


def norm_severity(value: str | None) -> str:
    sev = str(value or "unclassified").strip().lower()
    return _SEVERITY_ALIASES.get(sev, sev)


def severity_rank(value: str | None) -> int:
    sev = norm_severity(value)
    return SEVERITY_ORDER.index(sev) if sev in SEVERITY_ORDER else len(SEVERITY_ORDER)


def at_least(severity: str | None, minimum: str | None) -> bool:
    """severity >= minimum (critical > high > medium > low > info)."""
    if not minimum:
        return True
    return severity_rank(severity) <= severity_rank(minimum)


def clean_desc(desc: str) -> str:
    """Description without the dedup key footer written by the Faraday import."""
    idx = desc.find(f"\n\n---\n{DEDUP_KEY_PREFIX}")
    return desc[:idx] if idx >= 0 else desc


def _group(regex: re.Pattern, text: str) -> str | None:
    match = regex.search(text)
    return match.group(1).strip() if match else None


def ticket_cves(name: str, desc: str, external_id: str = "", cves=()) -> list[str]:
    """CVE IDs from external ID, name, CVE field and description."""
    text = " ".join(
        [str(external_id or ""), str(name or "")]
        + [str(c) for c in cves or []]
        + _CVE_LINES_RE.findall(desc)
    )
    return sorted({c.upper() for c in _CVE_RE.findall(text)})


def resolution_flags(status: str | None, resolution: str) -> dict:
    """Flags derived from the Faraday resolution markers."""
    return {
        "resolution": resolution or None,
        "auto_closed": status == "closed" and resolution == AUTO_CLOSE_MARKER,
        "needs_recheck": resolution.startswith(RECHECK_HINT),
        "merged_duplicate": resolution.startswith(MERGED_MARKER),
    }


def ticket_item(  # pylint: disable=too-many-arguments
    *,
    ticket_id: Any,
    name: str,
    desc: str,
    data: str,
    severity: str | None,
    status: str,
    dedup_key: str | None,
    flags: dict,
    created: str | None,
    updated: str | None,
    external_id: str | None = None,
    cves=(),
    tags=(),
    extra: dict | None = None,
) -> dict:
    """Normalized ticket as returned by the MCP tools."""
    tools = _vuln_tools({"name": name})
    file_path = _group(_FILE_RE, desc)
    line = _group(_LINE_RE, data)
    item = {
        "id": ticket_id,
        "name": name,
        "tool": _tool_label(tools) if tools else "manual",
        "tools": [t for t in TOOL_ORDER if t in tools] or ["manual"],
        "cves": ticket_cves(name, desc, external_id or "", cves),
        "severity": norm_severity(severity),
        "status": status,
        "resolution": flags.get("resolution"),
        "auto_closed": bool(flags.get("auto_closed")),
        "needs_recheck": bool(flags.get("needs_recheck")),
        "merged_duplicate": bool(flags.get("merged_duplicate")),
        "confirmed": flags.get("confirmed"),
        "external_id": external_id or None,
        "file": _repo_relative(file_path) if file_path else None,
        "package": _group(_PACKAGE_RE, desc),
        "line": int(line) if line else None,
        "created": created,
        "updated": updated,
        "tags": list(tags or []),
        "dedup_key": dedup_key or None,
    }
    if extra:
        item.update(extra)
    return item


class Tracker(ABC):
    """
    A ticket tracker. sync() is used by the scan pipeline, the remaining
    methods by the MCP server (normalized tickets, see ticket_item()).
    """

    name: str = ""
    # Fields that update() accepts
    editable: frozenset[str] = frozenset()

    def __init__(self) -> None:
        # dedup keys of risk-accepted tickets, filled by sync() - the quality
        # gate does not count accepted risks.
        self.accepted_keys: set[str] = set()

    @property
    @abstractmethod
    def cache_key(self) -> str:
        """Unique key of the ticket store, e.g. 'github:owner/name'."""

    @property
    @abstractmethod
    def location(self) -> str:
        """Human readable location (workspace, repository, product)."""

    @abstractmethod
    def sync(self, findings: list[dict], complete_tools: set[str]) -> dict:
        """Synchronizes the current findings; returns statistics."""

    @abstractmethod
    def download(self) -> list[dict]:
        """All tickets (normalized)."""

    @abstractmethod
    def get(self, ticket_id: Any) -> dict:
        """One ticket with details and comments (normalized, full)."""

    @abstractmethod
    def set_status(self, item: dict, status: str, resolution: str | None) -> dict:
        """Changes the status; returns the updated normalized ticket."""

    @abstractmethod
    def add_comment(self, ticket_id: Any, text: str) -> Any:
        """Adds a comment; returns its ID."""

    @abstractmethod
    def update(self, ticket_id: Any, fields: dict) -> dict:
        """Changes fields (see editable); returns the normalized ticket."""

    def remove(self, action: str) -> str:
        """Clean-up when the repository is removed ("keep" = nothing)."""
        if action == "keep":
            return "kept"
        return f"'{action}' is not supported by {self.name} - nothing changed"
