"""Scanner reports: list, read/filter findings per tool, compare runs."""

# The functions mirror the MCP server's tool parameters 1:1.
# pylint: disable=too-many-arguments,too-many-positional-arguments

import re
from datetime import UTC, datetime
from pathlib import Path

from scripts.config_manager import RepositoryConfig
from scripts.findings import DEDUP_KEY_PREFIX, PARSERS, _parse_reports
from scripts.scan import REPORTS_DIR

from .common import (
    SCAN_TYPES,
    SEVERITY_ORDER,
    clamp,
    in_window,
    norm_severities,
    norm_severity,
)
from .tickets import check_tool_visible, excluded_tools

# Like find_latest_report() in the import: helper files are not scan results.
_EXCLUDE = ("converted", ".imported")
_LINE_RE = re.compile(r"^Line: (\d+)[ \t]*$", re.MULTILINE)
_DESC_MAX = 2000


def _report_dir(repo: RepositoryConfig) -> Path:
    return REPORTS_DIR / repo.name


def _check_tool(tool: str) -> str:
    if tool not in PARSERS:
        raise ValueError(f"Unknown tool '{tool}' - allowed: {list(SCAN_TYPES)}")
    check_tool_visible(tool)
    return tool


def _visible_tools() -> list[str]:
    hidden = excluded_tools()
    return [t for t in PARSERS if t not in hidden]


def _report_files(repo: RepositoryConfig, tool: str) -> list[Path]:
    """Reports of a tool, newest first (by modification time, as in the import)."""
    folder = _report_dir(repo) / tool
    if not folder.is_dir():
        return []
    files = [f for f in folder.glob("*.json") if not any(p in f.name for p in _EXCLUDE)]
    return sorted(files, key=lambda f: f.stat().st_mtime, reverse=True)


def _mtime(path: Path) -> datetime:
    return datetime.fromtimestamp(path.stat().st_mtime, UTC)


def _file_info(tool: str, path: Path) -> dict:
    return {
        "tool": tool,
        "report": path.name,
        "created": _mtime(path).isoformat(timespec="seconds"),
        "size_bytes": path.stat().st_size,
    }


def list_reports(
    repo: RepositoryConfig,
    tools: list[str] | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    limit: int = 100,
) -> list[dict]:
    result = []
    for tool in tools or _visible_tools():
        for path in _report_files(repo, _check_tool(tool)):
            if in_window(_mtime(path), since, until):
                result.append(_file_info(tool, path))
    result.sort(key=lambda r: r["created"], reverse=True)
    return result[: clamp(limit, 1, 1000)]


def latest_reports(repo: RepositoryConfig) -> dict[str, dict | None]:
    result: dict[str, dict | None] = {}
    for tool in _visible_tools():
        files = _report_files(repo, tool)
        result[tool] = _file_info(tool, files[0]) if files else None
    return result


def resolve_report(
    repo: RepositoryConfig,
    tool: str,
    report: str = "latest",
    before: datetime | None = None,
) -> Path:
    """
    report: "latest", "previous" (second newest) or a file name from list_reports.
    before: newest report with timestamp <= before (for "since date X").
    """
    files = _report_files(repo, _check_tool(tool))
    if not files:
        raise ValueError(f"No {tool} reports available for {repo.name}")
    if before is not None:
        older = [f for f in files if _mtime(f) <= before]
        if not older:
            raise ValueError(f"No {tool} report available before {before.isoformat()}")
        return older[0]
    if report in ("", "latest"):
        return files[0]
    if report == "previous":
        if len(files) < 2:
            raise ValueError(f"Only one {tool} report available - no predecessor")
        return files[1]
    for path in files:
        if path.name == report:
            return path
    raise ValueError(f"Report '{report}' not found (see list_reports)")


def _strip_dedup(desc: str) -> str:
    idx = desc.find(f"\n\n---\n{DEDUP_KEY_PREFIX}")
    return desc[:idx] if idx >= 0 else desc


def parse_report(tool: str, path: Path) -> list[dict]:
    """Findings of a report in the unified format (as they are imported)."""
    findings = []
    for raw in PARSERS[tool](path):
        data = str(raw.get("data", ""))
        line = _LINE_RE.search(data)
        refs = [r if isinstance(r, str) else r.get("name") for r in raw.get("refs", [])]
        findings.append(
            {
                "dedup_key": raw.get("_dedup_key", ""),
                "tool": tool,
                "name": raw.get("name", ""),
                "severity": norm_severity(raw.get("severity")),
                "external_id": raw.get("external_id"),
                "advisories": raw.get("_advisories") or [],
                "file": raw.get("_file") or None,
                "line": int(line.group(1)) if line else None,
                "data": data,
                "refs": [r for r in refs if r],
                "description": _strip_dedup(str(raw.get("desc", ""))),
            }
        )
    return findings


def _matches(
    finding: dict,
    severities: set[str] | None,
    search: str | None,
    file: str | None,
    external_id: str | None,
) -> bool:
    if severities and finding["severity"] not in severities:
        return False
    if file and file.lower() not in (finding.get("file") or "").lower():
        return False
    if (
        external_id
        and external_id.lower() != str(finding.get("external_id") or "").lower()
    ):
        return False
    if search:
        haystack = " ".join(
            str(finding.get(k) or "") for k in ("name", "description", "data", "file")
        ).lower()
        if search.lower() not in haystack:
            return False
    return True


def _severity_counts(findings: list[dict]) -> dict[str, int]:
    counts = dict.fromkeys(SEVERITY_ORDER, 0)
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return {k: v for k, v in counts.items() if v}


def _sort_key(finding: dict) -> tuple:
    sev = finding["severity"]
    rank = SEVERITY_ORDER.index(sev) if sev in SEVERITY_ORDER else len(SEVERITY_ORDER)
    return (rank, finding.get("file") or "", finding.get("line") or 0, finding["name"])


def _shape(finding: dict, include_description: bool, status: dict | None) -> dict:
    item = {k: v for k, v in finding.items() if k != "description"}
    item["cves"] = [a for a in finding.get("advisories", []) if a.startswith("CVE-")]
    if include_description:
        item["description"] = finding["description"][:_DESC_MAX]
    if status is not None:
        item["ticket"] = status.get(finding["dedup_key"])
    return item


def report_findings(
    repo: RepositoryConfig,
    tool: str,
    report: str = "latest",
    severities: list[str] | None = None,
    search: str | None = None,
    file: str | None = None,
    external_id: str | None = None,
    include_description: bool = False,
    ticket_status: dict | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict:
    path = resolve_report(repo, tool, report)
    findings = parse_report(tool, path)
    sev = norm_severities(severities)
    matched = sorted(
        (f for f in findings if _matches(f, sev, search, file, external_id)),
        key=_sort_key,
    )
    limit = clamp(limit, 1, 500)
    page = matched[offset : offset + limit]
    return {
        "repository": repo.key,
        "report": _file_info(tool, path),
        "total_in_report": len(findings),
        "by_severity_in_report": _severity_counts(findings),
        "matched": len(matched),
        "offset": offset,
        "returned": len(page),
        "findings": [_shape(f, include_description, ticket_status) for f in page],
    }


def diff_reports(
    repo: RepositoryConfig,
    tool: str,
    base: str = "previous",
    target: str = "latest",
    since: datetime | None = None,
    severities: list[str] | None = None,
    ticket_status: dict | None = None,
    limit: int = 100,
) -> dict:
    """
    Compares two reports of a tool by dedup_key.

    since: the baseline is the newest report before this time (instead of base).
    """
    base_path = resolve_report(repo, tool, base, before=since)
    target_path = resolve_report(repo, tool, target)
    old = {f["dedup_key"]: f for f in parse_report(tool, base_path)}
    new = {f["dedup_key"]: f for f in parse_report(tool, target_path)}
    sev = norm_severities(severities)

    def pick(keys: set[str], source: dict) -> list[dict]:
        items = sorted(
            (source[k] for k in keys if not sev or source[k]["severity"] in sev),
            key=_sort_key,
        )
        return items

    added = pick(set(new) - set(old), new)
    resolved = pick(set(old) - set(new), old)
    limit = clamp(limit, 1, 500)
    return {
        "repository": repo.key,
        "tool": tool,
        "base": _file_info(tool, base_path),
        "target": _file_info(tool, target_path),
        "counts": {
            "new": len(added),
            "resolved": len(resolved),
            "unchanged": len(set(new) & set(old)),
            "base_total": len(old),
            "target_total": len(new),
        },
        "new_by_severity": _severity_counts(added),
        "resolved_by_severity": _severity_counts(resolved),
        "new": [_shape(f, False, ticket_status) for f in added[:limit]],
        "resolved": [_shape(f, False, ticket_status) for f in resolved[:limit]],
        "truncated": len(added) > limit or len(resolved) > limit,
    }


def import_view(repo: RepositoryConfig) -> list[dict]:
    """
    Findings exactly as the next tracker sync sees them: newest reports of
    all tools, CVE findings from Trivy/OSV/Dependency-Check merged.
    """
    if not _report_dir(repo).is_dir():
        return []
    findings, _counts, _complete = _parse_reports(_report_dir(repo))
    return findings


def ticket_keys(repo: RepositoryConfig) -> tuple[set[str], dict[str, str]]:
    """
    Current ticket keys and mapping tool finding -> merged ticket.

    The report view works per tool (own dedup_key per tool), the tracker sync
    merges CVE findings per incident - the mapping connects the two.
    """
    findings = import_view(repo)
    member_to_ticket = {
        member: f["_dedup_key"]
        for f in findings
        for member in f.get("_member_keys", [])
    }
    return {f["_dedup_key"] for f in findings}, member_to_ticket


def link_ticket_status(repo: RepositoryConfig, status: dict[str, dict]) -> dict:
    """Extends status (ticket key -> ticket) with the keys of the tool findings."""
    _keys, member_to_ticket = ticket_keys(repo)
    linked = dict(status)
    for member, ticket in member_to_ticket.items():
        if ticket in status:
            linked[member] = status[ticket]
    return linked
