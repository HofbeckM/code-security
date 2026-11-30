#!/usr/bin/env python3
"""
Faraday tracker sync (also usable as a standalone CLI).

Synchronizes the parsed findings (scripts/findings.py) into a Faraday
workspace. Each finding carries a dedup_key (tool, vulnerability/rule ID,
file, line), so repeated scans never create duplicates; findings that are no
longer reported are closed, returning ones reopened, findings whose only
change is the line number keep their ticket, and single-tool CVE tickets of
older versions are migrated to one ticket per incident.
"""

# Faraday sync incl. CVE ticket migration and line-shift handling.
# pylint: disable=too-many-lines
# The project imports deliberately follow the sys.path bootstrap below so the
# script can also be run directly (not only as a module).
# pylint: disable=wrong-import-position

import argparse
import json
import os
import re
import sys
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

load_dotenv()

import requests

sys.path.insert(0, str(Path(__file__).parent.parent))

from scripts.findings import (
    AUTO_CLOSE_MARKER,
    DEDUP_KEY_PREFIX,
    MERGED_MARKER,
    RECHECK_HINT,
    _extract_dedup_keys,
    _parse_reports,
    _ticket_incident_keys,
    _tool_label,
    _tools_complete,
    _vuln_dedup_key,
    _vuln_tool,
    _vuln_tools,
)
from utils.helpers import setup_logging

logger = setup_logging("faraday-import")


class FaradayClient:
    """Client for the Faraday REST API v3."""

    def __init__(
        self, base_url: str, user: str = "", password: str = "", api_token: str = ""
    ):
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()
        self.api_token = api_token
        if api_token:
            self.session.headers["Authorization"] = f"Token {api_token}"
        elif user and password:
            self._login(user, password)

    def _login(self, user: str, password: str) -> None:
        """Authenticates via username/password and session cookie."""
        url = f"{self.base_url}/_api/login"
        resp = self.session.post(
            url, json={"email": user, "password": password}, timeout=30
        )
        resp.raise_for_status()
        logger.info("Faraday login successful as '%s'", user)

    def _get(self, endpoint: str, params: dict | None = None) -> Any:
        url = f"{self.base_url}/_api/v3/{endpoint.lstrip('/')}"
        resp = self.session.get(url, params=params, timeout=60)
        resp.raise_for_status()
        return resp.json()

    def _post(self, endpoint: str, data: dict) -> Any:
        url = f"{self.base_url}/_api/v3/{endpoint.lstrip('/')}"
        resp = self.session.post(url, json=data, timeout=60)
        resp.raise_for_status()
        return resp.json()

    def _put(self, endpoint: str, data: dict) -> Any:
        url = f"{self.base_url}/_api/v3/{endpoint.lstrip('/')}"
        resp = self.session.put(url, json=data, timeout=60)
        resp.raise_for_status()
        return resp.json()

    def _patch(self, endpoint: str, data: dict) -> Any:
        url = f"{self.base_url}/_api/v3/{endpoint.lstrip('/')}"
        resp = self.session.patch(url, json=data, timeout=60)
        resp.raise_for_status()
        return resp.json()

    def _delete(self, endpoint: str) -> None:
        url = f"{self.base_url}/_api/v3/{endpoint.lstrip('/')}"
        resp = self.session.delete(url, timeout=60)
        resp.raise_for_status()

    # --- Workspace ---

    def list_workspaces(self) -> list:
        return self._get("ws")

    def get_workspace(self, name: str) -> dict | None:
        try:
            return self._get(f"ws/{name}")
        except requests.HTTPError as e:
            if e.response is not None and e.response.status_code == 404:
                return None
            raise

    def create_workspace(self, name: str, description: str = "") -> dict:
        return self._post("ws", {"name": name, "description": description})

    def get_or_create_workspace(self, name: str, description: str = "") -> dict:
        ws = self.get_workspace(name)
        if ws:
            logger.info("Workspace exists: %s", name)
            return ws
        logger.info("Creating workspace: %s", name)
        return self.create_workspace(name, description)

    # --- Host ---

    def get_hosts(self, workspace: str) -> list:
        result = self._get(f"ws/{workspace}/hosts")
        if isinstance(result, dict):
            return result.get("rows", result.get("results", []))
        return result

    def create_host(self, workspace: str, ip: str, description: str = "") -> dict:
        return self._post(
            f"ws/{workspace}/hosts",
            {
                "ip": ip,
                "description": description,
            },
        )

    def get_or_create_host(
        self, workspace: str, ip: str, description: str = ""
    ) -> dict:
        hosts = self.get_hosts(workspace)
        for h in hosts:
            host_val = h.get("value", h) if isinstance(h, dict) else h
            if isinstance(host_val, dict) and host_val.get("ip") == ip:
                return host_val
            if isinstance(h, dict) and h.get("ip") == ip:
                return h
        return self.create_host(workspace, ip, description)

    # --- Vulnerabilities ---

    def get_vulns(self, workspace: str) -> list:
        result = self._get(f"ws/{workspace}/vulns")
        if isinstance(result, dict):
            return result.get("vulnerabilities", result.get("rows", []))
        return result

    def get_all_vulns_paged(self, workspace: str) -> list:
        """Fetches all vulnerabilities (Faraday returns all of them at once)."""
        result = self._get(f"ws/{workspace}/vulns")
        if isinstance(result, dict):
            rows = result.get("vulnerabilities", result.get("rows", []))
        else:
            rows = result if result else []

        all_vulns = []
        for row in rows:
            if isinstance(row, dict) and "value" in row:
                all_vulns.append(row["value"])
            else:
                all_vulns.append(row)
        return all_vulns

    def create_vuln(self, workspace: str, host_id: int, vuln_data: dict) -> dict:
        """Creates a vulnerability in Faraday."""
        payload = {
            "parent": host_id,
            "parent_type": "Host",
            "type": "Vulnerability",
            **vuln_data,
        }
        return self._post(f"ws/{workspace}/vulns", payload)

    def update_vuln(self, workspace: str, vuln_id: int, vuln_data: dict) -> dict:
        return self._put(f"ws/{workspace}/vulns/{vuln_id}", vuln_data)

    def patch_vuln(self, workspace: str, vuln_id: int, fields: dict) -> dict:
        return self._patch(f"ws/{workspace}/vulns/{vuln_id}", fields)

    def set_vuln_status(
        self, workspace: str, vuln_id: int, status: str, resolution: str = ""
    ) -> dict:
        return self.patch_vuln(
            workspace, vuln_id, {"status": status, "resolution": resolution}
        )

    def delete_vuln(self, workspace: str, vuln_id: int) -> None:
        self._delete(f"ws/{workspace}/vulns/{vuln_id}")


def _count(stats: dict, label: str, tool: str) -> None:
    stats[label] += 1
    by_tool = stats[f"{label}_by_tool"]
    by_tool[tool] = by_tool.get(tool, 0) + 1


# Line-based findings (Sonar, Gitleaks, Vulture) carry "Line: N" in the data field.
_LINE_RE = re.compile(r"^Line: (\d+)[ \t]*$", re.MULTILINE)


def _line_identity(name: str, data: str) -> tuple[str, int] | None:
    """Line-independent identity and line of a finding (None: no line)."""
    data = str(data)
    match = _LINE_RE.search(data)
    if not match:
        return None
    # For Gitleaks/Vulture the name also contains the line ("file:42").
    identity = _LINE_RE.sub("", data) + "|" + re.sub(r":\d+", "", str(name))
    return identity, int(match.group(1))


def _pair_by_line(
    stale: list[tuple[str, int]], fresh: list[tuple[str, int]]
) -> list[tuple[int, int]]:
    """
    Pairs the entries with the smallest line distance per identity.

    Returns (index in stale, index in fresh); each entry at most once.
    """
    groups: dict[str, tuple[list[int], list[int]]] = {}
    for i, (identity, _line) in enumerate(stale):
        groups.setdefault(identity, ([], []))[0].append(i)
    for j, (identity, _line) in enumerate(fresh):
        if identity in groups:
            groups[identity][1].append(j)

    pairs: list[tuple[int, int]] = []
    for stale_idx, fresh_idx in groups.values():
        candidates = sorted(
            (abs(stale[i][1] - fresh[j][1]), i, j) for i in stale_idx for j in fresh_idx
        )
        used_stale: set[int] = set()
        used_fresh: set[int] = set()
        for _distance, i, j in candidates:
            if i not in used_stale and j not in used_fresh:
                used_stale.add(i)
                used_fresh.add(j)
                pairs.append((i, j))
    return pairs


def _is_auto_closed(vuln: dict) -> bool:
    return (
        vuln.get("status") == "closed" and vuln.get("resolution") == AUTO_CLOSE_MARKER
    )


def _reopen_fields(vuln: dict) -> dict | None:
    """Fields to reopen a closed vuln that shows up in the scan again."""
    if vuln.get("status") != "closed":
        return None
    if _is_auto_closed(vuln):
        return {"status": "re-opened", "resolution": ""}
    previous = str(vuln.get("resolution") or "").strip()
    hint = f"{RECHECK_HINT} (previously: {previous})" if previous else RECHECK_HINT
    return {"status": "re-opened", "resolution": hint}


def _count_reopen(stats: dict, vuln: dict, tool: str) -> None:
    _count(stats, "reopened", tool)
    if not _is_auto_closed(vuln):
        _count(stats, "rechecked", tool)


def _patch_or_count_error(
    client: FaradayClient,
    workspace_name: str,
    vuln: dict,
    fields: dict,
    stats: dict,
    action: str,
) -> bool:
    """patch_vuln with error logging; errors count towards stats["errors"]."""
    try:
        client.patch_vuln(workspace_name, vuln["id"], fields)
    except requests.HTTPError:
        logger.exception("%s failed: %s", action, vuln.get("name"))
        stats["errors"] += 1
        return False
    return True


def _stale_line_vulns(
    existing_vulns: list[dict], current_keys: set[str], complete_tools: set[str]
) -> tuple[list[dict], list[tuple[str, int]]]:
    """No longer reported line-based vulns of tools that ran completely."""
    vulns: list[dict] = []
    identities: list[tuple[str, int]] = []
    for vuln in existing_vulns:
        key = _vuln_dedup_key(vuln)
        if _vuln_tool(vuln) not in complete_tools or not key or key in current_keys:
            continue
        identity = _line_identity(vuln.get("name", ""), vuln.get("data", ""))
        if identity:
            vulns.append(vuln)
            identities.append(identity)
    return vulns, identities


def _fresh_line_findings(
    new_findings: list[tuple[dict, str, str]],
) -> tuple[list[int], list[tuple[str, int]]]:
    """Positions and line identities of the new line-based findings."""
    positions: list[int] = []
    identities: list[tuple[str, int]] = []
    for pos, (finding, _tool, _key) in enumerate(new_findings):
        identity = _line_identity(finding.get("name", ""), finding.get("data", ""))
        if identity:
            positions.append(pos)
            identities.append(identity)
    return positions, identities


def _apply_line_shifts(
    client: FaradayClient,
    workspace_name: str,
    existing_vulns: list[dict],
    new_findings: list[tuple[dict, str, str]],
    current_keys: set[str],
    complete_tools: set[str],
    existing_dedup_keys: set[str],
    stats: dict,
) -> tuple[set[int], list[tuple[dict, str, str]]]:
    """
    Detects new findings that only arose from a shifted line.

    Instead of creating a duplicate, the existing vuln (whatever its status)
    is updated; its status is preserved. The new key is added to
    existing_dedup_keys.

    Returns:
        IDs of the updated vulns and the remaining new findings.
    """
    stale_vulns, stale = _stale_line_vulns(existing_vulns, current_keys, complete_tools)
    fresh_pos, fresh = _fresh_line_findings(new_findings)

    moved_ids: set[int] = set()
    consumed: set[int] = set()
    for i, j in _pair_by_line(stale, fresh):
        vuln = stale_vulns[i]
        finding, tool, key = new_findings[fresh_pos[j]]
        # Copy, so that a failed update does not corrupt the creation path.
        payload = _prepare_finding_payload(dict(finding), key)
        fields = {name: payload[name] for name in ("name", "desc", "data")}
        reopen = _reopen_fields(vuln)
        if not _patch_or_count_error(
            client, workspace_name, vuln, fields | (reopen or {}), stats, "Move"
        ):
            continue
        moved_ids.add(vuln["id"])
        consumed.add(fresh_pos[j])
        existing_dedup_keys.add(key)
        _count(stats, "moved", tool)
        if reopen:
            _count_reopen(stats, vuln, tool)

    remaining = [item for pos, item in enumerate(new_findings) if pos not in consumed]
    return moved_ids, remaining


def _sync_closed_state(
    client: FaradayClient,
    workspace_name: str,
    existing_vulns: list[dict],
    current_keys: set[str],
    complete_tools: set[str],
    stats: dict,
    handled_ids: set[int] | None = None,
) -> None:
    """
    Closes findings missing from their tool's current report and reopens
    closed ones as soon as they show up in the scan again. Manually closed
    ones get the hint RECHECK_HINT in resolution.

    Only tools in complete_tools (report parsed completely) are considered;
    other statuses (e.g. risk-accepted) are left untouched.
    handled_ids: vulns already moved (their stored key is outdated).
    """
    handled_ids = handled_ids or set()
    for vuln in existing_vulns:
        if vuln.get("id") in handled_ids or not _tools_complete(vuln, complete_tools):
            continue
        fields = _sync_fields(vuln, current_keys)
        if not fields or not _patch_or_count_error(
            client, workspace_name, vuln, fields, stats, "Status update"
        ):
            continue
        tool = _tool_label(_vuln_tools(vuln))
        if fields["status"] == "closed":
            _count(stats, "closed", tool)
        else:
            _count_reopen(stats, vuln, tool)


def _sync_fields(vuln: dict, current_keys: set[str]) -> dict | None:
    """Close (no longer reported) or reopen (reported again)."""
    key = _vuln_dedup_key(vuln)
    if not key:
        return None
    if key in current_keys:
        return _reopen_fields(vuln)
    if vuln.get("status") in ("open", "re-opened"):
        return {"status": "closed", "resolution": AUTO_CLOSE_MARKER}
    return None


def _prepare_finding_payload(finding: dict, dedup_key: str) -> dict:
    """Appends the dedup_key and converts the refs to the Faraday format."""
    # Append dedup_key to the description for later recognition
    finding["desc"] = (
        finding.get("desc", "") + f"\n\n---\n{DEDUP_KEY_PREFIX}{dedup_key}"
    )

    # Convert refs to the Faraday format: [{name: url}] instead of [url]
    if "refs" in finding:
        finding["refs"] = [
            {"name": ref, "type": "other"} if isinstance(ref, str) else ref
            for ref in finding["refs"]
        ]
    return finding


def _merged_fields(finding: dict, dedup_key: str) -> dict:
    """Fields a merged ticket takes over when it is updated."""
    payload = _prepare_finding_payload(dict(finding), dedup_key)
    return {
        name: payload[name]
        for name in ("name", "desc", "data", "external_id", "cve", "refs")
        if name in payload
    }


def _refresh_merged(
    client: FaradayClient,
    workspace_name: str,
    vuln: dict,
    finding: dict,
    dedup_key: str,
) -> bool:
    """
    Updates a merged ticket whose set of tools or title has changed. Status
    and severity (possibly adjusted manually) are kept.
    """
    try:
        client.patch_vuln(
            workspace_name, vuln["id"], _merged_fields(finding, dedup_key)
        )
    except requests.HTTPError:
        logger.exception("Update failed: %s", vuln.get("name"))
        return False
    return True


# Which legacy ticket survives the merge: deliberate decisions
# (risk-accepted) and recheck hints are not lost.
_ADOPT_PRIORITY = {"risk-accepted": 0, "re-opened": 1, "open": 2, "closed": 3}


# pylint: disable-next=too-many-arguments,too-many-positional-arguments
def _adopt_merged(
    client: FaradayClient,
    workspace_name: str,
    existing_vulns: list[dict],
    new_findings: list[tuple[dict, str, str]],
    alias_keys: dict[str, list[str]],
    existing_dedup_keys: set[str],
    stats: dict,
    complete_tools: set[str] | None = None,
    current_keys: set[str] | None = None,
) -> tuple[set[int], list[tuple[dict, str, str]]]:
    """
    Converts existing individual tickets into merged CVE tickets.

    Per incident one legacy ticket is kept (history, comments, status) and
    receives the incident's name/description/key; further open legacy tickets
    of the same incident are closed as duplicates. If a tool of the existing
    ticket did not report completely in this run, the ticket stays unchanged.

    Returns:
        IDs of all involved legacy tickets and the findings still to be created.
    """
    complete_tools = complete_tools or set()
    current = current_keys or set()
    by_key = _index_by_incident(existing_vulns)

    handled: set[int] = set()
    remaining: list[tuple[dict, str, str]] = []
    for finding, tool, key in new_findings:
        candidates = {
            v["id"]: v
            for alias in [key, *alias_keys.get(key, [])]
            for v in by_key.get(alias, [])
            if v["id"] not in handled
            # Tickets that exactly match another current finding stay
            # there.
            and not (_vuln_dedup_key(v) in current and _vuln_dedup_key(v) != key)
        }
        if not candidates:
            remaining.append((finding, tool, key))
            continue

        keeper = min(
            candidates.values(),
            key=lambda v: (_ADOPT_PRIORITY.get(v.get("status"), 9), v["id"]),
        )
        if _vuln_tools(keeper) - set(tool.split("+")) - complete_tools:
            # Partial run: a tool of the ticket did not run completely - do not
            # rename and do not create anything new.
            handled.add(keeper["id"])
            stats["skipped"] += 1
            continue
        fields = _merged_fields(finding, key)
        fields["severity"] = finding["severity"]
        reopen = _reopen_fields(keeper)
        if not _patch_or_count_error(
            client,
            workspace_name,
            keeper,
            fields | (reopen or {}),
            stats,
            "Merge",
        ):
            remaining.append((finding, tool, key))
            continue
        handled.update(candidates)
        existing_dedup_keys.add(key)
        _count(stats, "adopted", tool)
        if reopen:
            _count_reopen(stats, keeper, tool)
        _close_merged_duplicates(
            client, workspace_name, candidates.values(), keeper, tool, stats
        )
    return handled, remaining


def _index_by_incident(existing_vulns: list[dict]) -> dict[str, list[dict]]:
    """Vulns per own key and per incident key (merged tickets)."""
    by_key: dict[str, list[dict]] = {}
    for vuln in existing_vulns:
        own_key = _vuln_dedup_key(vuln)
        for key in {own_key} | _ticket_incident_keys(vuln):
            if key:
                by_key.setdefault(key, []).append(vuln)
    return by_key


def _close_merged_duplicates(
    client: FaradayClient,
    workspace_name: str,
    candidates: Iterable[dict],
    keeper: dict,
    tool: str,
    stats: dict,
) -> None:
    """Closes the remaining open legacy tickets of an incident as duplicates."""
    for vuln in candidates:
        if vuln["id"] == keeper["id"] or vuln.get("status") not in (
            "open",
            "re-opened",
        ):
            continue
        try:
            client.set_vuln_status(
                workspace_name,
                vuln["id"],
                "closed",
                f"{MERGED_MARKER} #{keeper['id']}",
            )
        except requests.HTTPError:
            logger.exception("Duplicate not closed: %s", vuln.get("name"))
            stats["errors"] += 1
            continue
        _count(stats, "merged", tool)


def import_findings_to_faraday(
    client: FaradayClient,
    workspace_name: str,
    findings: list[dict],
    host_ip: str = "0.0.0.0",
    complete_tools: set[str] | None = None,
    accepted_out: set[str] | None = None,
) -> dict:
    """
    Imports findings into Faraday with deduplication.

    Each finding has a _dedup_key. Before the import it is checked whether
    a vuln with the same key already exists. If so, it is skipped (no
    duplicate). Findings that only have a new key because of a shifted
    line update the existing vuln.

    complete_tools: tools whose report was parsed completely. Their
    existing findings that no longer appear in findings are closed.

    Returns:
        Dict with statistics: created, skipped, moved, closed, reopened, errors
    """
    stats = _new_import_stats()
    complete_tools = complete_tools or set()

    if not findings and not complete_tools:
        return stats

    # Ensure workspace
    client.get_or_create_workspace(workspace_name, f"Security Scans - {workspace_name}")

    # Ensure host
    host = client.get_or_create_host(
        workspace_name, host_ip, f"Scan Target {workspace_name}"
    )
    host_id = host.get("id", host.get("_id", 0))

    # Load existing vulns for deduplication
    existing_vulns = client.get_all_vulns_paged(workspace_name)
    existing_dedup_keys = _extract_dedup_keys(existing_vulns)
    accepted_keys = {
        key
        for v in existing_vulns
        if v.get("status") == "risk-accepted" and (key := _vuln_dedup_key(v))
    }
    if accepted_out is not None:
        accepted_out.update(accepted_keys)

    logger.info(
        "Existing findings in Faraday: %d (%d of them with dedup_key)",
        len(existing_vulns),
        len(existing_dedup_keys),
    )

    current_keys = {f.get("_dedup_key", "") for f in findings}
    new_findings, alias_keys = _skip_known_findings(
        client,
        workspace_name,
        findings,
        existing_vulns,
        existing_dedup_keys,
        complete_tools,
        stats,
    )

    if accepted_out is not None:
        # Accepted tickets still carrying an old key are re-keyed below; the
        # gate must already count them as accepted under the new key.
        accepted_out.update(
            key
            for key, aliases in alias_keys.items()
            if accepted_keys.intersection(aliases)
        )

    adopted_ids, new_findings = _adopt_merged(
        client,
        workspace_name,
        existing_vulns,
        new_findings,
        alias_keys,
        existing_dedup_keys,
        stats,
        complete_tools,
        current_keys,
    )

    moved_ids, new_findings = _apply_line_shifts(
        client,
        workspace_name,
        existing_vulns,
        new_findings,
        current_keys,
        complete_tools,
        existing_dedup_keys,
        stats,
    )

    _create_findings(
        client, workspace_name, host_id, new_findings, existing_dedup_keys, stats
    )
    _sync_closed_state(
        client,
        workspace_name,
        existing_vulns,
        current_keys,
        complete_tools,
        stats,
        handled_ids=moved_ids | adopted_ids,
    )
    _log_status_updates(stats)
    return stats


def _new_import_stats() -> dict:
    labels = ("moved", "closed", "reopened", "rechecked", "adopted", "merged")
    labels += ("updated",)
    return (
        {"created": 0, "skipped": 0, "errors": 0, "by_tool": {}}
        | dict.fromkeys(labels, 0)
        | {f"{label}_by_tool": {} for label in labels}
    )


def _log_status_updates(stats: dict) -> None:
    for label in ("moved", "closed", "reopened", "rechecked", "adopted", "merged"):
        if stats[label]:
            logger.info(
                "Status update %s: %d (%s)",
                label,
                stats[label],
                stats[f"{label}_by_tool"],
            )


def _count_created_or_skipped(stats: dict, tool: str, label: str) -> None:
    stats[label] += 1
    stats["by_tool"].setdefault(tool, {"created": 0, "skipped": 0})[label] += 1


# pylint: disable-next=too-many-arguments,too-many-positional-arguments
def _skip_known_findings(
    client: FaradayClient,
    workspace_name: str,
    findings: list[dict],
    existing_vulns: list[dict],
    existing_dedup_keys: set[str],
    complete_tools: set[str],
    stats: dict,
) -> tuple[list[tuple[dict, str, str]], dict[str, list[str]]]:
    """
    Separates already existing findings (merged tickets may get their new
    title in the process) and returns the new ones along with alias keys.
    """
    new_findings: list[tuple[dict, str, str]] = []
    alias_keys: dict[str, list[str]] = {}
    vuln_by_key = {key: v for v in existing_vulns if (key := _vuln_dedup_key(v))}
    for finding in findings:
        # Internal fields (prefix "_") must not be sent to Faraday.
        meta = {k: finding.pop(k) for k in [k for k in finding if k.startswith("_")]}
        tool = meta.get("_tool", "unknown")
        dedup_key = meta.get("_dedup_key", "")
        if meta.get("_alias_keys"):
            alias_keys[dedup_key] = meta["_alias_keys"]
        if dedup_key not in existing_dedup_keys:
            new_findings.append((finding, tool, dedup_key))
            continue
        _count_created_or_skipped(stats, tool, "skipped")
        existing = vuln_by_key.get(dedup_key)
        if (
            "_alias_keys" in meta
            and existing
            and existing["name"] != finding["name"]
            # Only drop tools from the name if they ran completely in this
            # run (otherwise e.g. "[OSV]" vanishes because OSV failed).
            and not _vuln_tools(existing) - set(tool.split("+")) - complete_tools
        ):
            if _refresh_merged(client, workspace_name, existing, finding, dedup_key):
                _count(stats, "updated", tool)
            else:
                stats["errors"] += 1
    return new_findings, alias_keys


def _create_findings(
    client: FaradayClient,
    workspace_name: str,
    host_id: Any,
    new_findings: list[tuple[dict, str, str]],
    existing_dedup_keys: set[str],
    stats: dict,
) -> None:
    for finding, tool, dedup_key in new_findings:
        # Twin within the same run
        if dedup_key in existing_dedup_keys:
            _count_created_or_skipped(stats, tool, "skipped")
            continue
        try:
            client.create_vuln(
                workspace_name, host_id, _prepare_finding_payload(finding, dedup_key)
            )
        except requests.HTTPError:
            # Errors do not count in by_tool; the entry should still exist.
            stats["by_tool"].setdefault(tool, {"created": 0, "skipped": 0})
            logger.exception("Import error: %s", finding.get("name", "?"))
            stats["errors"] += 1
            continue
        _count_created_or_skipped(stats, tool, "created")
        severity = finding.get("severity")
        severity = "medium" if severity == "med" else severity
        by_sev = stats.setdefault("created_by_severity", {})
        by_sev[severity] = by_sev.get(severity, 0) + 1
        existing_dedup_keys.add(dedup_key)  # For duplicates within a run


def merge_line_shift_duplicates(
    client: FaradayClient,
    workspace_name: str,
    current_keys: set[str],
    complete_tools: set[str],
    apply: bool = False,
    backup_path: Path | None = None,
) -> dict:
    """
    One-off cleanup of duplicates caused by shifted lines.

    The older, no longer reported vuln keeps its history and status and takes
    over the data of the newer, open duplicate, which is deleted.
    Without apply, duplicates are only counted.
    """
    vulns = client.get_all_vulns_paged(workspace_name)
    if apply and backup_path:
        backup_path.parent.mkdir(parents=True, exist_ok=True)
        backup_path.write_text(json.dumps(vulns), encoding="utf-8")

    old_vulns, old, live_vulns, live = _split_by_line_identity(
        vulns, current_keys, complete_tools
    )

    def created(vuln: dict) -> str:
        return vuln.get("metadata", {}).get("create_time", "")

    result: dict = {"duplicates": 0, "merged": 0, "errors": 0, "by_tool": {}}
    for i, j in _pair_by_line(old, live):
        older, newer = old_vulns[i], live_vulns[j]
        if newer.get("status") != "open" or created(newer) <= created(older):
            continue
        tool = _vuln_tool(older)
        result["duplicates"] += 1
        result["by_tool"][tool] = result["by_tool"].get(tool, 0) + 1
        if apply:
            _merge_line_duplicate(client, workspace_name, older, newer, result)
    return result


def _split_by_line_identity(
    vulns: list[dict], current_keys: set[str], complete_tools: set[str]
) -> tuple[list[dict], list[tuple[str, int]], list[dict], list[tuple[str, int]]]:
    """Line-based vulns split into no longer (old) and currently reported ones."""
    old_vulns: list[dict] = []
    old: list[tuple[str, int]] = []
    live_vulns: list[dict] = []
    live: list[tuple[str, int]] = []
    for vuln in vulns:
        key = _vuln_dedup_key(vuln)
        if _vuln_tool(vuln) not in complete_tools or not key:
            continue
        identity = _line_identity(vuln.get("name", ""), vuln.get("data", ""))
        if not identity:
            continue
        if key in current_keys:
            live_vulns.append(vuln)
            live.append(identity)
        else:
            old_vulns.append(vuln)
            old.append(identity)
    return old_vulns, old, live_vulns, live


def _merge_line_duplicate(
    client: FaradayClient, workspace_name: str, older: dict, newer: dict, result: dict
) -> None:
    fields = {
        "name": newer.get("name", ""),
        "desc": newer.get("desc", ""),
        "data": newer.get("data", ""),
    }
    fields.update(_reopen_fields(older) or {})
    # Delete first: Faraday rejects identical name/description/data (409).
    try:
        client.delete_vuln(workspace_name, newer["id"])
        client.patch_vuln(workspace_name, older["id"], fields)
    except requests.HTTPError:
        logger.exception("Merge failed: %s", older.get("name"))
        result["errors"] += 1
        return
    result["merged"] += 1


def import_all_reports(
    faraday_url: str,
    faraday_user: str,
    faraday_password: str,
    faraday_api_key: str,
    workspace_name: str,
    reports_dir: str,
    sonarqube_project: str | None = None,
) -> dict:
    """
    Imports all reports from the reports directory into Faraday.

    Returns:
        Dict with import statistics
    """
    client = FaradayClient(
        faraday_url,
        user=faraday_user,
        password=faraday_password,
        api_token=faraday_api_key,
    )

    reports_path = Path(reports_dir)
    if not reports_path.exists():
        logger.warning("Reports directory does not exist: %s", reports_dir)
        return {"error": "no reports dir"}

    # SonarQube export if a project is given
    if sonarqube_project:
        try:
            # Import here to avoid a circular dependency
            # pylint: disable-next=import-outside-toplevel
            from scripts.format_converter import export_sonarqube_findings

            sonarqube_dir = reports_path / "sonarqube"
            sonarqube_dir.mkdir(exist_ok=True)
            export_sonarqube_findings(sonarqube_project, sonarqube_dir)
            logger.info("SonarQube issues exported for: %s", sonarqube_project)
        # The export is optional and must not abort the import
        # pylint: disable-next=broad-exception-caught
        except Exception:
            logger.warning("SonarQube export failed", exc_info=True)

    all_findings, tool_counts, complete_tools = _parse_reports(reports_path)

    logger.info("Total: %d findings from %d tools", len(all_findings), len(tool_counts))

    # Import into Faraday
    stats = import_findings_to_faraday(
        client=client,
        workspace_name=workspace_name,
        findings=all_findings,
        host_ip="0.0.0.0",
        complete_tools=complete_tools,
    )
    stats["tool_counts_parsed"] = tool_counts
    return stats


def _merge_cli(args: argparse.Namespace) -> None:
    """CLI for merge_line_shift_duplicates (dry run unless --apply is given)."""
    reports_path = Path(args.reports_dir)
    findings, _counts, complete_tools = _parse_reports(reports_path)
    client = FaradayClient(
        args.url, user=args.user, password=args.password, api_token=args.api_key
    )
    backup = (
        reports_path.parent
        / "faraday-backups"
        / f"{args.workspace}-{time.strftime('%Y%m%d-%H%M%S')}.json"
    )
    result = merge_line_shift_duplicates(
        client,
        args.workspace,
        {f["_dedup_key"] for f in findings},
        complete_tools,
        apply=args.apply,
        backup_path=backup,
    )
    mode = "applied" if args.apply else "dry run (nothing written)"
    print(f"\nDuplicates caused by line shifts - {mode}")
    print(f"  Found          : {result['duplicates']} {result['by_tool']}")
    print(f"  Merged         : {result['merged']}")
    print(f"  Errors         : {result['errors']}")
    if args.apply:
        print(f"  Backup         : {backup}")
    sys.exit(0 if result["errors"] == 0 else 1)


def main():
    """Main function."""
    parser = argparse.ArgumentParser(
        description="Faraday import for security scan results",
    )
    parser.add_argument(
        "--url", "-u", default=os.getenv("FARADAY_URL", "http://localhost:5985")
    )
    parser.add_argument("--user", default=os.getenv("FARADAY_USER", "faraday"))
    parser.add_argument("--password", default=os.getenv("FARADAY_PASSWORD", ""))
    parser.add_argument("--api-key", default=os.getenv("FARADAY_API_KEY", ""))
    parser.add_argument(
        "--workspace", "-w", required=True, help="Faraday workspace name"
    )
    parser.add_argument(
        "--reports-dir", "-r", default="./reports", help="Directory with scan reports"
    )
    parser.add_argument(
        "--sonarqube-project", "-s", default=None, help="SonarQube project key"
    )
    parser.add_argument(
        "--merge-line-shifts",
        action="store_true",
        help="Merge duplicates caused by shifted lines (instead of importing)",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Actually run --merge-line-shifts (creates a backup first)",
    )

    args = parser.parse_args()

    if not args.password and not args.api_key:
        logger.error("Faraday password or API key required")
        sys.exit(1)

    if args.merge_line_shifts:
        _merge_cli(args)
        return

    results = import_all_reports(
        faraday_url=args.url,
        faraday_user=args.user,
        faraday_password=args.password,
        faraday_api_key=args.api_key,
        workspace_name=args.workspace,
        reports_dir=args.reports_dir,
        sonarqube_project=args.sonarqube_project,
    )

    print("\n" + "=" * 60)
    print("FARADAY IMPORT - Summary")
    print("=" * 60)

    parsed = results.get("tool_counts_parsed", {})
    print("\nParsed from reports:")
    total_parsed = 0
    for tool, count in parsed.items():
        print(f"  {tool:15s}: {count:4d} findings")
        total_parsed += count
    print(f"  {'TOTAL':15s}: {total_parsed:4d}")

    print("\nFaraday Import:")
    print(f"  Newly imported : {results.get('created', 0)}")
    print(f"  Moved          : {results.get('moved', 0)} (only line changed)")
    print(f"  Skipped        : {results.get('skipped', 0)} (duplicates)")
    print(f"  Closed         : {results.get('closed', 0)} (no longer in scan)")
    print(f"  Reopened       : {results.get('reopened', 0)}")
    print(
        "  of which to recheck (closed manually, still in scan): "
        f"{results.get('rechecked', 0)}"
    )
    print(
        "  CVE tickets adopted / duplicates closed / updated: "
        f"{results.get('adopted', 0)} / {results.get('merged', 0)} / "
        f"{results.get('updated', 0)}"
    )
    print(f"  Errors         : {results.get('errors', 0)}")

    by_tool = results.get("by_tool", {})
    if by_tool:
        print("\nPer tool:")
        for tool, counts in by_tool.items():
            print(
                f"  {tool:15s}: {counts['created']} new,"
                f" {counts['skipped']} skipped"
            )

    print()
    sys.exit(0 if results.get("errors", 0) == 0 else 1)


if __name__ == "__main__":
    main()
