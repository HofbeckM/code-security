"""
Faraday as ticket tracker.

Sync: scripts/import_to_faraday.py (dedup, auto-close/reopen, line shifts,
CVE ticket migration). Read/write access for the MCP server: the Faraday
REST API via FaradayClient.

Environment: FARADAY_URL, FARADAY_USER, FARADAY_PASSWORD or FARADAY_API_KEY.
"""

# FaradayClient only offers ready-made methods for vulns/workspaces; comments
# and single lookups use its generic HTTP helpers (_get/_post/...).
# pylint: disable=protected-access

import os
import threading
import time
from typing import Any

import requests

from scripts.findings import FARADAY_SEVERITY, _vuln_dedup_key
from scripts.import_to_faraday import FaradayClient, import_findings_to_faraday

from .base import (
    ACTIVE,
    DESC_MAX,
    Tracker,
    TrackerError,
    clean_desc,
    norm_severity,
    resolution_flags,
    ticket_item,
)

_CLIENT_TTL = 900
_client_lock = threading.Lock()
_client: tuple[FaradayClient, float] | None = None

# In the Faraday 5.22 vuln API, tags are read-only (dump_only).
_EDITABLE = frozenset({"severity", "confirmed", "resolution", "easeofresolution"})
_FARADAY_SEVERITY = {**FARADAY_SEVERITY, "info": "info", "unclassified": "unclassified"}
_EASE = ("trivial", "simple", "moderate", "difficult", "infeasible")


def _new_client() -> FaradayClient:
    url = os.getenv("FARADAY_URL", "http://localhost:5985")
    password = os.getenv("FARADAY_PASSWORD", "")
    token = os.getenv("FARADAY_API_KEY", "")
    if not password and not token:
        raise TrackerError("FARADAY_PASSWORD or FARADAY_API_KEY must be set")
    return FaradayClient(
        url,
        user=os.getenv("FARADAY_USER", "faraday"),
        password=password,
        api_token=token,
    )


def client(fresh: bool = False) -> FaradayClient:
    """Reused, logged-in client (the session is renewed regularly)."""
    global _client  # pylint: disable=global-statement
    with _client_lock:
        if fresh or _client is None or time.monotonic() - _client[1] > _CLIENT_TTL:
            _client = (_new_client(), time.monotonic())
        return _client[0]


def call(fn, *args, **kwargs):
    """Executes an API call; logs in again once if the session has expired."""
    try:
        return fn(client(), *args, **kwargs)
    except requests.HTTPError as exc:
        if exc.response is not None and exc.response.status_code in (401, 403):
            return fn(client(fresh=True), *args, **kwargs)
        raise


def http_error(exc: requests.HTTPError) -> str:
    resp = exc.response
    if resp is None:
        return str(exc)
    return f"HTTP {resp.status_code}: {resp.text[:300]}"


def normalize(vuln: dict, full: bool = False) -> dict:
    """Faraday vuln -> normalized ticket."""
    desc = str(vuln.get("desc") or vuln.get("description") or "")
    data = str(vuln.get("data") or "")
    meta = vuln.get("metadata") or {}
    status = vuln.get("status") or "open"
    item = ticket_item(
        ticket_id=vuln.get("id") or vuln.get("_id"),
        name=vuln.get("name") or "",
        desc=desc,
        data=data,
        severity=vuln.get("severity"),
        status=status,
        dedup_key=_vuln_dedup_key(vuln),
        flags={
            **resolution_flags(status, str(vuln.get("resolution") or "")),
            "confirmed": vuln.get("confirmed"),
        },
        created=meta.get("create_time") or vuln.get("date"),
        updated=meta.get("update_time") or vuln.get("update_date"),
        external_id=vuln.get("external_id"),
        cves=vuln.get("cve") or [],
        tags=vuln.get("tags") or [],
    )
    if full:
        refs = vuln.get("refs") or []
        item.update(
            description=clean_desc(desc)[:DESC_MAX],
            data=data,
            refs=[r.get("name") if isinstance(r, dict) else r for r in refs],
            cwe=vuln.get("cwe") or [],
            easeofresolution=vuln.get("easeofresolution"),
            creator=meta.get("creator"),
        )
    return item


class FaradayTracker(Tracker):
    """Tickets in one Faraday workspace per repository."""

    name = "faraday"
    editable = _EDITABLE

    def __init__(self, workspace: str):
        super().__init__()
        self.workspace = workspace

    @property
    def cache_key(self) -> str:
        return f"faraday:{self.workspace}"

    @property
    def location(self) -> str:
        return f"Faraday workspace '{self.workspace}'"

    def sync(self, findings: list[dict], complete_tools: set[str]) -> dict:
        self.accepted_keys = set()
        return import_findings_to_faraday(
            client=client(),
            workspace_name=self.workspace,
            findings=findings,
            host_ip="0.0.0.0",
            complete_tools=complete_tools,
            accepted_out=self.accepted_keys,
        )

    def download(self) -> list[dict]:
        try:
            raw = call(lambda c: c.get_all_vulns_paged(self.workspace))
        except requests.HTTPError as exc:
            if exc.response is not None and exc.response.status_code == 404:
                return []
            raise TrackerError(
                f"Faraday query failed ({self.workspace}): {http_error(exc)}"
            ) from exc
        return [normalize(v) for v in raw]

    def get(self, ticket_id: Any) -> dict:
        ws = self.workspace
        try:
            vuln = call(lambda c: c._get(f"ws/{ws}/vulns/{int(ticket_id)}"))
            comments = call(lambda c: c._get(f"ws/{ws}/comment"))
        except requests.HTTPError as exc:
            raise ValueError(
                f"Finding {ticket_id} in '{ws}' not retrievable: {http_error(exc)}"
            ) from exc
        item = normalize(vuln, full=True)
        rows = comments if isinstance(comments, list) else comments.get("rows", [])
        item["comments"] = [
            {"id": c.get("id") or c.get("_id"), "text": c.get("text")}
            for c in rows
            if c.get("object_type") == "vulnerability"
            and c.get("object_id") == int(ticket_id)
        ]
        return item

    def set_status(self, item: dict, status: str, resolution: str | None) -> dict:
        fields: dict[str, Any] = {"status": status}
        if resolution is not None or status in ACTIVE:
            fields["resolution"] = resolution or ""
        vuln = call(lambda c: c.patch_vuln(self.workspace, item["id"], fields))
        return normalize(vuln)

    def add_comment(self, ticket_id: Any, text: str) -> Any:
        created = call(
            lambda c: c._post(
                f"ws/{self.workspace}/comment",
                {
                    "object_type": "vulnerability",
                    "object_id": int(ticket_id),
                    "text": text,
                },
            )
        )
        return created.get("id") or created.get("_id")

    def update(self, ticket_id: Any, fields: dict) -> dict:
        if "severity" in fields:
            sev = norm_severity(fields["severity"])
            if sev not in _FARADAY_SEVERITY:
                raise ValueError(f"Unknown severity '{fields['severity']}'")
            fields["severity"] = _FARADAY_SEVERITY[sev]
        if "easeofresolution" in fields and fields["easeofresolution"] not in _EASE:
            raise ValueError(f"easeofresolution: {', '.join(_EASE)}")
        vuln = call(lambda c: c.patch_vuln(self.workspace, int(ticket_id), fields))
        return normalize(vuln)

    def remove(self, action: str) -> str:
        ws = self.workspace
        try:
            if action == "deactivate":
                call(
                    lambda c: c.session.put(
                        f"{c.base_url}/_api/v3/ws/{ws}/deactivate/", timeout=60
                    ).raise_for_status()
                )
            elif action == "delete":
                call(lambda c: c._delete(f"ws/{ws}"))
            else:
                return "kept"
        except requests.HTTPError as exc:
            if exc.response is not None and exc.response.status_code == 404:
                return "not present"
            return f"Error: {http_error(exc)}"
        return "ok"
