"""
DefectDojo as ticket tracker.

Per repository: product (name = defectdojo_product or the repository name)
-> engagement -> test "CodeAnalytics" (test type "CodeAnalytics"). Findings
are created and maintained through the REST API with unique_id_from_tool =
dedup key, so the matching does not depend on DefectDojo's deduplication
settings. Status mapping:
  active                                  -> open (re-opened after a reopen)
  inactive and mitigated                  -> closed
  false positive / risk accepted / out of scope -> risk-accepted
  duplicate                               -> closed (merged duplicate)
Tags set by CodeAnalytics: "codeanalytics", "tool:<tool>",
"codeanalytics-auto-closed", "codeanalytics-reopened", "codeanalytics-recheck".

Environment: DEFECTDOJO_URL, DEFECTDOJO_API_KEY (API v2 key of a user with
permission to create products in the product type). Settings:
trackers.defectdojo in config/repositories.yaml.
"""

import hashlib
import logging
import os
from datetime import date, timedelta
from typing import Any

import requests

from scripts.config_manager import DefectDojoSettings
from scripts.findings import _vuln_tools

from .base import (
    DESC_MAX,
    SEVERITY_ORDER,
    Tracker,
    TrackerError,
    norm_severity,
    ticket_item,
)
from .engine import PlanActions, SyncPolicy, Ticket, execute_plan, plan_sync

logger = logging.getLogger("tracker-defectdojo")

API_TIMEOUT = 60
TAG = "codeanalytics"
TAG_AUTO_CLOSED = "codeanalytics-auto-closed"
TAG_REOPENED = "codeanalytics-reopened"
TAG_RECHECK = "codeanalytics-recheck"
_STATE_TAGS = (TAG_AUTO_CLOSED, TAG_REOPENED, TAG_RECHECK)
_DD_SEVERITY = {
    "critical": ("Critical", "S0"),
    "high": ("High", "S1"),
    "medium": ("Medium", "S2"),
    "low": ("Low", "S3"),
    "info": ("Info", "S4"),
    "unclassified": ("Info", "S4"),
}
_DYNAMIC_TOOLS = {"zap"}


class DefectDojoClient:
    """Minimal DefectDojo API v2 client."""

    def __init__(self, url: str, api_key: str):
        if not url or not api_key:
            raise TrackerError(
                "DEFECTDOJO_URL and DEFECTDOJO_API_KEY must be set for the "
                "DefectDojo tracker"
            )
        self.api = f"{url.rstrip('/')}/api/v2"
        self.session = requests.Session()
        self.session.headers.update(
            {"Authorization": f"Token {api_key}", "Accept": "application/json"}
        )

    def request(self, method: str, path: str, **kwargs) -> Any:
        url = path if path.startswith("http") else f"{self.api}{path}"
        resp = self.session.request(method, url, timeout=API_TIMEOUT, **kwargs)
        if resp.status_code >= 400:
            raise requests.HTTPError(
                f"{resp.status_code} {method} {path}: {resp.text[:300]}",
                response=resp,
            )
        return resp.json() if resp.content else {}

    def list(self, path: str, params: dict | None = None) -> list[dict]:
        items: list[dict] = []
        url: str | None = path
        query = {"limit": 500, **(params or {})}
        while url:
            page = self.request("GET", url, params=query)
            items.extend(page.get("results", []))
            url = page.get("next")
            query = None  # the next link already carries the query
        return items

    def first(self, path: str, params: dict) -> dict | None:
        results = self.request("GET", path, params={**params, "limit": 1})
        return (results.get("results") or [None])[0]


def _status(finding: dict) -> str:
    if (
        finding.get("false_p")
        or finding.get("risk_accepted")
        or finding.get("out_of_scope")
    ):
        return "risk-accepted"
    if finding.get("active"):
        return "re-opened" if TAG_REOPENED in (finding.get("tags") or []) else "open"
    return "closed"


def normalize_finding(finding: dict, full: bool = False) -> dict:
    tags = finding.get("tags") or []
    status = _status(finding)
    desc = str(finding.get("description") or "")
    data = "\n".join(
        x
        for x in (
            f"File: {finding['file_path']}" if finding.get("file_path") else "",
            f"Line: {finding['line']}" if finding.get("line") else "",
        )
        if x
    )
    item = ticket_item(
        ticket_id=finding["id"],
        name=finding.get("title") or "",
        desc=desc,
        data=data,
        severity=finding.get("severity"),
        status=status,
        dedup_key=finding.get("unique_id_from_tool") or None,
        flags={
            "resolution": None,
            "auto_closed": status == "closed" and TAG_AUTO_CLOSED in tags,
            "needs_recheck": TAG_RECHECK in tags,
            "merged_duplicate": bool(finding.get("duplicate")),
            "confirmed": finding.get("verified"),
        },
        created=finding.get("created"),
        updated=finding.get("last_status_update") or finding.get("updated"),
        external_id=finding.get("vuln_id_from_tool"),
        cves=[
            v.get("vulnerability_id") for v in finding.get("vulnerability_ids") or []
        ],
        tags=tags,
    )
    if full:
        item["description"] = desc[:DESC_MAX]
        item["data"] = data
        item["refs"] = [r for r in str(finding.get("references") or "").split() if r]
    return item


class DefectDojoTracker(Tracker):
    """Findings in one DefectDojo product per scanned repository."""

    name = "defectdojo"
    editable = frozenset({"severity", "resolution", "confirmed"})

    def __init__(self, product: str, settings: DefectDojoSettings, branch: str = ""):
        super().__init__()
        if not product:
            raise TrackerError("DefectDojo product name is empty")
        self.product = product
        self.branch = branch
        suffix = hashlib.sha256(branch.encode()).hexdigest()[:16]
        self.engagement_title = (
            f"{settings.engagement[:150]} [{branch[:60]}:{suffix}]"
            if branch
            else settings.engagement
        )
        self.test_title = (
            f"{settings.test_title[:150]} [{branch[:60]}:{suffix}]"
            if branch
            else settings.test_title
        )
        self.settings = settings
        self._client: DefectDojoClient | None = None
        self._test: dict | None = None

    @property
    def cache_key(self) -> str:
        return f"defectdojo:{self.product}:{self.branch}"

    @property
    def location(self) -> str:
        return f"DefectDojo product '{self.product}', branch '{self.branch}'"

    @property
    def client(self) -> DefectDojoClient:
        if self._client is None:
            self._client = DefectDojoClient(
                os.getenv("DEFECTDOJO_URL", ""), os.getenv("DEFECTDOJO_API_KEY", "")
            )
        return self._client

    # ------------------------------------------------------------- structure

    def _get_or_create(self, path: str, query: dict, payload: dict) -> dict:
        existing = self.client.first(path, query)
        if existing:
            return existing
        logger.info("DefectDojo: creating %s %s", path.strip("/"), query)
        return self.client.request("POST", path, json=payload)

    def _ensure_test(self, create: bool) -> dict | None:
        """Product -> engagement -> test; None if absent and create=False."""
        if self._test is not None:
            return self._test
        product = self.client.first("/products/", {"name": self.product})
        if product is None and not create:
            return None
        today = date.today().isoformat()
        if product is None:
            prod_type = self._get_or_create(
                "/product_types/",
                {"name": self.settings.product_type},
                {"name": self.settings.product_type},
            )
            product = self.client.request(
                "POST",
                "/products/",
                json={
                    "name": self.product,
                    "description": "Security findings imported by CodeAnalytics",
                    "prod_type": prod_type["id"],
                    "enable_simple_risk_acceptance": True,
                },
            )
        if not create:
            engagement = self.client.first(
                "/engagements/",
                {"product": product["id"], "name": self.engagement_title},
            )
            if engagement is None:
                return None
            self._test = self.client.first(
                "/tests/", {"engagement": engagement["id"], "title": self.test_title}
            )
            return self._test
        engagement = self._get_or_create(
            "/engagements/",
            {"product": product["id"], "name": self.engagement_title},
            {
                "name": self.engagement_title,
                "product": product["id"],
                "target_start": today,
                "target_end": (date.today() + timedelta(days=3650)).isoformat(),
                "engagement_type": "CI/CD",
                "deduplication_on_engagement": True,
                "status": "In Progress",
            },
        )
        test_type = self._get_or_create(
            "/test_types/",
            {"name": "CodeAnalytics"},
            {"name": "CodeAnalytics", "static_tool": True, "dynamic_tool": True},
        )
        self._test = self._get_or_create(
            "/tests/",
            {"engagement": engagement["id"], "title": self.test_title},
            {
                "engagement": engagement["id"],
                "test_type": test_type["id"],
                "title": self.test_title,
                "branch_tag": self.branch,
                "target_start": f"{today}T00:00:00Z",
                "target_end": f"{today}T00:00:00Z",
            },
        )
        return self._test

    def _findings(self) -> list[dict]:
        test = self._ensure_test(create=False)
        if test is None:
            return []
        return self.client.list("/findings/", {"test": test["id"]})

    # ------------------------------------------------------------------ sync

    def _policy(self) -> SyncPolicy:
        return SyncPolicy(
            min_severity=self.settings.min_severity,
            tools=self.settings.tools,
            max_new=self.settings.max_new_findings_per_run,
            close_fixed=self.settings.close_fixed,
            reopen=self.settings.reopen,
        )

    def _ticket(self, finding: dict) -> Ticket:
        item = normalize_finding(finding)
        return Ticket(
            id=finding["id"],
            dedup_key=item["dedup_key"] or "",
            status=item["status"],
            auto_closed=item["auto_closed"],
            title=finding.get("title") or "",
            tools=_vuln_tools(
                {
                    "name": finding.get("title") or "",
                    "desc": finding.get("description") or "",
                }
            ),
            raw=finding,
        )

    def sync(self, findings: list[dict], complete_tools: set[str]) -> dict:
        test = self._ensure_test(create=True)
        metadata = {"branch_tag": self.branch} if self.branch else {}
        for field, env in (
            ("commit_hash", "SCAN_COMMIT_SHA"),
            ("build_id", "SCAN_BUILD_ID"),
        ):
            if value := os.getenv(env):
                metadata[field] = value[:255]
        if metadata:
            self.client.request("PATCH", f"/tests/{test['id']}/", json=metadata)
        tickets = [self._ticket(f) for f in self._findings()]
        plan = plan_sync(findings, tickets, complete_tools, self._policy())
        self.accepted_keys = plan.accepted_keys
        return execute_plan(
            plan,
            PlanActions(
                lambda f: self._create(test, f), self._update, self._reopen, self._close
            ),
            self.location,
        )

    @staticmethod
    def _payload(finding: dict) -> dict:
        severity, numerical = _DD_SEVERITY.get(
            norm_severity(finding.get("severity")), ("Info", "S4")
        )
        tools = [t for t in str(finding.get("_tool", "")).split("+") if t]
        data = str(finding.get("data") or "").strip()
        desc = str(finding.get("desc") or "").strip()
        if data:
            desc += f"\n\n```\n{data}\n```"
        refs = [
            r if isinstance(r, str) else r.get("name", "")
            for r in finding.get("refs") or []
        ]
        payload = {
            "title": str(finding.get("name", ""))[:511],
            "severity": severity,
            "numerical_severity": numerical,
            "description": desc,
            "references": "\n".join(r for r in refs if r),
            "unique_id_from_tool": finding.get("_dedup_key", ""),
            "vuln_id_from_tool": str(finding.get("external_id") or "")[:500],
            "static_finding": not set(tools) & _DYNAMIC_TOOLS,
            "dynamic_finding": bool(set(tools) & _DYNAMIC_TOOLS),
            "tags": [TAG, *(f"tool:{t}" for t in tools)],
            "vulnerability_ids": [
                {"vulnerability_id": c} for c in finding.get("cve") or [] if c
            ],
        }
        file_path = finding.get("_file")
        if file_path:
            payload["file_path"] = str(file_path)[:4000]
        if isinstance(finding.get("_line"), int) and finding["_line"] > 0:
            payload["line"] = finding["_line"]
        return payload

    def _create(self, test: dict, finding: dict) -> None:
        payload = self._payload(finding)
        payload.update(
            test=test["id"],
            found_by=[test["test_type"]],
            active=True,
            verified=False,
            date=date.today().isoformat(),
        )
        self.client.request("POST", "/findings/", json=payload)

    def _update(self, ticket: Ticket, finding: dict) -> None:
        payload = self._payload(finding)
        payload["tags"] = sorted(
            set(payload["tags"]) | set(ticket.raw.get("tags") or [])
        )
        self.client.request("PATCH", f"/findings/{ticket.id}/", json=payload)

    @staticmethod
    def _tags(ticket_raw: dict, add=(), remove=()) -> list[str]:
        tags = [t for t in ticket_raw.get("tags") or [] if t not in remove]
        return list(dict.fromkeys([*tags, *add]))

    def _close(self, ticket: Ticket) -> None:
        self.client.request(
            "PATCH",
            f"/findings/{ticket.id}/",
            json={
                "active": False,
                "is_mitigated": True,
                "tags": self._tags(ticket.raw, [TAG_AUTO_CLOSED], _STATE_TAGS),
            },
        )

    def _reopen(self, ticket: Ticket, recheck: bool) -> None:
        add = [TAG_REOPENED, TAG_RECHECK] if recheck else [TAG_REOPENED]
        self.client.request(
            "PATCH",
            f"/findings/{ticket.id}/",
            json={
                "active": True,
                "is_mitigated": False,
                "tags": self._tags(ticket.raw, add, _STATE_TAGS),
            },
        )
        if recheck:
            self.add_comment(
                ticket.id,
                "Reopened by CodeAnalytics: the scanner still reports this finding. "
                "Mark it as risk accepted or false positive if intended.",
            )

    # ------------------------------------------------------------------- MCP

    def download(self) -> list[dict]:
        try:
            return [normalize_finding(f) for f in self._findings()]
        except requests.HTTPError as exc:
            raise TrackerError(f"DefectDojo query failed: {exc}") from exc

    def get(self, ticket_id: Any) -> dict:
        try:
            finding = self.client.request("GET", f"/findings/{int(ticket_id)}/")
            notes = self.client.request("GET", f"/findings/{int(ticket_id)}/notes/")
        except requests.HTTPError as exc:
            raise ValueError(f"Finding {ticket_id} not retrievable: {exc}") from exc
        test = self._ensure_test(create=False)
        if test is None or finding.get("test") != test["id"]:
            raise ValueError(f"Finding {ticket_id} does not belong to {self.location}")
        item = normalize_finding(finding, full=True)
        item["comments"] = [
            {"id": n.get("id"), "text": n.get("entry")}
            for n in (notes.get("notes") if isinstance(notes, dict) else notes) or []
        ]
        return item

    def set_status(self, item: dict, status: str, resolution: str | None) -> dict:
        ticket_id = int(item["id"])
        current = self.client.request("GET", f"/findings/{ticket_id}/")
        flags = {"false_p": False, "risk_accepted": False, "out_of_scope": False}
        if status in ("open", "re-opened"):
            payload = {
                **flags,
                "active": True,
                "is_mitigated": False,
            }
            tags = self._tags(current, [], [TAG_AUTO_CLOSED, TAG_RECHECK])
        elif status == "risk-accepted":
            payload = {**flags, "active": False, "risk_accepted": True}
            tags = self._tags(current, [], _STATE_TAGS)
        else:
            # DefectDojo sets the "mitigated" timestamp itself (editing it is
            # disabled by default).
            payload = {
                **flags,
                "active": False,
                "is_mitigated": True,
            }
            tags = self._tags(current, [], _STATE_TAGS)
        payload["tags"] = tags
        updated = self.client.request("PATCH", f"/findings/{ticket_id}/", json=payload)
        if resolution:
            self.add_comment(ticket_id, f"Resolution: {resolution}")
        return normalize_finding(updated)

    def add_comment(self, ticket_id: Any, text: str) -> Any:
        created = self.client.request(
            "POST", f"/findings/{int(ticket_id)}/notes/", json={"entry": text}
        )
        # The API returns the note without its ID.
        return created.get("id") or "created"

    def update(self, ticket_id: Any, fields: dict) -> dict:
        ticket_id = int(ticket_id)
        payload: dict[str, Any] = {}
        if "severity" in fields:
            sev = norm_severity(fields["severity"])
            if sev not in SEVERITY_ORDER:
                raise ValueError(f"Unknown severity '{fields['severity']}'")
            payload["severity"], payload["numerical_severity"] = _DD_SEVERITY[sev]
        if "confirmed" in fields:
            payload["verified"] = bool(fields["confirmed"])
        if payload:
            self.client.request("PATCH", f"/findings/{ticket_id}/", json=payload)
        if fields.get("resolution"):
            self.add_comment(ticket_id, f"Resolution: {fields['resolution']}")
        return normalize_finding(self.client.request("GET", f"/findings/{ticket_id}/"))
