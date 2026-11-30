"""
GitHub Issues as ticket tracker.

One issue per finding (CVE findings of Trivy/OSV/Dependency-Check: one per
incident). Issues are recognized by the managed label and a hidden marker
with the dedup key in the body. Status mapping:
  open issue                        -> open (re-opened after a reopen)
  closed as "completed"             -> closed (fixed; by the sync or a person)
  closed as "not planned"           -> risk-accepted (never reopened)
State labels set by CodeAnalytics: "codeanalytics: auto-closed" (closed by
the sync because the scanner no longer reports it) and "codeanalytics:
recheck" (closed by a person but still reported).

Environment: GITHUB_ISSUES_TOKEN (falls back to GITHUB_TOKEN) with
"Issues: read and write" and "Metadata: read" permissions; GITHUB_API_URL for
GitHub Enterprise Server. Settings: trackers.github in
config/repositories.yaml.
"""

import logging
import os
import re
import time
from typing import Any
from urllib.parse import quote

import requests

from scripts.config_manager import GitHubIssuesSettings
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

logger = logging.getLogger("tracker-github")

API_TIMEOUT = 30
BODY_MAX = 60000
_MARKER = "codeanalytics:dedup_key="
_MARKER_RE = re.compile(r"<!-- codeanalytics:dedup_key=([0-9a-f]{16,64}) -->")
_EXTERNAL_RE = re.compile(r"<!-- codeanalytics:external_id=([^ ]+) -->")
LABEL_AUTO_CLOSED = "codeanalytics: auto-closed"
LABEL_RECHECK = "codeanalytics: recheck"
_SEVERITY_LABEL = "severity: "
_TOOL_LABEL = "tool: "
_LABEL_COLORS = {
    "critical": "b60205",
    "high": "d93f0b",
    "medium": "fbca04",
    "low": "0e8a16",
    "info": "c5def5",
    "unclassified": "ededed",
}
_FOOTER = (
    "_Managed by CodeAnalytics. Close as **not planned** to accept the risk "
    "(the issue then stays closed); close as **completed** once fixed - if the "
    "scanner still reports it, it is reopened for re-checking._"
)


class GitHubClient:
    """Minimal GitHub REST client (pagination, rate limits)."""

    def __init__(self, token: str, api_url: str = "", delay: float = 0.0):
        if not token:
            raise TrackerError(
                "GITHUB_ISSUES_TOKEN (or GITHUB_TOKEN) is not set - required for "
                "the GitHub Issues tracker"
            )
        self.api_url = (api_url or "https://api.github.com").rstrip("/")
        self.delay = delay
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "CodeAnalytics",
            }
        )

    def request(self, method: str, path: str, **kwargs) -> requests.Response:
        url = path if path.startswith("http") else f"{self.api_url}{path}"
        for attempt in range(3):
            resp = self.session.request(method, url, timeout=API_TIMEOUT, **kwargs)
            wait = self._rate_limit_wait(resp)
            if wait is None or attempt == 2:
                break
            logger.warning("GitHub rate limit - waiting %ss", wait)
            time.sleep(wait)
        resp.raise_for_status()
        if method != "GET" and self.delay:
            # Secondary rate limits apply to content-creating requests.
            time.sleep(self.delay)
        return resp

    @staticmethod
    def _rate_limit_wait(resp: requests.Response) -> int | None:
        if resp.status_code not in (403, 429):
            return None
        if retry := resp.headers.get("Retry-After"):
            return min(int(retry), 120)
        if resp.headers.get("X-RateLimit-Remaining") == "0":
            reset = int(resp.headers.get("X-RateLimit-Reset", "0"))
            return max(1, min(reset - int(time.time()), 120))
        return None

    def paginate(self, path: str, params: dict | None = None) -> list[dict]:
        items: list[dict] = []
        url: str | None = path
        query = {"per_page": 100, **(params or {})}
        while url:
            resp = self.request("GET", url, params=query)
            items.extend(resp.json())
            url = resp.links.get("next", {}).get("url")
            query = None  # the next link already carries the query
        return items


def issue_body(finding: dict) -> str:
    """Issue text: description, location data, marker."""
    data = str(finding.get("data") or "").strip()
    parts = [str(finding.get("desc") or "").strip()]
    if data:
        parts.append(
            f"<details><summary>Location</summary>\n\n```\n{data}\n```\n</details>"
        )
    refs = [
        r if isinstance(r, str) else r.get("name", "")
        for r in finding.get("refs") or []
    ]
    refs = [r for r in refs if r][:10]
    if refs:
        parts.append("**References:**\n" + "\n".join(f"- {r}" for r in refs))
    parts.append(f"---\n{_FOOTER}")
    marker = f"<!-- {_MARKER}{finding.get('_dedup_key', '')} -->"
    if finding.get("external_id"):
        marker += f"\n<!-- codeanalytics:external_id={finding['external_id']} -->"
    body = "\n\n".join(p for p in parts if p)
    return body[: BODY_MAX - len(marker) - 2] + "\n\n" + marker


def _labels(issue: dict) -> list[str]:
    return [
        lbl["name"] if isinstance(lbl, dict) else str(lbl)
        for lbl in issue.get("labels") or []
    ]


def _status(issue: dict) -> str:
    if issue.get("state") == "open":
        return "re-opened" if issue.get("state_reason") == "reopened" else "open"
    if issue.get("state_reason") == "not_planned":
        return "risk-accepted"
    return "closed"


def _severity(labels: list[str]) -> str:
    for label in labels:
        if label.startswith(_SEVERITY_LABEL):
            return label[len(_SEVERITY_LABEL) :]
    return "unclassified"


def _split_body(body: str) -> tuple[str, str]:
    """(description, location data) from an issue body."""
    desc, _, rest = body.partition("<details><summary>Location</summary>")
    data = ""
    if rest:
        match = re.search(r"```\n(.*?)\n```", rest, re.DOTALL)
        data = match.group(1) if match else ""
    return desc.strip(), data


def normalize_issue(issue: dict, full: bool = False) -> dict:
    body = issue.get("body") or ""
    labels = _labels(issue)
    desc, data = _split_body(body)
    status = _status(issue)
    marker = _MARKER_RE.search(body)
    external = _EXTERNAL_RE.search(body)
    item = ticket_item(
        ticket_id=issue["number"],
        name=issue.get("title") or "",
        desc=desc,
        data=data,
        severity=_severity(labels),
        status=status,
        dedup_key=marker.group(1) if marker else None,
        flags={
            "resolution": issue.get("state_reason"),
            "auto_closed": status == "closed" and LABEL_AUTO_CLOSED in labels,
            "needs_recheck": LABEL_RECHECK in labels,
        },
        created=issue.get("created_at"),
        updated=issue.get("updated_at"),
        external_id=external.group(1) if external else None,
        tags=labels,
        extra={"url": issue.get("html_url")},
    )
    if full:
        item["description"] = desc[:DESC_MAX]
        item["data"] = data
    return item


class GitHubIssuesTracker(Tracker):
    """Issues in one GitHub repository per scanned repository."""

    name = "github"
    editable = frozenset({"severity", "resolution"})

    def __init__(self, repository: str, settings: GitHubIssuesSettings):
        super().__init__()
        if not re.fullmatch(r"[\w.-]+/[\w.-]+", repository or ""):
            raise TrackerError(
                f"Invalid GitHub repository '{repository}' - set github_repository: "
                "owner/name for this repository"
            )
        self.repository = repository
        self.settings = settings
        self._client: GitHubClient | None = None

    @property
    def cache_key(self) -> str:
        return f"github:{self.repository}"

    @property
    def location(self) -> str:
        return f"GitHub Issues of {self.repository}"

    @property
    def client(self) -> GitHubClient:
        if self._client is None:
            self._client = GitHubClient(
                os.getenv("GITHUB_ISSUES_TOKEN") or os.getenv("GITHUB_TOKEN", ""),
                os.getenv("GITHUB_API_URL", ""),
                self.settings.request_delay_seconds,
            )
        return self._client

    def _path(self, suffix: str = "") -> str:
        return f"/repos/{self.repository}{suffix}"

    # ------------------------------------------------------------------ sync

    def _check_repository(self) -> None:
        try:
            repo = self.client.request("GET", self._path()).json()
        except requests.HTTPError as exc:
            raise TrackerError(
                f"GitHub repository {self.repository} not accessible: {exc}"
            ) from exc
        if not repo.get("has_issues", True):
            raise TrackerError(f"Issues are disabled in {self.repository}")
        public = not repo.get("private") and repo.get("visibility") != "internal"
        if public and not self.settings.allow_public_repositories:
            raise TrackerError(
                f"{self.repository} is public - security findings would be "
                "disclosed. Set trackers.github.allow_public_repositories: true "
                "to allow it."
            )

    def _ensure_labels(self, findings: list[dict]) -> None:
        wanted = {self.settings.managed_label: "5319e7"}
        wanted.update({label: "d4c5f9" for label in self.settings.labels})
        wanted.update({LABEL_AUTO_CLOSED: "c2e0c6", LABEL_RECHECK: "fef2c0"})
        for sev in SEVERITY_ORDER:
            wanted[f"{_SEVERITY_LABEL}{sev}"] = _LABEL_COLORS[sev]
        for tool in {t for f in findings for t in str(f.get("_tool", "")).split("+")}:
            if tool:
                wanted[f"{_TOOL_LABEL}{tool}"] = "bfdadc"
        existing = {
            lbl["name"].lower() for lbl in self.client.paginate(self._path("/labels"))
        }
        for label, color in wanted.items():
            if label.lower() not in existing:
                self.client.request(
                    "POST", self._path("/labels"), json={"name": label, "color": color}
                )

    def _issues(self) -> list[dict]:
        return [
            i
            for i in self.client.paginate(
                self._path("/issues"),
                {"state": "all", "labels": self.settings.managed_label},
            )
            if "pull_request" not in i
        ]

    def _ticket(self, issue: dict) -> Ticket:
        item = normalize_issue(issue)
        return Ticket(
            id=issue["number"],
            dedup_key=item["dedup_key"] or "",
            status=item["status"],
            auto_closed=item["auto_closed"],
            title=issue.get("title") or "",
            tools=_vuln_tools(
                {"name": issue.get("title") or "", "desc": issue.get("body") or ""}
            ),
            raw=issue,
        )

    def _finding_labels(self, finding: dict) -> list[str]:
        labels = [self.settings.managed_label, *self.settings.labels]
        labels.append(f"{_SEVERITY_LABEL}{norm_severity(finding.get('severity'))}")
        labels += [
            f"{_TOOL_LABEL}{t}" for t in str(finding.get("_tool", "")).split("+") if t
        ]
        return list(dict.fromkeys(labels))

    def _set_labels(self, number: int, add: list[str], remove: list[str]) -> None:
        if add:
            self.client.request(
                "POST", self._path(f"/issues/{number}/labels"), json={"labels": add}
            )
        for label in remove:
            try:
                self.client.request(
                    "DELETE",
                    self._path(f"/issues/{number}/labels/{quote(label, safe='')}"),
                )
            except requests.HTTPError as exc:
                if exc.response is None or exc.response.status_code != 404:
                    raise

    def _policy(self) -> SyncPolicy:
        return SyncPolicy(
            min_severity=self.settings.min_severity,
            tools=self.settings.tools,
            max_new=self.settings.max_new_issues_per_run,
            close_fixed=self.settings.close_fixed,
            reopen=self.settings.reopen,
        )

    def sync(self, findings: list[dict], complete_tools: set[str]) -> dict:
        self._check_repository()
        self._ensure_labels(findings)
        tickets = [self._ticket(i) for i in self._issues()]
        plan = plan_sync(findings, tickets, complete_tools, self._policy())
        self.accepted_keys = plan.accepted_keys
        return execute_plan(
            plan,
            PlanActions(self._create, self._update, self._reopen, self._close),
            self.location,
        )

    def _create(self, finding: dict) -> None:
        self.client.request(
            "POST",
            self._path("/issues"),
            json={
                "title": str(finding.get("name", ""))[:256],
                "body": issue_body(finding),
                "labels": self._finding_labels(finding),
            },
        )

    def _update(self, ticket: Ticket, finding: dict) -> None:
        self.client.request(
            "PATCH",
            self._path(f"/issues/{ticket.id}"),
            json={
                "title": str(finding.get("name", ""))[:256],
                "body": issue_body(finding),
            },
        )

    def _close(self, ticket: Ticket) -> None:
        self.client.request(
            "PATCH",
            self._path(f"/issues/{ticket.id}"),
            json={"state": "closed", "state_reason": "completed"},
        )
        self._set_labels(ticket.id, [LABEL_AUTO_CLOSED], [LABEL_RECHECK])

    def _reopen(self, ticket: Ticket, recheck: bool) -> None:
        self.client.request(
            "PATCH", self._path(f"/issues/{ticket.id}"), json={"state": "open"}
        )
        self._set_labels(
            ticket.id, [LABEL_RECHECK] if recheck else [], [LABEL_AUTO_CLOSED]
        )
        if recheck:
            self.add_comment(
                ticket.id,
                "Reopened by CodeAnalytics: the scanner still reports this finding. "
                "Close it as **not planned** if the risk is accepted.",
            )

    # ------------------------------------------------------------------- MCP

    def download(self) -> list[dict]:
        try:
            return [normalize_issue(i) for i in self._issues()]
        except requests.HTTPError as exc:
            raise TrackerError(f"GitHub query failed: {exc}") from exc

    def get(self, ticket_id: Any) -> dict:
        number = int(ticket_id)
        try:
            issue = self.client.request("GET", self._path(f"/issues/{number}")).json()
            comments = self.client.paginate(self._path(f"/issues/{number}/comments"))
        except requests.HTTPError as exc:
            raise ValueError(f"Issue #{number} not retrievable: {exc}") from exc
        item = normalize_issue(issue, full=True)
        item["comments"] = [
            {
                "id": c.get("id"),
                "text": c.get("body"),
                "author": (c.get("user") or {}).get("login"),
            }
            for c in comments
        ]
        return item

    def set_status(self, item: dict, status: str, resolution: str | None) -> dict:
        number = int(item["id"])
        if status in ("open", "re-opened"):
            payload: dict = {"state": "open"}
            remove = [LABEL_AUTO_CLOSED]
        else:
            reason = "not_planned" if status == "risk-accepted" else "completed"
            payload = {"state": "closed", "state_reason": reason}
            remove = [LABEL_AUTO_CLOSED, LABEL_RECHECK]
        issue = self.client.request(
            "PATCH", self._path(f"/issues/{number}"), json=payload
        ).json()
        self._set_labels(number, [], [lbl for lbl in remove if lbl in _labels(issue)])
        if resolution:
            self.add_comment(number, f"**Resolution:** {resolution}")
        issue["labels"] = [lbl for lbl in _labels(issue) if lbl not in remove]
        return normalize_issue(issue)

    def add_comment(self, ticket_id: Any, text: str) -> Any:
        created = self.client.request(
            "POST",
            self._path(f"/issues/{int(ticket_id)}/comments"),
            json={"body": text},
        ).json()
        return created.get("id")

    def update(self, ticket_id: Any, fields: dict) -> dict:
        number = int(ticket_id)
        if "severity" in fields:
            sev = norm_severity(fields["severity"])
            if sev not in SEVERITY_ORDER:
                raise ValueError(f"Unknown severity '{fields['severity']}'")
            issue = self.client.request("GET", self._path(f"/issues/{number}")).json()
            old = [lbl for lbl in _labels(issue) if lbl.startswith(_SEVERITY_LABEL)]
            self._set_labels(number, [f"{_SEVERITY_LABEL}{sev}"], old)
        if fields.get("resolution"):
            self.add_comment(number, f"**Resolution:** {fields['resolution']}")
        return normalize_issue(
            self.client.request("GET", self._path(f"/issues/{number}")).json()
        )
