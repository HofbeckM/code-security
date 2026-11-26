"""Tests for the ticket trackers: sync engine, GitHub Issues, DefectDojo, Faraday."""

# The tests use internal helpers and in-memory fakes of the tracker APIs.
# pylint: disable=protected-access

import copy
from urllib.parse import unquote

import pytest

from scripts.config_manager import DefectDojoSettings, GitHubIssuesSettings
from scripts.findings import AUTO_CLOSE_MARKER, RECHECK_HINT
from scripts.import_to_faraday import import_findings_to_faraday
from scripts.trackers import defectdojo, github_issues
from scripts.trackers.base import TrackerError
from scripts.trackers.engine import SyncPolicy, Ticket, plan_sync


def finding(key, severity="high", tool="trivy", name=None, aliases=None):
    prefix = {"trivy": "[Trivy]", "gitleaks": "[Gitleaks]", "osv": "[OSV]"}[tool]
    item = {
        "name": name or f"{prefix} CVE-2026-{key}: lib",
        "desc": f"**Tool:** {tool}\n**File:** app/requirements.txt",
        "severity": severity,
        "data": "File: app/requirements.txt\nLine: 3",
        "refs": [f"https://example.com/{key}"],
        "external_id": f"CVE-2026-{key}",
        "_tool": tool,
        "_dedup_key": f"{key:0>64}",
    }
    if aliases:
        item["_alias_keys"] = aliases
    return item


def ticket(key, status="open", auto_closed=False, tool="trivy", title=None):
    return Ticket(
        id=int(key),
        dedup_key=f"{key:0>64}",
        status=status,
        auto_closed=auto_closed,
        title=title or f"[Trivy] CVE-2026-{key}: lib",
        tools={tool},
    )


# ==========================================================================
# Engine
# ==========================================================================


def test_plan_creates_closes_reopens_and_keeps_accepted_risks():
    findings = [finding("1"), finding("2"), finding("3"), finding("4")]
    tickets = [
        ticket("1"),  # unchanged
        ticket("2", "closed", auto_closed=True),  # fixed earlier, back again
        ticket("3", "closed"),  # closed by a person but still reported
        ticket("4", "risk-accepted"),
        ticket("5"),  # no longer reported
    ]

    plan = plan_sync(findings, tickets, {"trivy"}, SyncPolicy())

    assert not plan.create
    assert [t.id for t in plan.close] == [5]
    assert [(t.id, recheck) for t, recheck in plan.reopen] == [(2, False), (3, True)]
    assert plan.unchanged == 1
    assert plan.accepted_keys == {f"{'4':0>64}"}


def test_plan_respects_filters_limits_and_incomplete_tools():
    findings = [
        finding("1", "critical"),
        finding("2", "low"),
        finding("3", "high"),
        finding("4", "high", tool="gitleaks"),
    ]
    policy = SyncPolicy(min_severity="high", tools=["trivy"], max_new=1)

    plan = plan_sync(findings, [ticket("9", tool="osv")], {"trivy"}, policy)

    assert [f["_dedup_key"][-1] for f in plan.create] == ["1"]  # most severe first
    assert plan.deferred == 1 and plan.filtered == 2
    assert not plan.close  # OSV did not run completely


def test_plan_follows_alias_keys_and_ignores_title_case():
    renamed = finding("7", aliases=[f"{'6':0>64}"])
    stored = ticket("6", title=renamed["name"].upper())

    plan = plan_sync([renamed], [stored], {"trivy"}, SyncPolicy())

    assert [(t.id, f["_dedup_key"]) for t, f in plan.update] == [(6, f"{'7':0>64}")]
    assert not plan.create and not plan.close
    same = plan_sync(
        [finding("6")],
        [ticket("6", title="[TRIVY] cve-2026-6: LIB")],
        set(),
        SyncPolicy(),
    )
    assert not same.update and same.unchanged == 1


# ==========================================================================
# GitHub Issues (in-memory API)
# ==========================================================================


class FakeGitHub:
    """Just enough of the GitHub REST API for the tracker."""

    def __init__(self, private=True):
        self.repo = {"private": private, "visibility": "private", "has_issues": True}
        self.issues: dict[int, dict] = {}
        self.labels: set[str] = set()
        self.comments: dict[int, list[str]] = {}

    def paginate(self, path, params=None):
        if path.endswith("/labels"):
            return [{"name": name} for name in self.labels]
        if path.endswith("/comments"):
            number = int(path.split("/")[-2])
            return [{"id": i, "body": b} for i, b in enumerate(self.comments[number])]
        wanted = (params or {}).get("labels")
        return [
            copy.deepcopy(i)
            for i in self.issues.values()
            if not wanted or wanted in [lbl["name"] for lbl in i["labels"]]
        ]

    def request(self, method, path, json=None, **_kwargs):
        parts = path.split("/")
        body = self._dispatch(method, parts, json or {})
        return type("Resp", (), {"json": lambda _self: body})()

    def _dispatch(self, method, parts, data):
        if parts[-1] in ("owner", "repo") or parts[-2:] == ["acme", "app"]:
            return self.repo
        if parts[-1] == "labels" and method == "POST" and "issues" not in parts:
            self.labels.add(data["name"])
            return data
        if parts[-1] == "issues" and method == "POST":
            number = len(self.issues) + 1
            self.issues[number] = {
                "number": number,
                "title": data["title"],
                "body": data["body"],
                "labels": [{"name": n} for n in data["labels"]],
                "state": "open",
                "state_reason": None,
                "created_at": "2026-11-01T00:00:00Z",
                "updated_at": "2026-11-01T00:00:00Z",
            }
            self.comments[number] = []
            return self.issues[number]
        number = int(parts[parts.index("issues") + 1])
        issue = self.issues[number]
        tail = parts[parts.index("issues") + 2 :]
        if tail == ["labels"]:
            names = {lbl["name"] for lbl in issue["labels"]} | set(data["labels"])
            issue["labels"] = [{"name": n} for n in sorted(names)]
        elif tail and tail[0] == "labels":
            name = unquote(tail[1])
            issue["labels"] = [lbl for lbl in issue["labels"] if lbl["name"] != name]
        elif tail == ["comments"]:
            self.comments[number].append(data["body"])
            return {"id": len(self.comments[number])}
        elif method == "PATCH":
            if data.get("state") == "open" and issue["state"] == "closed":
                data = {**data, "state_reason": "reopened"}
            issue.update(data)
        return copy.deepcopy(issue)


@pytest.fixture(name="github")
def fixture_github():
    tracker = github_issues.GitHubIssuesTracker(
        "acme/app", GitHubIssuesSettings(min_severity="low", request_delay_seconds=0)
    )
    tracker._client = FakeGitHub()
    return tracker


def by_key(tracker):
    return {i["dedup_key"]: i for i in tracker.download()}


def test_github_issue_lifecycle(github):
    first, second = finding("1", "critical"), finding("2")
    keys = (first["_dedup_key"], second["_dedup_key"])

    stats = github.sync([first, second], {"trivy"})
    assert stats["created"] == 2 and stats["created_by_severity"]["critical"] == 1
    issue = github._client.issues[1]
    labels = {lbl["name"] for lbl in issue["labels"]}
    assert {"codeanalytics", "security", "severity: critical", "tool: trivy"} <= labels
    assert f"codeanalytics:dedup_key={keys[0]}" in issue["body"]
    assert by_key(github)[keys[0]]["file"] == "app/requirements.txt"

    assert github.sync([first, second], {"trivy"})["unchanged"] == 2

    stats = github.sync([first], {"trivy"})
    assert stats["closed"] == 1
    closed = by_key(github)[keys[1]]
    assert closed["status"] == "closed" and closed["auto_closed"]

    stats = github.sync([first, second], {"trivy"})
    assert stats["reopened"] == 1 and stats["rechecked"] == 0
    assert by_key(github)[keys[1]]["status"] == "re-opened"


def test_github_respects_human_decisions(github):
    first, second = finding("1"), finding("2")
    github.sync([first, second], {"trivy"})
    items = by_key(github)

    github.set_status(items[first["_dedup_key"]], "risk-accepted", "test data")
    github.set_status(items[second["_dedup_key"]], "closed", None)
    assert github._client.issues[1]["state_reason"] == "not_planned"
    assert "test data" in github._client.comments[1][0]

    stats = github.sync([first, second], {"trivy"})

    assert stats["reopened"] == 1 and stats["rechecked"] == 1
    assert github.accepted_keys == {first["_dedup_key"]}
    items = by_key(github)
    assert items[first["_dedup_key"]]["status"] == "risk-accepted"
    assert items[second["_dedup_key"]]["needs_recheck"]
    assert "still reports" in github._client.comments[2][-1]


def test_github_refuses_public_repositories(github):
    github._client.repo = {"private": False, "visibility": "public"}
    with pytest.raises(TrackerError, match="public"):
        github.sync([finding("1")], {"trivy"})
    github.settings.allow_public_repositories = True
    assert github.sync([finding("1")], {"trivy"})["created"] == 1


def test_github_update_changes_severity_label(github):
    github.sync([finding("1", "high")], {"trivy"})
    updated = github.update(1, {"severity": "low"})
    assert updated["severity"] == "low"
    labels = {lbl["name"] for lbl in github._client.issues[1]["labels"]}
    assert "severity: low" in labels and "severity: high" not in labels


# ==========================================================================
# DefectDojo (mapping; the API itself is covered by a live test)
# ==========================================================================


def test_defectdojo_payload_and_status_mapping():
    item = finding("1", "med") | {"cve": ["CVE-2026-1"], "_file": "app/req.txt"}

    payload = defectdojo.DefectDojoTracker._payload(item)

    assert payload["severity"] == "Medium" and payload["numerical_severity"] == "S2"
    assert payload["unique_id_from_tool"] == item["_dedup_key"]
    assert payload["vulnerability_ids"] == [{"vulnerability_id": "CVE-2026-1"}]
    assert payload["tags"] == ["codeanalytics", "tool:trivy"]
    assert payload["static_finding"] and not payload["dynamic_finding"]

    base = {"id": 5, "title": item["name"], "severity": "Medium", "tags": []}

    def status(**fields):
        return defectdojo.normalize_finding(base | fields)["status"]

    assert status(active=True) == "open"
    assert status(active=True, tags=[defectdojo.TAG_REOPENED]) == "re-opened"
    assert status(active=False, is_mitigated=True) == "closed"
    assert status(active=False, risk_accepted=True) == "risk-accepted"
    assert status(active=False, false_p=True) == "risk-accepted"


def test_defectdojo_settings_filter(monkeypatch):
    monkeypatch.delenv("DEFECTDOJO_URL", raising=False)
    tracker = defectdojo.DefectDojoTracker("p", DefectDojoSettings())
    with pytest.raises(TrackerError, match="DEFECTDOJO_URL"):
        _ = tracker.client


# ==========================================================================
# Faraday import (fake client)
# ==========================================================================


class FakeFaraday:
    def __init__(self):
        self.vulns: list[dict] = []

    def get_or_create_workspace(self, *_args):
        return {}

    def get_or_create_host(self, *_args):
        return {"id": 1}

    def get_all_vulns_paged(self, _workspace):
        return copy.deepcopy(self.vulns)

    def create_vuln(self, _workspace, _host, payload):
        self.vulns.append(payload | {"id": len(self.vulns) + 1, "status": "open"})

    def patch_vuln(self, _workspace, vuln_id, fields):
        vuln = next(v for v in self.vulns if v["id"] == vuln_id)
        vuln.update(fields)
        return vuln

    def set_vuln_status(self, workspace, vuln_id, status, resolution):
        self.patch_vuln(
            workspace, vuln_id, {"status": status, "resolution": resolution}
        )


def run_import(client, findings, accepted=None):
    return import_findings_to_faraday(
        client,
        "WS",
        copy.deepcopy(findings),
        complete_tools={"trivy"},
        accepted_out=accepted,
    )


def test_faraday_import_dedups_closes_and_reopens():
    client = FakeFaraday()
    first, second = finding("1"), finding("2")

    assert run_import(client, [first, second])["created"] == 2
    assert run_import(client, [first, second])["skipped"] == 2

    stats = run_import(client, [first])
    assert stats["closed"] == 1
    assert client.vulns[1]["resolution"] == AUTO_CLOSE_MARKER

    # A person closes the first one although it is still reported
    client.vulns[0].update(status="closed", resolution="done")
    accepted: set[str] = set()
    client.vulns[1].update(status="risk-accepted", resolution="accepted")
    stats = run_import(client, [first, second], accepted)
    assert stats["reopened"] == 1 and stats["rechecked"] == 1
    assert client.vulns[0]["resolution"].startswith(RECHECK_HINT)
    assert client.vulns[1]["status"] == "risk-accepted"
    assert accepted == {second["_dedup_key"]}
