"""Tests for config changes, run data and CVE merging (MCP server)."""

# The tests deliberately check internal helpers of the import.
# pylint: disable=protected-access

from datetime import UTC, datetime, timedelta

import pytest
import yaml

from scripts import findings as findings_mod
from scripts import scan_runs
from scripts.config_manager import RepositoryConfig
from scripts.mcp_server import common, config_store
from scripts.mcp_server.common import parse_when

CONFIG = """\
# Header comment
global:
  default_branch: main

# Repository configurations
repositories:
  # First entry
  alpha:
    name: "Alpha"
    azure_devops_url: "https://host/Coll/Alpha"
    branch: "dev"  # Comment on branch
    enabled: false

    scan_types:
      - trivy             # Vulnerability Scanning
      - gitleaks          # Secret Detection

  # Second entry
  beta:
    name: "Beta"
    azure_devops_url: "https://host/Coll/Beta"
    branch: "main"
    enabled: true
    deployments:
      - name: "Dev"
        url: "https://beta.example"

# Scan Schedule
schedule:
  default: "0 12 * * 6"
"""


@pytest.fixture(name="config_file")
def fixture_config_file(tmp_path, monkeypatch):
    path = tmp_path / "repositories.yaml"
    path.write_text(CONFIG, encoding="utf-8")
    monkeypatch.setenv("REPOSITORIES_CONFIG", str(path))
    monkeypatch.setattr(config_store, "PROJECT_ROOT", tmp_path)
    return path


def test_add_and_remove_restores_file_byte_identical(config_file):
    entry = {
        "name": "Gamma",
        "azure_devops_url": "https://host/Coll/Gamma/_git/Repo",
        "branch": "feature/x",
        "enabled": True,
        "faraday_workspace": "Gamma",
        "scan_types": ["osv"],
    }
    config_store.add_entry("gamma", entry, comment="Gamma")
    text = config_file.read_text(encoding="utf-8")
    data = yaml.safe_load(text)
    assert data["repositories"]["gamma"] == entry
    # New entry is in the repositories block, not after the schedule comment.
    assert text.index("gamma:") < text.index("# Scan Schedule")

    config_store.remove_entry("gamma")
    assert config_file.read_text(encoding="utf-8") == CONFIG


def test_remove_entry_drops_its_leading_comments(config_file):
    config_store.remove_entry("alpha")
    text = config_file.read_text(encoding="utf-8")
    assert "First entry" not in text and "alpha:" not in text
    assert "# Second entry\n  beta:" in text
    assert "# Scan Schedule" in text


def test_update_keeps_inline_comments(config_file):
    config_store.update_fields(
        "alpha",
        {
            "branch": "release",
            "scan_types": ["gitleaks", "osv"],
            "schedule": "0 3 * * 1",
        },
    )
    text = config_file.read_text(encoding="utf-8")
    assert 'branch: "release"  # Comment on branch' in text
    assert "- gitleaks          # Secret Detection" in text
    assert "trivy" not in text.split("beta:")[0]
    alpha = yaml.safe_load(text)["repositories"]["alpha"]
    assert alpha["schedule"] == "0 3 * * 1"

    config_store.update_fields(
        "alpha",
        {"branch": "dev", "scan_types": ["trivy", "gitleaks"], "schedule": None},
    )
    assert config_file.read_text(encoding="utf-8") == CONFIG


def test_unverifiable_edit_is_not_written(config_file):
    flow_style = CONFIG.replace(
        '  beta:\n    name: "Beta"',
        '  beta: {name: "Beta"}\n  beta_rest:\n    name: "B"',
    )
    config_file.write_text(flow_style, encoding="utf-8")
    with pytest.raises(config_store.ConfigEditError):
        config_store.update_fields("beta", {"branch": "x"})
    assert config_file.read_text(encoding="utf-8") == flow_style


def test_parse_when_relative_and_absolute():
    now = datetime.now(UTC)
    assert abs(parse_when("7d") - (now - timedelta(days=7))) < timedelta(seconds=5)
    assert parse_when("2026-11-01") == datetime(2026, 11, 1, tzinfo=UTC)
    assert parse_when(None) is None
    with pytest.raises(ValueError):
        parse_when("last week")


@pytest.mark.parametrize(
    ("expression", "expected"),
    [
        ("0 12 * * 6", "2026-12-05T12:00+00:00"),
        ("0 3 * * 1-5", "2026-12-01T03:00+00:00"),
        ("0 0 */5 * 0-6", "2026-12-06T00:00+00:00"),
        ("0 0 13 * 5", "2027-08-13T00:00+00:00"),
        ("*/15 * * * *", "2026-12-01T01:15+00:00"),
    ],
)
def test_arq_schedule_preview_matches_worker(monkeypatch, expression, expected):
    """Croniter's major upgrade must not change ARQ's actual schedule."""
    # Worker import initializes runtime configuration, so keep it out of
    # test collection and unrelated MCP unit tests.
    # pylint: disable=import-outside-toplevel
    from arq.cron import next_cron

    from scripts.arq_worker import cron_expr_to_kwargs

    now = datetime(2026, 12, 1, 1, tzinfo=UTC)
    monkeypatch.setattr(common, "utc_now", lambda: now)
    monkeypatch.setenv("MCP_SCAN_EXECUTOR", "arq")
    actual = next_cron(now, **cron_expr_to_kwargs(expression))
    assert actual.isoformat(timespec="minutes") == expected
    assert common.next_runs(expression) == [expected]


def test_airflow_schedule_preview_preserves_locked_croniter_semantics(monkeypatch):
    """Airflow still uses croniter 7 in its separate vendor environment."""
    monkeypatch.setattr(common, "utc_now", lambda: datetime(2026, 12, 1, 1, tzinfo=UTC))
    monkeypatch.setenv("MCP_SCAN_EXECUTOR", "airflow")
    assert common.next_runs("0 0 */5 * 0-6") == ["2026-12-06T00:00+00:00"]
    assert common.next_runs("0 0 13 * 5") == ["2026-12-04T00:00+00:00"]


def test_cancelled_run_is_not_executed(tmp_path, monkeypatch):
    monkeypatch.setattr(scan_runs, "RUNS_DIR", tmp_path)
    repo = RepositoryConfig(key="alpha", name="Alpha", url="https://h/c/A")
    record = scan_runs.create_run(repo, {}, trigger="test", executor="local")
    scan_runs.update_run(record["run_id"], lambda r: r.update(status="cancelled"))

    result = scan_runs.execute_run(record["run_id"])

    assert result["status"] == "cancelled"
    assert result["started_at"] is None
    assert scan_runs.active_runs("alpha") == []


def _cve_finding(tool, advisories, location, package, version, severity="med"):
    return {
        "name": f"{tool} {advisories[0]}",
        "severity": severity,
        "refs": [f"https://example/{advisories[0]}"],
        "_tool": tool,
        "_dedup_key": f"{tool}-{advisories[0]}-{location}",
        **findings_mod._advisory_fields(advisories, location, package, version),
    }


def test_merge_cve_findings_groups_tools_per_incident():
    findings = [
        _cve_finding(
            "trivy",
            ["CVE-2026-1000", "GHSA-AAAA-bbbb-cccc"],
            "app/uv.lock",
            "Zope_Interface",
            "1.0",
            "high",
        ),
        # OSV reports the same vulnerability twice (PYSEC + GHSA), absolute path.
        _cve_finding(
            "osv",
            ["PYSEC-2026-1", "CVE-2026-1000"],
            "/scan/Repo/app/uv.lock",
            "zope.interface",
            "1.0",
        ),
        _cve_finding(
            "osv",
            ["GHSA-aaaa-bbbb-cccc", "CVE-2026-1000"],
            "/scan/Repo/app/uv.lock",
            "zope.interface",
            "1.0",
            "critical",
        ),
        # Same CVE, different location -> separate incident.
        _cve_finding(
            "dependency_check",
            ["CVE-2026-1000"],
            "/scan/Repo/web/package-lock.json?x",
            "x",
            "2.0",
        ),
        {"name": "[Gitleaks] secret", "_tool": "gitleaks", "_dedup_key": "g"},
    ]

    merged = findings_mod.merge_cve_findings(findings)

    assert len(merged) == 3
    incident = next(f for f in merged if f.get("_file") == "app/uv.lock")
    assert incident["name"].startswith("[Trivy][OSV] CVE-2026-1000: Zope_Interface 1.0")
    assert incident["cve"] == ["CVE-2026-1000"]
    assert incident["severity"] == "critical"
    assert "**Advisories:** GHSA-aaaa-bbbb-cccc, PYSEC-2026-1" in incident["desc"]
    assert len(incident["_member_keys"]) == 3
    other = next(f for f in merged if f.get("_file") == "web/package-lock.json")
    assert other["name"].startswith("[DependencyCheck] CVE-2026-1000")
    assert other["_dedup_key"] != incident["_dedup_key"]


def test_merged_ticket_recognised_after_lead_id_changes():
    full = findings_mod.merge_cve_findings(
        [
            _cve_finding("trivy", ["GHSA-aaaa-bbbb-cccc"], "a/uv.lock", "p", "1"),
            _cve_finding(
                "osv", ["GHSA-aaaa-bbbb-cccc", "CVE-2026-2222"], "a/uv.lock", "p", "1"
            ),
        ]
    )[0]
    ticket = {"desc": full["desc"], "data": full["data"]}
    trivy_only = findings_mod.merge_cve_findings(
        [_cve_finding("trivy", ["GHSA-aaaa-bbbb-cccc"], "a/uv.lock", "p", "1")]
    )[0]

    assert trivy_only["_dedup_key"] != full["_dedup_key"]
    assert findings_mod._ticket_incident_keys(ticket) & {
        trivy_only["_dedup_key"],
        *trivy_only["_alias_keys"],
    }


class FakeTracker:
    """Tracker stub: serves normalized Faraday vulns, counts downloads."""

    name = "faraday"
    location = "Faraday workspace 'WS'"
    cache_key = "faraday:WS"

    def __init__(self, raw=None):
        self.raw = raw
        self.downloads = 0

    def download(self):
        # pylint: disable-next=import-outside-toplevel
        from scripts.trackers.faraday import normalize

        self.downloads += 1
        raw = self.raw or [
            {"id": 1, "status": "open", "name": f"[Trivy] v{self.downloads}"}
        ]
        return [normalize(v) for v in raw]


@pytest.fixture(name="tickets")
def fixture_tickets(tmp_path, monkeypatch):
    from scripts.mcp_server import tickets  # pylint: disable=import-outside-toplevel

    monkeypatch.setattr(scan_runs, "RUNS_DIR", tmp_path)
    monkeypatch.setattr(tickets, "_cache", {})
    return tickets


def test_ticket_cache_reuses_data_until_a_sync_finishes(tickets):
    tracker = FakeTracker()

    first = tickets.fetch(tracker)
    assert tickets.fetch(tracker) == first and tracker.downloads == 1

    repo = RepositoryConfig(
        key="a", name="A", url="https://h/c/A", faraday_workspace="WS"
    )
    run = scan_runs.create_run(repo, {}, trigger="test", executor="local")
    later = (datetime.now(UTC) + timedelta(seconds=5)).isoformat()
    scan_runs.update_run(
        run["run_id"],
        lambda r: r.update(
            status="succeeded",
            import_ok=True,
            finished_at=later,
            tracker_keys=["faraday:WS"],
        ),
    )

    assert tickets.fetch(tracker)[0]["name"] == "[Trivy] v2"
    assert tracker.downloads == 2


def test_ticket_cache_applies_own_writes(tickets):
    tracker = FakeTracker()
    item = tickets.fetch(tracker)[0]

    tickets._store(tracker, item | {"status": "closed"})

    assert tickets.fetch(tracker)[0]["status"] == "closed"
    assert tracker.downloads == 1


RAW_TICKETS = [
    {"id": 1, "name": "[Trivy][OSV] CVE-2024-12345: lib", "status": "open",
     "severity": "high", "external_id": "CVE-2024-12345"},
    {"id": 2, "name": "[SonarQube] Rule", "status": "re-opened",
     "severity": "low", "desc": "**File:** src/app.py"},
    {"id": 3, "name": "[Trivy] CVE-2024-12345: lib", "status": "closed",
     "severity": "high", "external_id": "CVE-2024-12345"},
]  # fmt: skip


def test_finding_filter_combines_criteria(tickets, monkeypatch):
    monkeypatch.setenv("MCP_EXCLUDED_TOOLS", "none")
    tracker = FakeTracker(RAW_TICKETS)

    def ids(**criteria):
        result = tickets.query(tracker, tickets.FindingFilter(**criteria))
        return [f["id"] for f in result["findings"]]

    assert ids() == [1, 2]  # Default: only active tickets
    assert ids(statuses=["closed"], cve="cve-2024-12345") == [3]
    assert ids(tools=["osv"]) == [1]
    assert ids(severities=["low"], search="rule", file="APP.py") == [2]
    assert ids(ids=[1, 3], statuses=["all"]) == [1, 3]
    grouped = tickets.query(
        tracker, tickets.FindingFilter(statuses=["all"]), group_by="cve"
    )
    assert grouped["without_cve"] == 1 and grouped["groups_total"] == 1
    with pytest.raises(ValueError):
        tickets.query(tracker, sort="unknown")


def test_sonarqube_findings_are_hidden_from_ai_by_default(tickets, monkeypatch):
    monkeypatch.delenv("MCP_EXCLUDED_TOOLS", raising=False)
    tracker = FakeTracker(RAW_TICKETS)

    result = tickets.query(tracker, tickets.FindingFilter(statuses=["all"]))

    assert [f["id"] for f in result["findings"]] == [1, 3]
    assert "sonarqube" not in result["facets"]["by_tool"]
    with pytest.raises(ValueError):
        tickets.add_comment(tracker, 2, "hidden ticket")
