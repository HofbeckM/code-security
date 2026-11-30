"""Tests for the line-independent finding identity and the key migration."""

# The tests use internal helpers and in-memory fakes of the tracker APIs.
# pylint: disable=protected-access

import copy
import json
from pathlib import Path

import pytest

from scripts import finding_identity as ident
from scripts import findings as findings_module
from scripts.config_manager import DefectDojoSettings, GitHubIssuesSettings
from scripts.findings import (
    generate_dedup_key,
    parse_gitleaks_findings,
    parse_reports,
    parse_sonarqube_findings,
    parse_trivy_findings,
    parse_unused_deps_findings,
)
from scripts.format_converter import convert_sonarqube_to_generic
from scripts.import_to_faraday import import_findings_to_faraday
from scripts.trackers import _severity_counts, defectdojo, github_issues
from tests.test_trackers import FakeFaraday, FakeGitHub

TOOLS = {"sonarqube", "gitleaks"}
SECRET = "s3cr3t-value-for-tests"


# ==========================================================================
# Hand-written report variants: "base" and "line_shift" (same findings,
# everything moved down by a few lines)
# ==========================================================================


def sonar_issue(key, rule, line, text, line_hash="", **extra):
    issue = {
        "key": key,
        "rule": rule,
        "component": "proj:src/app.py",
        "line": line,
        "message": text,
        "severity": "MAJOR",
        "type": "CODE_SMELL",
        "status": "OPEN",
        "tags": [],
    }
    if line_hash:
        issue["hash"] = line_hash
    return issue | extra


def sonar_report(shift=0, with_hash=True):
    return {
        "issues": [
            sonar_issue(
                f"AAA{shift}1",
                "python:S1234",
                10 + shift,
                "Remove this unused import",
                "h-1" if with_hash else "",
            ),
            sonar_issue(
                f"AAA{shift}2",
                "python:S5678",
                40 + shift,
                "Refactor this function (complexity 17)",
                "h-2" if with_hash else "",
            ),
        ]
    }


def gitleaks_item(line, secret=SECRET, match=None, entropy=4.2):
    return {
        "RuleID": "generic-api-key",
        "File": "config/settings.py",
        "StartLine": line,
        "Secret": secret,
        "Match": match or f"api_key = {SECRET}",
        "Fingerprint": f"config/settings.py:generic-api-key:{line}",
        "Description": "Generic API key",
        "Entropy": entropy,
    }


def redacted_item(line, entropy, match="REDACTED"):
    """Item as written by `gitleaks --redact` (secret and match masked)."""
    return gitleaks_item(line, secret="REDACTED", match=match, entropy=entropy)


def write_json(path: Path, data) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def keys(findings):
    return [f["_dedup_key"] for f in findings]


# ==========================================================================
# Keys
# ==========================================================================


@pytest.mark.parametrize("with_hash", [True, False])
def test_sonar_key_survives_line_shift(tmp_path, with_hash):
    base = parse_sonarqube_findings(
        write_json(tmp_path / "base.json", sonar_report(0, with_hash))
    )
    shifted = parse_sonarqube_findings(
        write_json(tmp_path / "shift.json", sonar_report(7, with_hash))
    )
    assert len(base) == 2 and len(set(keys(base))) == 2
    assert keys(base) == keys(shifted)
    assert "Line: 17" in shifted[0]["data"]


def test_sonar_key_differs_per_rule_file_and_hash():
    key = ident.sonar_key("r1", "a.py", "h")
    assert key != ident.sonar_key("r2", "a.py", "h")
    assert key != ident.sonar_key("r1", "b.py", "h")
    assert key != ident.sonar_key("r1", "a.py", "other")
    assert ident.sonar_key("r1", "a.py", "", " Some  MESSAGE ") == ident.sonar_key(
        "r1", "a.py", "", "some message"
    )


def test_gitleaks_key_survives_line_shift_and_hides_secret(tmp_path):
    base = parse_gitleaks_findings(
        write_json(tmp_path / "base.json", [gitleaks_item(5)])
    )
    shifted = parse_gitleaks_findings(
        write_json(tmp_path / "shift.json", [gitleaks_item(12)])
    )
    assert keys(base) == keys(shifted)
    assert SECRET not in json.dumps(base) and SECRET not in json.dumps(shifted)
    other = parse_gitleaks_findings(
        write_json(tmp_path / "other.json", [gitleaks_item(5, entropy=3.1)])
    )
    assert keys(other) != keys(base)


def _gitleaks_in(tmp_path, file_path):
    item = {**redacted_item(5, 4.2), "File": file_path}
    return parse_gitleaks_findings(write_json(tmp_path / "g.json", [item]))[0]


def test_gitleaks_key_is_the_same_for_docker_and_native_paths(tmp_path):
    docker_style = _gitleaks_in(tmp_path, "/scan/project-a/app/settings.py")
    other_project = _gitleaks_in(tmp_path, "/scan/project-b/app/settings.py")
    native = _gitleaks_in(
        tmp_path, f"{findings_module._NATIVE_REPOS_DIR}/p/app/settings.py"
    )

    assert docker_style["_file"] == "app/settings.py"
    assert native["_file"] == "app/settings.py"
    assert keys([docker_style]) == keys([other_project]) == keys([native])


def test_gitleaks_keys_of_tickets_with_the_container_path_stay_reachable(tmp_path):
    new = _gitleaks_in(tmp_path, "/scan/project-a/app/settings.py")
    old_key = ident.gitleaks_key(
        "generic-api-key",
        "/scan/project-a/app/settings.py",
        4.2,
        findings_module.redact_secret(redacted_item(5, 4.2) | {"File": "x"}),
    )

    assert old_key != new["_dedup_key"]
    assert old_key in new["_alias_keys"]


def test_gitleaks_key_does_not_contain_a_secret_hash():
    """A plain hash of a weak secret could be guessed offline."""
    plain = ident.gitleaks_key("r", "f.py", 4.2, "key = <redacted>")
    assert ident.legacy_key("x", "y", "z") != plain
    assert ident.gitleaks_key("r", "f.py", None, "key = <redacted>") != plain
    assert not hasattr(ident, "secret_hash")


def test_redacted_gitleaks_keys_survive_line_shift(tmp_path):
    def report(shift):
        return [redacted_item(5 + shift, 4.12), redacted_item(9 + shift, 3.77)]

    base = parse_gitleaks_findings(write_json(tmp_path / "b.json", report(0)))
    shifted = parse_gitleaks_findings(write_json(tmp_path / "s.json", report(7)))
    assert len(set(keys(base))) == 2
    assert keys(base) == keys(shifted)


def test_removing_one_redacted_secret_keeps_the_other_ticket(tmp_path):
    first, second = redacted_item(5, 4.12), redacted_item(9, 3.77)
    both = parse_gitleaks_findings(write_json(tmp_path / "a.json", [first, second]))
    only_second = parse_gitleaks_findings(
        write_json(tmp_path / "b.json", [redacted_item(9, 3.77)])
    )
    only_first = parse_gitleaks_findings(
        write_json(tmp_path / "c.json", [redacted_item(5, 4.12)])
    )
    assert keys(only_second) == [keys(both)[1]]
    assert keys(only_first) == [keys(both)[0]]
    assert keys(only_second) != [keys(both)[0]]


def test_redacted_report_without_entropy_still_parses(tmp_path):
    item = redacted_item(5, 4.12)
    del item["Entropy"]
    assert len(parse_gitleaks_findings(write_json(tmp_path / "n.json", [item]))) == 1


def test_identical_findings_in_one_report_get_distinct_stable_keys(tmp_path):
    def report(shift):
        return [gitleaks_item(3 + shift), gitleaks_item(30 + shift)]

    base = parse_gitleaks_findings(write_json(tmp_path / "b.json", report(0)))
    shifted = parse_gitleaks_findings(write_json(tmp_path / "s.json", report(4)))
    assert len(set(keys(base))) == 2
    assert keys(base) == keys(shifted)


def test_other_tools_use_rule_file_and_normalized_text(tmp_path):
    def report(line):
        item = f"app/x.py:{line}: unused import 'os' (90% confidence)"
        return write_json(
            tmp_path / f"u{line}.json", {"vulture": {"unused_imports": [item]}}
        )

    first = parse_unused_deps_findings(report(3))
    moved = parse_unused_deps_findings(report(9))
    assert keys(first) == keys(moved) and len(first) == 1
    assert first[0]["_dedup_key"] != generate_dedup_key(
        "unused_deps", "vulture-unused_imports", "app/x.py:3: unused import 'os'"
    )
    assert ident.normalize_text("a.py:4: Foo  bar (80% confidence)") == "foo bar"


def test_sca_keys_are_unchanged(tmp_path):
    report = {
        "Results": [
            {
                "Target": "requirements.txt",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2026-0001",
                        "Severity": "HIGH",
                        "PkgName": "lib",
                        "InstalledVersion": "1.0",
                    }
                ],
            }
        ]
    }
    findings = parse_trivy_findings(write_json(tmp_path / "t.json", report))
    assert keys(findings) == [
        generate_dedup_key("trivy", "CVE-2026-0001", "requirements.txt")
    ]
    assert (
        ident.sca_key("trivy", "CVE-2026-0001", "requirements.txt") == keys(findings)[0]
    )


def test_converter_exports_rule_and_hash(tmp_path):
    issues = sonar_report()["issues"]
    out = convert_sonarqube_to_generic(issues, tmp_path / "generic.json")
    exported = json.loads(out.read_text(encoding="utf-8"))["findings"]
    assert [(f["rule"], f["hash"]) for f in exported] == [
        ("python:S1234", "h-1"),
        ("python:S5678", "h-2"),
    ]
    # Both Sonar formats lead to the same identity
    raw = parse_sonarqube_findings(write_json(tmp_path / "raw.json", sonar_report()))
    generic = parse_sonarqube_findings(out)
    assert keys(raw) == keys(generic)


def test_legacy_key_is_stored_as_alias(tmp_path):
    findings = parse_sonarqube_findings(write_json(tmp_path / "s.json", sonar_report()))
    first = findings[0]
    assert first["_alias_keys"] == [
        generate_dedup_key("sonarqube", "AAA01", "src/app.py", 10)
    ]
    assert first["_dedup_key"] not in first["_alias_keys"]


# ==========================================================================
# Gate and accepted keys use the same key
# ==========================================================================


def test_severity_counts_and_accepted_keys_use_the_identity_key(tmp_path):
    reports = tmp_path / "reports"
    write_json(reports / "sonarqube" / "r.json", sonar_report())
    write_json(reports / "gitleaks" / "r.json", [gitleaks_item(5)])
    findings, _counts, complete = parse_reports(reports)
    assert complete == TOOLS and len(findings) == 3

    assert _severity_counts(findings, set()) == {"medium": 2, "critical": 1}
    sonar = next(f for f in findings if f["_tool"] == "sonarqube")
    accepted = {sonar["_dedup_key"]}
    assert _severity_counts(findings, accepted) == {"medium": 1, "critical": 1}

    # The same findings after a line shift are still accepted
    write_json(reports / "sonarqube" / "r.json", sonar_report(6))
    shifted, _counts, _complete = parse_reports(reports)
    assert _severity_counts(shifted, accepted) == {"medium": 1, "critical": 1}


# ==========================================================================
# Migration: existing tickets with legacy keys, no duplicates
# ==========================================================================


@pytest.fixture(name="findings")
def fixture_findings(tmp_path):
    reports = tmp_path / "reports"
    write_json(reports / "sonarqube" / "r.json", sonar_report())
    write_json(reports / "gitleaks" / "r.json", [gitleaks_item(5)])
    return parse_reports(reports)[0]


def as_legacy(findings):
    """The findings as the previous version reported them."""
    legacy = []
    for finding in copy.deepcopy(findings):
        (finding["_dedup_key"],) = finding.pop("_alias_keys")
        legacy.append(finding)
    return legacy


def test_faraday_migrates_legacy_tickets_without_duplicates(findings):
    client = FakeFaraday()

    def run(items):
        return import_findings_to_faraday(
            client, "WS", copy.deepcopy(items), complete_tools=set(TOOLS)
        )

    assert run(as_legacy(findings))["created"] == 3
    legacy_vulns = copy.deepcopy(client.vulns)

    stats = run(findings)
    assert stats["created"] == 0 and stats["errors"] == 0
    assert len(client.vulns) == 3
    assert all(v["status"] == "open" for v in client.vulns)
    for vuln, finding in zip(client.vulns, findings):
        assert f"dedup_key:{finding['_dedup_key']}" in vuln["desc"]
    assert client.vulns != legacy_vulns

    settled = copy.deepcopy(client.vulns)
    stats = run(findings)
    assert stats["created"] == 0 and stats["adopted"] == 0
    assert client.vulns == settled


@pytest.fixture(name="github")
def fixture_github():
    tracker = github_issues.GitHubIssuesTracker(
        "acme/app", GitHubIssuesSettings(min_severity="low", request_delay_seconds=0)
    )
    tracker._client = FakeGitHub()
    return tracker


def test_github_migrates_legacy_tickets_without_duplicates(github, findings):
    assert github.sync(as_legacy(findings), TOOLS)["created"] == 3

    stats = github.sync(findings, TOOLS)
    assert stats["created"] == 0 and stats["closed"] == 0 and stats["errors"] == 0
    issues = github._client.issues
    assert len(issues) == 3 and {i["state"] for i in issues.values()} == {"open"}
    assert {t["dedup_key"] for t in github.download()} == set(keys(findings))

    settled = copy.deepcopy(issues)
    stats = github.sync(findings, TOOLS)
    assert stats["created"] == 0 and stats["updated"] == 0
    assert issues == settled


class FakeDefectDojo:
    """Findings endpoint of DefectDojo, in memory."""

    def __init__(self):
        self.findings: dict[int, dict] = {}

    def list(self, _path, _params=None):
        return copy.deepcopy(list(self.findings.values()))

    def request(self, method, path, **kwargs):
        body = kwargs.get("json") or {}
        if method == "POST":
            number = len(self.findings) + 1
            self.findings[number] = {"id": number, "active": True, **body}
            return self.findings[number]
        self.findings[int(path.strip("/").split("/")[-1])].update(body)
        return {}


def test_defectdojo_migrates_legacy_tickets_without_duplicates(findings):
    tracker = defectdojo.DefectDojoTracker("p", DefectDojoSettings())
    tracker._client = FakeDefectDojo()
    tracker._test = {"id": 1, "test_type": 1}

    assert tracker.sync(as_legacy(findings), TOOLS)["created"] == 3

    stats = tracker.sync(copy.deepcopy(findings), TOOLS)
    assert stats["created"] == 0 and stats["closed"] == 0 and stats["errors"] == 0
    stored = tracker._client.findings
    assert len(stored) == 3 and all(f["active"] for f in stored.values())
    assert {f["unique_id_from_tool"] for f in stored.values()} == set(keys(findings))

    settled = copy.deepcopy(stored)
    stats = tracker.sync(copy.deepcopy(findings), TOOLS)
    assert stats["created"] == 0 and stats["updated"] == 0
    assert stored == settled


# ==========================================================================
# Migration of risk-accepted tickets, followed by a line shift
# ==========================================================================


@pytest.fixture(name="shifted_findings")
def fixture_shifted_findings(tmp_path):
    reports = tmp_path / "shifted"
    write_json(reports / "sonarqube" / "r.json", sonar_report(shift=6))
    write_json(reports / "gitleaks" / "r.json", [gitleaks_item(11)])
    return parse_reports(reports)[0]


def gitleaks_key_of(findings):
    return next(f["_dedup_key"] for f in findings if f["_tool"] == "gitleaks")


def test_faraday_migrates_risk_accepted_tickets(findings, shifted_findings):
    client = FakeFaraday()
    secret_key = gitleaks_key_of(findings)

    def run(items, accepted):
        return import_findings_to_faraday(
            client,
            "WS",
            copy.deepcopy(items),
            complete_tools=set(TOOLS),
            accepted_out=accepted,
        )

    run(as_legacy(findings), set())
    ticket = next(v for v in client.vulns if "gitleaks" in v["name"].lower())
    ticket["status"] = "risk-accepted"

    accepted: set[str] = set()
    stats = run(findings, accepted)
    assert stats["created"] == 0 and secret_key in accepted
    assert ticket["status"] == "risk-accepted"
    assert f"dedup_key:{secret_key}" in ticket["desc"]

    accepted = set()
    stats = run(shifted_findings, accepted)
    assert stats["created"] == 0 and accepted == {secret_key}
    assert len(client.vulns) == 3


def test_github_migrates_risk_accepted_tickets(github, findings, shifted_findings):
    secret_key = gitleaks_key_of(findings)
    github.sync(as_legacy(findings), TOOLS)
    issues = github._client.issues
    accepted_issue = next(i for i in issues.values() if "Gitleaks" in i["title"])
    accepted_issue.update(state="closed", state_reason="not_planned")

    stats = github.sync(findings, TOOLS)
    assert stats["created"] == 0 and secret_key in github.accepted_keys
    assert f"{secret_key} -->" in accepted_issue["body"]
    assert accepted_issue["state"] == "closed"

    stats = github.sync(shifted_findings, TOOLS)
    assert stats["created"] == 0 and len(issues) == 3
    assert github.accepted_keys == {secret_key}


def test_defectdojo_migrates_risk_accepted_tickets(findings, shifted_findings):
    tracker = defectdojo.DefectDojoTracker("p", DefectDojoSettings())
    tracker._client = FakeDefectDojo()
    tracker._test = {"id": 1, "test_type": 1}
    secret_key = gitleaks_key_of(findings)
    tracker.sync(as_legacy(findings), TOOLS)
    stored = tracker._client.findings
    accepted_finding = next(f for f in stored.values() if "Gitleaks" in f["title"])
    accepted_finding.update(active=False, risk_accepted=True)

    stats = tracker.sync(copy.deepcopy(findings), TOOLS)
    assert stats["created"] == 0 and secret_key in tracker.accepted_keys
    assert accepted_finding["unique_id_from_tool"] == secret_key
    assert accepted_finding["risk_accepted"] and not accepted_finding["active"]

    stats = tracker.sync(copy.deepcopy(shifted_findings), TOOLS)
    assert stats["created"] == 0 and len(stored) == 3
    assert tracker.accepted_keys == {secret_key}


# ==========================================================================
# pip-check-reqs output format ("path:line dist=... module=...")
# ==========================================================================


def test_pip_missing_reqs_key_ignores_line_but_not_file_or_module(tmp_path):
    def report(entries):
        return write_json(tmp_path / "m.json", {"pip_check_reqs": {"missing": entries}})

    first = parse_unused_deps_findings(
        report(["app/main.py:3 dist=requests module=requests"])
    )
    moved = parse_unused_deps_findings(
        report(["app/main.py:9 dist=requests module=requests"])
    )
    assert keys(first) == keys(moved)
    other_file = parse_unused_deps_findings(
        report(["app/other.py:3 dist=requests module=requests"])
    )
    other_module = parse_unused_deps_findings(
        report(["app/main.py:3 dist=PyYAML module=yaml"])
    )
    assert keys(first) != keys(other_file)
    assert keys(first) != keys(other_module)
    assert ident.normalize_text("app/main.py:3 dist=requests module=requests") == (
        "dist=requests module=requests"
    )
