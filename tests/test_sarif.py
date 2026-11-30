"""Tests for the SARIF export (scripts/sarif.py)."""

import json
from pathlib import Path

import pytest
from jsonschema import Draft4Validator

from scripts import sarif
from scripts.findings import PARSERS
from scripts.tool_filter import parse_tool_list

SCHEMA = json.loads(
    (Path(__file__).parent / "schemas" / "sarif-schema-2.1.0.json").read_text(
        encoding="utf-8"
    )
)

# Minimal synthetic reports, one per parser.
REPORTS = {
    "trivy": {
        "Results": [
            {
                "Target": "web/package-lock.json",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2030-0001",
                        "Severity": "HIGH",
                        "PkgName": "libfoo",
                        "InstalledVersion": "1.0.0",
                        "FixedVersion": "1.0.1",
                        "Title": "Synthetic issue",
                    }
                ],
            }
        ]
    },
    "osv": {
        "results": [
            {
                "source": {"path": "/scan/demo/web/package-lock.json"},
                "packages": [
                    {
                        "package": {"name": "libfoo", "version": "1.0.0"},
                        "vulnerabilities": [
                            {
                                "id": "GHSA-aaaa-bbbb-cccc",
                                "aliases": ["CVE-2030-0001"],
                                "summary": "Synthetic issue",
                                "references": [{"url": "https://example.org/a"}],
                            }
                        ],
                    }
                ],
            }
        ]
    },
    "dependency_check": {
        "dependencies": [
            {
                "filePath": "/scan/demo/lib/libbar.jar",
                "vulnerabilities": [
                    {"name": "CVE-2030-0002", "severity": "LOW", "source": "NVD"}
                ],
            }
        ]
    },
    "gitleaks": [
        {
            "RuleID": "generic-api-key",
            "File": "/scan/demo/config/app.cfg",
            "StartLine": 7,
            "Fingerprint": "config/app.cfg:generic-api-key:7",
            "Secret": "synthetic-not-a-secret",
            "Match": "key = synthetic-not-a-secret",
            "Entropy": 3.5,
        }
    ],
    "sonarqube": {
        "issues": [
            {
                "key": "S0001",
                "component": "demo:src/app.py",
                "line": 12,
                "severity": "MAJOR",
                "message": "Synthetic code smell",
            }
        ]
    },
    "unused_deps": {"pip_check_reqs": {"missing": ["libbaz"], "unused": []}},
    "zap": {
        "targets": [
            {
                "target": "http://localhost:8080",
                "alerts": [
                    {
                        "pluginId": "10020",
                        "alert": "Synthetic header missing",
                        "riskcode": "2",
                        "url": "http://localhost:8080/",
                    }
                ],
            }
        ]
    },
}


def _write_reports(root: Path, tools: list[str]) -> Path:
    for tool in tools:
        (root / tool).mkdir(parents=True)
        (root / tool / "report.json").write_text(
            json.dumps(REPORTS[tool]), encoding="utf-8"
        )
    return root


def _validate(doc: dict) -> None:
    Draft4Validator(SCHEMA).validate(doc)


def _tool_names(doc: dict) -> list[str]:
    return [run["tool"]["driver"]["name"] for run in doc["runs"]]


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    monkeypatch.delenv("SARIF_EXCLUDED_TOOLS", raising=False)
    monkeypatch.delenv("MCP_EXCLUDED_TOOLS", raising=False)


def test_reports_cover_all_parsers():
    assert set(REPORTS) == set(PARSERS)


@pytest.mark.parametrize("tool", sorted(REPORTS))
def test_each_parser_output_validates(tmp_path, tool):
    root = _write_reports(tmp_path / "reports", [tool])
    doc = sarif.export_sarif(root, tmp_path / "out.sarif", excluded=set())
    _validate(doc)
    assert _tool_names(doc) == [tool]
    assert doc["runs"][0]["results"], "synthetic report must yield a result"
    assert json.loads((tmp_path / "out.sarif").read_text(encoding="utf-8")) == doc


def test_all_tools_merged_validate(tmp_path):
    root = _write_reports(tmp_path / "reports", sorted(REPORTS))
    doc = sarif.export_sarif(root, tmp_path / "merged.sarif", excluded=set())
    _validate(doc)
    # The CVE of trivy and osv is merged into one incident but both runs list it.
    assert set(_tool_names(doc)) == set(REPORTS)


def test_zero_findings_validate(tmp_path):
    empty = tmp_path / "reports"
    empty.mkdir()
    doc = sarif.export_sarif(empty, tmp_path / "out.sarif")
    _validate(doc)
    assert sum(len(run["results"]) for run in doc["runs"]) == 0


def test_zero_findings_of_parsed_tool_keeps_its_run(tmp_path):
    root = tmp_path / "reports"
    (root / "gitleaks").mkdir(parents=True)
    (root / "gitleaks" / "report.json").write_text("[]", encoding="utf-8")
    doc = sarif.export_sarif(root, tmp_path / "out.sarif", excluded=set())
    _validate(doc)
    assert _tool_names(doc) == ["gitleaks"]
    assert doc["runs"][0]["results"] == []


def test_result_fields(tmp_path):
    root = _write_reports(tmp_path / "reports", ["gitleaks"])
    doc = sarif.export_sarif(root, tmp_path / "out.sarif", excluded=set())
    result = doc["runs"][0]["results"][0]
    assert result["level"] == "error"
    assert result["ruleId"] == "generic-api-key"  # rule, not the line fingerprint
    uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "config/app.cfg"
    key = result["partialFingerprints"][sarif.FINGERPRINT_NAME]
    assert len(key) == 64
    assert "synthetic-not-a-secret" not in json.dumps(doc)


def test_rule_id_is_stable_across_line_shifts():
    def findings(line):
        return [
            {
                "name": "leak",
                "severity": "high",
                "_tool": "gitleaks",
                "_rule": "aws-access-token",
                "external_id": f"f.py:aws-access-token:{line}",
                "_dedup_key": "k1",
            },
            {
                "name": "unused",
                "severity": "low",
                "_tool": "unused_deps",
                "_rule": "vulture-unused_imports",
                "external_id": f"vulture-unused_imports-hash{line}",
                "_dedup_key": "k2",
            },
        ]

    def rule_ids(line):
        doc = sarif.build_sarif(findings(line), set(), excluded=set())
        return [
            (
                r["tool"]["driver"]["name"],
                [x["id"] for x in r["tool"]["driver"]["rules"]],
            )
            for r in doc["runs"]
        ]

    assert rule_ids(3) == rule_ids(40)
    assert rule_ids(3) == [
        ("gitleaks", ["aws-access-token"]),
        ("unused_deps", ["vulture-unused_imports"]),
    ]


def test_levels():
    assert sarif.level_for("critical") == "error"
    assert sarif.level_for("med") == "warning"
    assert sarif.level_for("low") == "note"
    assert sarif.level_for("info") == "note"
    assert sarif.level_for("") == "note"


def test_fingerprint_is_dedup_key():
    assert sarif.finding_fingerprint({"_dedup_key": "abc"}) == "abc"
    assert sarif.finding_fingerprint({}) == ""


def test_output_is_deterministic(tmp_path):
    root = _write_reports(tmp_path / "reports", sorted(REPORTS))
    first = sarif.export_sarif(root, tmp_path / "a.sarif", excluded=set())
    second = sarif.export_sarif(root, tmp_path / "b.sarif", excluded=set())
    assert first == second


def test_sonarqube_excluded_by_default(tmp_path):
    root = _write_reports(tmp_path / "reports", ["sonarqube", "gitleaks"])
    doc = sarif.export_sarif(root, tmp_path / "out.sarif")
    _validate(doc)
    assert _tool_names(doc) == ["gitleaks"]


def test_default_follows_mcp_excluded_tools(monkeypatch, tmp_path):
    monkeypatch.setenv("MCP_EXCLUDED_TOOLS", "gitleaks")
    root = _write_reports(tmp_path / "reports", ["sonarqube", "gitleaks"])
    doc = sarif.export_sarif(root, tmp_path / "out.sarif")
    assert _tool_names(doc) == ["sonarqube"]


@pytest.mark.parametrize(
    ("value", "expected"),
    [("none", ["gitleaks", "sonarqube"]), ("gitleaks", ["sonarqube"]), ("-", None)],
)
def test_sarif_variable_overrides(monkeypatch, tmp_path, value, expected):
    monkeypatch.setenv("MCP_EXCLUDED_TOOLS", "sonarqube")
    monkeypatch.setenv("SARIF_EXCLUDED_TOOLS", value)
    root = _write_reports(tmp_path / "reports", ["sonarqube", "gitleaks"])
    doc = sarif.export_sarif(root, tmp_path / "out.sarif")
    assert _tool_names(doc) == (expected or ["gitleaks", "sonarqube"])


def test_parse_tool_list():
    assert parse_tool_list(" A, b ,,") == {"a", "b"}
    assert parse_tool_list("None") == set()
    assert parse_tool_list("") == set()


def test_cli(tmp_path):
    root = _write_reports(tmp_path / "reports", ["gitleaks"])
    out = tmp_path / "sub" / "merged.sarif"
    assert sarif.main(["--reports", str(root), "--out", str(out)]) == 0
    _validate(json.loads(out.read_text(encoding="utf-8")))


def test_cli_missing_directory(tmp_path):
    code = sarif.main(["--reports", str(tmp_path / "nope"), "--out", "x.sarif"])
    assert code == 2
