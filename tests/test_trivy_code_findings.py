"""Trivy secrets and failed IaC checks must reach the gate without leaking values."""

import copy
import json
from collections import Counter

from scripts.config_manager import QualityGateConfig
from scripts.findings import parse_reports, parse_trivy_findings
from scripts.quality_gate import evaluate
from scripts.sarif import build_sarif


def _report(tmp_path, results):
    folder = tmp_path / "trivy"
    folder.mkdir(exist_ok=True)
    path = folder / "trivy-test.json"
    path.write_text(json.dumps({"Results": results}), encoding="utf-8")
    return path


def test_secret_only_report_fails_the_gate_and_redacts_every_export(tmp_path):
    raw = "synthetic-private-value"
    report = _report(
        tmp_path,
        [
            {
                "Target": "/scan/demo/app/.env",
                "Vulnerabilities": None,
                "Secrets": [
                    {
                        "RuleID": "test-token",
                        "Title": "Credential",
                        "Severity": "HIGH",
                        "Match": raw,
                        "StartLine": 4,
                        "Code": {"Lines": [{"Content": raw}]},
                    }
                ],
            }
        ],
    )
    findings, counts, complete = parse_reports(tmp_path)
    assert counts == {"trivy": 1}
    assert complete == {"trivy"}
    severities = Counter(finding["severity"] for finding in findings)
    assert not evaluate(QualityGateConfig(name="strict", high_max=0), severities)[
        "passed"
    ]
    assert findings[0]["severity"] == "high"
    assert findings[0]["_file"] == "app/.env"
    assert raw not in json.dumps(findings)
    assert raw not in json.dumps(build_sarif(findings, complete, excluded=set()))
    assert "value omitted" in findings[0]["desc"]
    assert parse_trivy_findings(report)[0]["_rule"] == "secret/test-token"


def test_secret_identity_is_location_based_and_separates_duplicates(tmp_path):
    results = [
        {
            "Target": "app/.env",
            "Secrets": [
                {"RuleID": "test-token", "StartLine": 4},
                {"RuleID": "test-token", "StartLine": 8},
            ],
        }
    ]
    old = parse_trivy_findings(_report(tmp_path, results))
    moved = copy.deepcopy(results)
    for secret in moved[0]["Secrets"]:
        secret["StartLine"] += 10
    new = parse_trivy_findings(_report(tmp_path, moved))
    # Line-based identities deliberately trade line-move stability for stable
    # occurrence identity when a different secret is removed.
    assert {f["_dedup_key"] for f in old}.isdisjoint(f["_dedup_key"] for f in new)
    assert len({f["_dedup_key"] for f in new}) == 2


def test_failed_misconfigurations_count_but_successful_checks_do_not(tmp_path):
    results = [
        {
            "Target": "Dockerfile",
            "Misconfigurations": [
                {
                    "ID": "TEST-1",
                    "Status": "FAIL",
                    "Severity": "CRITICAL",
                    "Message": "Use an unprivileged user",
                    "CauseMetadata": {"StartLine": 7},
                },
                {"ID": "TEST-2", "Status": "PASS", "Severity": "HIGH"},
                {"ID": "TEST-3", "Status": "EXCEPTION", "Severity": "HIGH"},
            ],
        }
    ]
    findings = parse_trivy_findings(_report(tmp_path, results))
    assert len(findings) == 1
    assert findings[0]["severity"] == "critical"
    assert findings[0]["_rule"] == "misconfig/TEST-1"
    assert "Line: 7" in findings[0]["data"]
