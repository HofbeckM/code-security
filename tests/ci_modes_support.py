"""Fakes and helpers shared by the tests of the pipeline modes (--ci, --ci-pr).

No Docker: scanners are replaced by functions that write prepared reports,
trackers by fakes that record their calls.
"""

# The tests reach into module internals and replace module attributes.
# pylint: disable=protected-access

import argparse
import json
from pathlib import Path

from scripts import scan
from scripts.config_manager import QualityGateConfig
from scripts.trackers.defectdojo import DefectDojoClient
from tests.scan_support import load_config, redirect_scan_directories

CONFIG = """\
global:
  scanners: [trivy, gitleaks]
trackers:
  default: [defectdojo]
quality_gates:
  default: {critical_max: 0, high_max: 5, medium_max: 20, low_max: 100}
  lenient: {critical_max: 9, high_max: 9, medium_max: 9, low_max: 9}
repositories:
  demo:
    name: demo
    url: https://example.invalid/acme/demo
"""

# One critical, two high, one medium: red for the default gate (critical 0)
TRIVY_REPORT = {
    "Results": [
        {
            "Target": "requirements.txt",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": f"CVE-2030-000{index}",
                    "Severity": severity,
                    "PkgName": f"lib{index}",
                    "InstalledVersion": "1.0.0",
                    "FixedVersion": "1.0.1",
                    "Title": f"Synthetic issue {index}",
                }
                for index, severity in enumerate(
                    ["CRITICAL", "HIGH", "HIGH", "MEDIUM"], start=1
                )
            ],
        }
    ]
}
EXPECTED_COUNTS = {"critical": 1, "high": 2, "medium": 1}
RELAXED = QualityGateConfig(name="relaxed", critical_max=1, high_max=5)
STRICT = QualityGateConfig(name="strict", critical_max=0, high_max=5)


class FakeTracker:
    """Records its calls; optionally fails like an unreachable tracker."""

    cache_key = "fake:demo"
    location = "fake"

    def __init__(self, calls, accepted=(), fail=False):
        self.calls, self.fail = calls, fail
        self.accepted_keys = set(accepted)

    def sync(self, findings, complete_tools):
        self.calls.append(("sync", len(findings), sorted(complete_tools)))
        if self.fail:
            raise RuntimeError("tracker down")
        return {"created": len(findings), "errors": 0}


def build_env(tmp_path, monkeypatch):
    """Config, report/repos directories and fake scanners in tmp_path."""
    config = load_config(tmp_path, CONFIG)
    redirect_scan_directories(monkeypatch, tmp_path / "reports", tmp_path / "repos")
    calls: list = []

    def fake_scanner(name, ok=True):
        def run(repo, report_dir):
            calls.append(("scan", name, (scan.REPOS_DIR / repo.name).is_dir()))
            if not ok:
                return None
            target = report_dir / name
            target.mkdir(parents=True, exist_ok=True)
            report = target / f"{name}-20260101-000000.json"
            report.write_text(
                json.dumps(TRIVY_REPORT if name == "trivy" else []), encoding="utf-8"
            )
            return report

        return run

    monkeypatch.setattr(
        scan,
        "SCANNER_MAP",
        {"trivy": fake_scanner("trivy"), "gitleaks": fake_scanner("gitleaks")},
    )
    return type(
        "Env",
        (),
        {
            "config": config,
            "repo": config.get_repository("demo"),
            "calls": calls,
            "tmp": tmp_path,
            "fake_scanner": staticmethod(fake_scanner),
        },
    )


def use_tracker(monkeypatch, calls, **kwargs):
    monkeypatch.setattr(
        "scripts.trackers.make_tracker",
        lambda _name, _repo, _config: FakeTracker(calls, **kwargs),
    )


def forbid_tracker_writes(monkeypatch):
    """Every attempt to get a tracker or to sync ends the test."""

    def refuse(*_args, **_kwargs):
        raise AssertionError("pull request run touched a tracker")

    monkeypatch.setattr("scripts.trackers.make_tracker", refuse)
    monkeypatch.setattr("scripts.trackers.sync_repository", refuse)
    monkeypatch.setattr(DefectDojoClient, "request", refuse)


def gate_of(results: dict) -> dict:
    return dict(results.get("quality_gate") or {})


def watch_checkout(monkeypatch) -> dict:
    """Records what the scanners see under repos/<name> while they run."""
    seen: dict = {}
    inner = scan.SCANNER_MAP["gitleaks"]

    def run(repo, report_dir):
        staged = scan.REPOS_DIR / repo.name
        seen.update(
            is_link=staged.is_symlink(),
            target=staged.resolve(),
            files={
                path.relative_to(staged).as_posix()
                for path in staged.rglob("*")
                if path.is_file()
            },
        )
        return inner(repo, report_dir)

    monkeypatch.setitem(scan.SCANNER_MAP, "gitleaks", run)
    return seen


def checkout(tmp_path) -> Path:
    path = tmp_path / "checkout"
    path.mkdir(exist_ok=True)
    return path


def ci_args(source, *extra) -> argparse.Namespace:
    return scan._build_parser().parse_args(["--ci-pr", "--source", str(source), *extra])


def sync_calls(calls) -> list:
    return [c for c in calls if c[0] == "sync"]
