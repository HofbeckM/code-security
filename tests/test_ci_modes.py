"""Tests for the pipeline modes --ci and --ci-pr (scripts/scan.py).

No Docker: scanners are replaced by functions that write prepared reports,
trackers by fakes that record their calls.
"""

# The tests reach into module internals and replace module attributes.
# pylint: disable=protected-access,redefined-outer-name

import argparse
import json
import logging
from pathlib import Path

import pytest
import requests

from scripts import scan
from scripts.config_manager import (
    ConfigManager,
    DefectDojoSettings,
    QualityGateConfig,
    RepositoryConfig,
    load_project_file,
    valid_project_name,
)
from scripts.findings import parse_reports
from scripts.trackers import TrackerError, read_accepted_keys
from scripts.trackers.defectdojo import DefectDojoClient
from scripts.trackers.readonly import (
    ReadOnlyDefectDojoClient,
    ReadOnlyDefectDojoTracker,
)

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


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for name in (
        "DEFECTDOJO_URL",
        "DEFECTDOJO_API_KEY",
        "DEFECTDOJO_READ_API_KEY",
        "SARIF_EXCLUDED_TOOLS",
        "MCP_EXCLUDED_TOOLS",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(name="env")
def env_fixture(tmp_path, monkeypatch):
    """Config, report/repos directories and fake scanners in tmp_path."""
    config_path = tmp_path / "repositories.yaml"
    config_path.write_text(CONFIG, encoding="utf-8")
    config = ConfigManager(config_path)
    monkeypatch.setattr(scan, "REPORTS_DIR", tmp_path / "reports")
    monkeypatch.setattr(scan, "REPOS_DIR", tmp_path / "repos")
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


def checkout(tmp_path) -> Path:
    path = tmp_path / "checkout"
    path.mkdir(exist_ok=True)
    return path


# ==========================================================================
# Behaviour without the new options stays the same
# ==========================================================================


def test_default_run_syncs_and_gates_as_before(env, monkeypatch):
    use_tracker(monkeypatch, env.calls)

    results = scan.scan_project(env.repo, skip_clone=True, config=env.config)

    assert [c[:2] for c in env.calls if c[0] == "scan"] == [
        ("scan", "trivy"),
        ("scan", "gitleaks"),
    ]
    assert [c for c in env.calls if c[0] == "sync"] == [
        ("sync", 4, ["gitleaks", "trivy"])
    ]
    assert results["import"] is True
    assert gate_of(results)["active"] == {
        "critical": 1,
        "high": 2,
        "medium": 1,
        "low": 0,
    }
    assert not gate_of(results)["passed"]
    assert scan._exit_code([results], fail_on_gate=False) == 0
    assert scan._exit_code([results], fail_on_gate=True) == 2


def test_ci_main_makes_the_same_calls_and_numbers_as_the_default_run(env, monkeypatch):
    use_tracker(monkeypatch, env.calls)
    default = scan.scan_project(env.repo, skip_clone=True, config=env.config)
    default_calls = list(env.calls)
    env.calls.clear()

    ci = scan.scan_ci(env.repo, env.config, scan.CI_MAIN, checkout(env.tmp), STRICT)

    assert [c[:2] for c in env.calls] == [c[:2] for c in default_calls]
    assert gate_of(ci)["active"] == gate_of(default)["active"]
    assert ci["import_stats"] == default["import_stats"]


def test_options_are_off_by_default():
    args = scan._build_parser().parse_args(["--project", "demo"])
    assert not args.ci and not args.ci_pr and args.source is None
    assert args.max_critical is None and args.quality_gate is None


# ==========================================================================
# --ci (main branch)
# ==========================================================================


def test_ci_main_scans_the_checkout_syncs_and_writes_sarif(env, monkeypatch):
    use_tracker(monkeypatch, env.calls)
    source = checkout(env.tmp)

    results = scan.scan_ci(env.repo, env.config, scan.CI_MAIN, source, RELAXED)

    # the scanners saw the checkout under repos/<name> (a link, no clone)
    assert env.calls[0] == ("scan", "trivy", True)
    assert (scan.REPOS_DIR / "demo").resolve() == source.resolve()
    assert any(c[0] == "sync" for c in env.calls)
    sarif = json.loads(Path(results["sarif"]).read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert sum(len(run["results"]) for run in sarif["runs"]) == 4
    assert gate_of(results)["passed"]
    assert scan._ci_exit_code(results) == 0


def test_ci_main_gate_does_not_depend_on_the_sync(env, monkeypatch):
    use_tracker(monkeypatch, env.calls, fail=True)

    results = scan.scan_ci(
        env.repo, env.config, scan.CI_MAIN, checkout(env.tmp), STRICT
    )

    assert results["import"] is False  # the sync failed ...
    assert gate_of(results)["active"]["critical"] == 1  # ... the gate ran
    assert Path(results["sarif"]).is_file()
    assert scan._ci_exit_code(results) == 1


def test_ci_main_accepted_risks_of_the_primary_tracker_are_not_counted(
    env, monkeypatch
):
    use_tracker(monkeypatch, env.calls)
    scan.scan_ci(env.repo, env.config, scan.CI_MAIN, checkout(env.tmp), STRICT)
    findings, _, _ = parse_reports(scan.REPORTS_DIR / "demo")
    critical = next(f for f in findings if f["severity"].lower() == "critical")
    env.calls.clear()
    use_tracker(monkeypatch, env.calls, accepted=[critical["_dedup_key"]])

    results = scan.scan_ci(
        env.repo, env.config, scan.CI_MAIN, checkout(env.tmp), STRICT
    )

    assert gate_of(results)["active"]["critical"] == 0
    assert gate_of(results)["passed"]


# ==========================================================================
# --ci-pr (pull request)
# ==========================================================================


def test_pr_run_never_touches_a_tracker_and_ends_green(env, monkeypatch):
    forbid_tracker_writes(monkeypatch)

    results = scan.scan_ci(env.repo, env.config, scan.CI_PR, checkout(env.tmp), RELAXED)

    assert gate_of(results)["passed"]
    assert not results["trackers"]
    assert Path(results["sarif"]).is_file()
    assert scan._ci_exit_code(results) == 0


def test_pr_run_with_red_gate_exits_2(env, monkeypatch):
    forbid_tracker_writes(monkeypatch)

    results = scan.scan_ci(env.repo, env.config, scan.CI_PR, checkout(env.tmp), STRICT)

    assert not gate_of(results)["passed"]
    assert scan._ci_exit_code(results) == 2


def test_pr_run_ignores_the_write_key_with_a_warning(env, monkeypatch, caplog):
    forbid_tracker_writes(monkeypatch)
    monkeypatch.setenv("DEFECTDOJO_API_KEY", "write-key-for-test")

    with caplog.at_level(logging.WARNING):
        scan.scan_ci(env.repo, env.config, scan.CI_PR, checkout(env.tmp), RELAXED)

    assert "DEFECTDOJO_API_KEY is ignored" in caplog.text
    assert "DEFECTDOJO_API_KEY" not in scan.os.environ


class FakeDojo:
    """Read-only slice of the DefectDojo API; records every request."""

    def __init__(self, accepted_key):
        self.requests: list[tuple[str, str]] = []
        self.accepted_key = accepted_key

    def request(self, method, url, **_kwargs):
        self.requests.append((method, url))
        if "/findings/" in url:
            results = [
                {
                    "id": 7,
                    "title": "[Trivy] CVE-2030-0001: lib1",
                    "severity": "Critical",
                    "active": False,
                    "risk_accepted": True,
                    "unique_id_from_tool": self.accepted_key,
                }
            ]
        else:
            results = [{"id": 1}]
        body = json.dumps({"results": results, "next": None})
        return type(
            "Resp",
            (),
            {
                "status_code": 200,
                "text": body,
                "content": body.encode(),
                "json": lambda _self: json.loads(body),
            },
        )()


def test_pr_gate_respects_accepted_risks_read_with_the_reader_key(env, monkeypatch):
    scan.scan_ci(env.repo, env.config, scan.CI_PR, checkout(env.tmp), RELAXED)
    findings, _, _ = parse_reports(scan.REPORTS_DIR / "demo")
    critical = next(f for f in findings if f["severity"].lower() == "critical")
    dojo = FakeDojo(critical["_dedup_key"])
    monkeypatch.setattr(
        requests.Session,
        "request",
        lambda _session, method, url, **kwargs: dojo.request(method, url, **kwargs),
    )
    monkeypatch.setenv("DEFECTDOJO_URL", "https://dojo.example.invalid")
    monkeypatch.setenv("DEFECTDOJO_READ_API_KEY", "reader-key-for-test")
    monkeypatch.setenv("DEFECTDOJO_API_KEY", "write-key-for-test")

    accepted = read_accepted_keys(env.repo, env.config, scan.REPORTS_DIR / "demo")

    assert accepted == {critical["_dedup_key"]}
    assert dojo.requests and {method for method, _ in dojo.requests} == {"GET"}


def test_pr_run_without_a_readable_store_counts_everything(env, monkeypatch, caplog):
    forbid_tracker_writes(monkeypatch)

    with caplog.at_level(logging.WARNING):
        results = scan.scan_ci(
            env.repo,
            env.config,
            scan.CI_PR,
            checkout(env.tmp),
            STRICT,
        )

    assert "DEFECTDOJO_READ_API_KEY not set" in caplog.text
    assert gate_of(results)["active"]["critical"] == 1


def test_read_only_client_and_tracker_refuse_writes(monkeypatch):
    monkeypatch.setenv("DEFECTDOJO_URL", "https://dojo.example.invalid")
    monkeypatch.setenv("DEFECTDOJO_READ_API_KEY", "reader-key-for-test")
    client = ReadOnlyDefectDojoClient("https://dojo.example.invalid", "k")
    for method in ("POST", "PATCH", "PUT", "DELETE"):
        with pytest.raises(TrackerError):
            client.request(method, "/findings/1/")

    tracker = ReadOnlyDefectDojoTracker("demo", DefectDojoSettings())
    with pytest.raises(TrackerError):
        tracker.sync([], set())


# ==========================================================================
# Exit codes
# ==========================================================================


def test_failed_scanner_exits_1_even_if_the_gate_is_green(env, monkeypatch):
    forbid_tracker_writes(monkeypatch)
    monkeypatch.setitem(scan.SCANNER_MAP, "gitleaks", env.fake_scanner("g", ok=False))

    results = scan.scan_ci(env.repo, env.config, scan.CI_PR, checkout(env.tmp), RELAXED)

    assert gate_of(results)["passed"]
    assert scan._ci_exit_code(results) == 1


def test_parse_error_exits_1(env, monkeypatch):
    forbid_tracker_writes(monkeypatch)

    def broken(*_args):
        raise ValueError("unreadable report")

    monkeypatch.setattr(scan, "gate_severity_counts", broken)

    results = scan.scan_ci(env.repo, env.config, scan.CI_PR, checkout(env.tmp), RELAXED)

    assert results["import"] is False
    assert scan._ci_exit_code(results) == 1


def test_existing_directory_is_not_replaced_by_the_source_link(env):
    (scan.REPOS_DIR / "demo").mkdir(parents=True)

    results = scan.scan_ci(env.repo, env.config, scan.CI_PR, checkout(env.tmp), RELAXED)

    assert results["scans"] == {"source": False}
    assert scan._ci_exit_code(results) == 1
    assert (scan.REPOS_DIR / "demo").is_dir()


def test_fixture_repo_serves_as_source(env, monkeypatch, fixture_repo):
    forbid_tracker_writes(monkeypatch)

    scan.scan_ci(env.repo, env.config, scan.CI_PR, fixture_repo.path, RELAXED)

    linked = scan.REPOS_DIR / "demo"
    assert (linked / ".git").exists()
    assert (linked / "app").is_dir()


# ==========================================================================
# Project file and command line
# ==========================================================================


def write_project_file(source: Path, text: str) -> None:
    (source / ".codeanalytics.yml").write_text(text, encoding="utf-8")


def test_project_file_gives_name_and_profile_and_warns_about_gate_keys(tmp_path):
    write_project_file(
        tmp_path,
        "project: shop\nbuild_profile: python\nquality_gate: lenient\nhigh_max: 99\n"
        "colour: red\n",
    )

    loaded = load_project_file(tmp_path)

    assert (loaded.project, loaded.build_profile) == ("shop", "python")
    text = " ".join(loaded.warnings)
    assert "'quality_gate' ignored" in text and "'high_max' ignored" in text
    assert "unknown key 'colour'" in text


@pytest.mark.parametrize("content", ["- a\n- b\n", ": : :\n[", "project: [x]\n"])
def test_broken_project_file_is_ignored_with_a_warning(tmp_path, content):
    write_project_file(tmp_path, content)
    loaded = load_project_file(tmp_path)
    assert loaded.project == "" and loaded.warnings


def test_missing_project_file_is_fine(tmp_path):
    assert not load_project_file(tmp_path).warnings


@pytest.mark.parametrize("name", ["", "..", "a/b", "../x", ".hidden", "a b", "x" * 80])
def test_invalid_project_names_are_rejected(name):
    assert not valid_project_name(name)


def ci_args(source, *extra) -> argparse.Namespace:
    return scan._build_parser().parse_args(["--ci-pr", "--source", str(source), *extra])


def test_gate_in_the_project_file_does_not_change_the_gate(env, monkeypatch):
    forbid_tracker_writes(monkeypatch)
    source = checkout(env.tmp)
    write_project_file(
        source, "project: shop\nquality_gate: lenient\ncritical_max: 99\n"
    )

    code = scan._scan_ci_project(env.config, ci_args(source))

    assert code == 2  # the central default gate (critical 0) applies
    assert (scan.REPORTS_DIR / "shop" / scan.SARIF_FILE).is_file()


def test_command_line_limits_override_the_gate(env, monkeypatch):
    forbid_tracker_writes(monkeypatch)
    source = checkout(env.tmp)

    assert scan._scan_ci_project(env.config, ci_args(source, "-p", "demo")) == 2
    assert (
        scan._scan_ci_project(
            env.config, ci_args(source, "-p", "demo", "--max-critical", "1")
        )
        == 0
    )
    named = ci_args(source, "-p", "demo", "--quality-gate", "lenient")
    assert scan._scan_ci_project(env.config, named) == 0


def test_ci_gate_names_cli_overrides(env):
    args = ci_args(env.tmp, "--max-high", "3")
    gate = scan._ci_gate(env.config, RepositoryConfig(key="x", name="x"), args)
    assert (gate.name, gate.high_max, gate.critical_max) == ("default+cli", 3, 0)


@pytest.mark.parametrize(
    "extra",
    [[], ["--source", "/does/not/exist"], ["--all"], ["-p", "../evil"]],
)
def test_ci_misuse_exits_1(env, extra):
    args = scan._build_parser().parse_args(["--ci", *extra])
    assert scan._scan_ci_project(env.config, args) == 1


def test_ci_and_ci_pr_exclude_each_other():
    with pytest.raises(SystemExit):
        scan._build_parser().parse_args(["--ci", "--ci-pr", "-p", "demo"])


def test_ci_only_options_are_rejected_without_a_ci_mode(monkeypatch, capsys):
    monkeypatch.setattr(scan.sys, "argv", ["scan.py", "-p", "demo", "--max-high", "1"])
    with pytest.raises(SystemExit) as exit_info:
        scan.main()
    assert exit_info.value.code == 2
    assert "--max-high need --ci or --ci-pr" in capsys.readouterr().err


def test_a_selection_is_still_required(monkeypatch, capsys):
    monkeypatch.setattr(scan.sys, "argv", ["scan.py"])
    with pytest.raises(SystemExit) as exit_info:
        scan.main()
    assert exit_info.value.code == 2
    assert "is required" in capsys.readouterr().err
