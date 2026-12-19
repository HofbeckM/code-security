"""Tests for the pipeline modes --ci and --ci-pr: scanners without a target,
pull request projects, scanner configuration, and the staged workspace.
"""

# The tests reach into module internals and replace module attributes.
# pylint: disable=protected-access,redefined-outer-name

import logging
from pathlib import Path

import pytest

from scripts import ci_workspace, scan
from scripts.config_manager import (
    RepositoryConfig,
)
from tests.ci_modes_support import (
    RELAXED,
    build_env,
    checkout,
    ci_args,
    forbid_tracker_writes,
    sync_calls,
    use_tracker,
    watch_checkout,
)
from tests.scan_support import clear_tracker_environment


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    clear_tracker_environment(monkeypatch)


@pytest.fixture(name="env")
def env_fixture(tmp_path, monkeypatch):
    return build_env(tmp_path, monkeypatch)


# --- Nothing to scan is not a failure ---

OSV_NO_PACKAGES = """#!/bin/sh
exit 128
"""


def stub_program(directory: Path, name: str, body: str) -> None:
    path = directory / name
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)


def test_scanners_without_a_target_are_skipped_not_failed(env, monkeypatch, tmp_path):
    from scripts import scanners  # pylint: disable=import-outside-toplevel

    forbid_tracker_writes(monkeypatch)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    stub_program(bin_dir, "osv-scanner", OSV_NO_PACKAGES)
    monkeypatch.setenv("PATH", str(bin_dir))
    monkeypatch.setenv("SCAN_EXECUTOR", "native")
    monkeypatch.setattr(scanners, "REPOS_DIR", scan.REPOS_DIR)
    monkeypatch.setattr(
        scan,
        "SCANNER_MAP",
        {
            "trivy": env.fake_scanner("trivy"),
            "zap": scanners.run_zap,  # no deployments configured
            "osv": scanners.run_osv,  # exit 128, empty stdout
            "unused_deps": scanners.run_unused_deps,  # skipped when native
        },
    )

    results = _scan_with(env, scan.CI_PR, ["trivy", "zap", "osv", "unused_deps"])

    assert results["scans"] == {
        "trivy": True,
        "zap": None,
        "osv": None,
        "unused_deps": None,
    }
    assert scan._ci_exit_code(results) == 0


def _scan_with(env, mode, names):
    env.config.global_config.scanners = list(names)
    return scan.scan_ci(
        env.repo, env.config, mode, checkout(env.tmp), RELAXED, scanners=names
    )


def test_a_real_failure_still_exits_1_next_to_skipped_scanners(env, monkeypatch):
    forbid_tracker_writes(monkeypatch)
    monkeypatch.setitem(scan.SCANNER_MAP, "zap", env.fake_scanner("z", ok=False))

    results = _scan_with(env, scan.CI_PR, ["trivy", "zap"])

    assert results["scans"]["zap"] is False
    assert scan._ci_exit_code(results) == 1


# --- SonarQube key of pull requests ---


def test_pull_request_uploads_to_its_own_sonarqube_project(env, monkeypatch):
    forbid_tracker_writes(monkeypatch)
    keys: list = []
    monkeypatch.setattr(
        scan, "run_sonarqube_scan", lambda repo, suffix="": keys.append(suffix) or True
    )
    monkeypatch.setattr(
        scan,
        "export_sonarqube_issues",
        lambda repo, _rd, suffix="": keys.append(suffix),
    )
    # pull requests export only the analysis of their own run
    monkeypatch.setattr(
        scan,
        "export_own_sonarqube_issues",
        lambda repo, _rd, suffix: keys.append(suffix) or True,
    )
    scan.scan_ci(env.repo, env.config, scan.CI_PR, checkout(env.tmp), RELAXED)
    env.config.global_config.scanners = ["trivy", "sonarqube"]
    keys.clear()
    scan.scan_ci(env.repo, env.config, scan.CI_PR, checkout(env.tmp), RELAXED)
    assert keys == ["-pr-head", "-pr-head"]

    keys.clear()
    use_tracker(monkeypatch, env.calls)
    scan.scan_ci(env.repo, env.config, scan.CI_MAIN, checkout(env.tmp), RELAXED)
    assert keys == ["", ""]


def test_sonarqube_project_key_has_a_suffix_for_pull_requests():
    from scripts import scanners  # pylint: disable=import-outside-toplevel

    repo = RepositoryConfig(key="x", name="My-App")
    assert scanners.sonar_project_key(repo) == "my-app"
    assert scanners.sonar_project_key(repo, "-pr-head") == "my-app-pr-head"


# --- Configuration files of the scanned repository ---


def checkout_with_configs(tmp_path) -> Path:
    source = checkout(tmp_path)
    (source / "app.py").write_text("print('x')\n", encoding="utf-8")
    (source / ".gitleaksignore").write_text("fingerprint\n", encoding="utf-8")
    (source / ".trivyignore").write_text("CVE-2030-0001\n", encoding="utf-8")
    sub = source / "svc"
    sub.mkdir(exist_ok=True)
    (sub / "osv-scanner.toml").write_text("[[IgnoredVulns]]\n", encoding="utf-8")
    (sub / "main.py").write_text("print('y')\n", encoding="utf-8")
    return source


def test_pull_request_scans_a_copy_without_scanner_configuration(
    env, monkeypatch, caplog
):
    forbid_tracker_writes(monkeypatch)
    source = checkout_with_configs(env.tmp)
    seen = watch_checkout(monkeypatch)

    with caplog.at_level(logging.WARNING):
        scan.scan_ci(env.repo, env.config, scan.CI_PR, source, RELAXED)

    assert not seen["is_link"]
    assert {"app.py", "svc/main.py"} <= seen["files"]
    for ignored in (".gitleaksignore", ".trivyignore", "svc/osv-scanner.toml"):
        assert ignored not in seen["files"]
        assert ignored in caplog.text
    assert (source / ".gitleaksignore").exists()  # the checkout is untouched


def test_main_run_keeps_the_scanner_configuration(env, monkeypatch):
    use_tracker(monkeypatch, env.calls)
    monkeypatch.setenv("SCAN_EXECUTOR", "native")
    source = checkout_with_configs(env.tmp)
    seen = watch_checkout(monkeypatch)

    scan.scan_ci(env.repo, env.config, scan.CI_MAIN, source, RELAXED)

    assert ".gitleaksignore" in seen["files"]


# --- --source with the Docker executor ---


def test_docker_executor_gets_a_copy_of_the_checkout(env, monkeypatch):
    use_tracker(monkeypatch, env.calls)
    monkeypatch.delenv("SCAN_EXECUTOR", raising=False)
    source = checkout_with_configs(env.tmp)
    seen = watch_checkout(monkeypatch)

    scan.scan_ci(env.repo, env.config, scan.CI_MAIN, source, RELAXED)

    assert not seen["is_link"]
    assert "app.py" in seen["files"]
    assert ".gitleaksignore" in seen["files"]  # main keeps the configuration


def test_a_copy_of_an_earlier_run_is_replaced_but_other_directories_are_not(
    env, monkeypatch
):
    forbid_tracker_writes(monkeypatch)
    source = checkout_with_configs(env.tmp)
    ci_workspace.stage_source(scan.REPOS_DIR, "demo", source, sanitize=True)
    (source / "second.py").write_text("print('z')\n", encoding="utf-8")
    seen = watch_checkout(monkeypatch)

    scan.scan_ci(env.repo, env.config, scan.CI_PR, source, RELAXED)

    assert "second.py" in seen["files"]


# --- Unknown gate ---


@pytest.mark.parametrize("sanitize", [False, True])
def test_self_scan_does_not_copy_the_staging_directory_into_itself(tmp_path, sanitize):
    source = tmp_path / "checkout"
    source.mkdir()
    (source / "app.py").write_text("print('self-scan')\n", encoding="utf-8")
    (source / ".trivyignore").write_text("example\n", encoding="utf-8")
    repos = source / "repos"
    (repos / "other-project").mkdir(parents=True)
    (repos / "other-project" / "foreign.py").write_text("foreign\n", encoding="utf-8")

    assert ci_workspace.stage_source(repos, "self", source, sanitize=sanitize)
    target = repos / "self"
    assert (target / "app.py").read_text(encoding="utf-8") == "print('self-scan')\n"
    assert not (target / "repos").exists()
    assert (target / ".trivyignore").exists() is not sanitize
    ci_workspace.unstage(repos, "self")
    assert (repos / "other-project" / "foreign.py").exists()


@pytest.mark.parametrize("nested", [False, True])
def test_staging_refuses_to_delete_its_own_source(tmp_path, nested):
    repos = tmp_path / "repos"
    target = repos / "self"
    source = target / "nested" if nested else target
    source.mkdir(parents=True)
    (source / "app.py").write_text("keep me\n", encoding="utf-8")
    (repos / f"{ci_workspace.STAGED_MARKER_PREFIX}self").touch()

    assert not ci_workspace.stage_source(repos, "self", source, sanitize=False)
    assert (source / "app.py").read_text(encoding="utf-8") == "keep me\n"


def test_unknown_quality_gate_name_exits_1(env, monkeypatch):
    forbid_tracker_writes(monkeypatch)
    args = ci_args(checkout(env.tmp), "-p", "demo", "--quality-gate", "lenent")

    assert scan._scan_ci_project(env.config, args) == 1
    assert not env.calls


# --- Missing program closes nothing ---


def test_missing_native_program_is_not_complete_at_sync_level(
    env, monkeypatch, tmp_path
):
    from scripts import scanners  # pylint: disable=import-outside-toplevel

    use_tracker(monkeypatch, env.calls)
    empty = tmp_path / "empty-bin"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))
    monkeypatch.setenv("SCAN_EXECUTOR", "native")
    monkeypatch.setitem(scan.SCANNER_MAP, "gitleaks", scanners.run_gitleaks)

    results = scan.scan_ci(
        env.repo, env.config, scan.CI_MAIN, checkout(env.tmp), RELAXED
    )

    assert sync_calls(env.calls) == [("sync", 4, ["trivy"])]
    assert results["scans"]["gitleaks"] is False
    assert scan._ci_exit_code(results) == 1


# --- The workspace of a run is removed afterwards ---


@pytest.mark.parametrize("mode", [scan.CI_PR, scan.CI_MAIN])
@pytest.mark.parametrize("executor", ["docker", "native"])
def test_the_staged_checkout_is_removed_but_the_reports_stay(
    env, monkeypatch, mode, executor
):
    use_tracker(monkeypatch, env.calls)
    monkeypatch.setenv("SCAN_EXECUTOR", executor)
    source = checkout_with_configs(env.tmp)
    seen = watch_checkout(monkeypatch)

    results = scan.scan_ci(env.repo, env.config, mode, source, RELAXED)

    assert seen["files"]  # the scanners had it while they ran
    assert not (scan.REPOS_DIR / "demo").exists()
    assert not list(scan.REPOS_DIR.glob(f"{ci_workspace.STAGED_MARKER_PREFIX}*"))
    assert Path(results["sarif"]).is_file()
    assert list((scan.REPORTS_DIR / "demo" / "trivy").glob("trivy-*.json"))
    assert source.joinpath("app.py").is_file()  # the checkout itself stays


def test_the_staged_checkout_is_removed_when_a_scanner_crashes(env, monkeypatch):
    forbid_tracker_writes(monkeypatch)
    source = checkout_with_configs(env.tmp)

    def crash(_repo, _report_dir):
        raise RuntimeError("scanner exploded")

    monkeypatch.setitem(scan.SCANNER_MAP, "gitleaks", crash)

    with pytest.raises(RuntimeError):
        scan.scan_ci(env.repo, env.config, scan.CI_PR, source, RELAXED)

    assert not (scan.REPOS_DIR / "demo").exists()
    assert source.joinpath("app.py").is_file()


def test_other_directories_are_not_removed_after_a_refused_run(env):
    (scan.REPOS_DIR / "demo").mkdir(parents=True)

    scan.scan_ci(env.repo, env.config, scan.CI_PR, checkout(env.tmp), RELAXED)

    assert (scan.REPOS_DIR / "demo").is_dir()
