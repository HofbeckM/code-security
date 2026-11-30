"""CI runs do not hide a smaller scan: requested scanners and missing lock files."""

# The tests reach into module internals and replace module attributes.
# pylint: disable=protected-access,redefined-outer-name

import json
import logging

import pytest

from scripts import dependency_coverage, scan
from tests.ci_modes_support import RELAXED, build_env, checkout, forbid_tracker_writes
from tests.scan_support import clear_tracker_environment


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    clear_tracker_environment(monkeypatch)


@pytest.fixture(name="env")
def env_fixture(tmp_path, monkeypatch):
    env = build_env(tmp_path, monkeypatch)
    forbid_tracker_writes(monkeypatch)
    return env


# --- a requested scanner that is not enabled -------------------------------


@pytest.mark.parametrize("mode", [scan.CI_PR, scan.CI_MAIN])
def test_a_requested_but_not_enabled_scanner_exits_1(env, monkeypatch, mode, caplog):
    monkeypatch.setitem(scan.SCANNER_MAP, "osv", env.fake_scanner("osv"))
    if mode == scan.CI_MAIN:
        monkeypatch.setattr(scan, "sync_trackers", lambda *a, **k: {"trackers": {}})
        monkeypatch.setattr(scan, "_ci_accepted_keys", lambda *a, **k: (set(), None))
    caplog.set_level(logging.ERROR)

    results = scan.scan_ci(
        env.repo,
        env.config,
        mode,
        checkout(env.tmp),
        RELAXED,
        scanners=["trivy", "osv"],  # osv is not in global.scanners
    )

    assert results["scans"]["trivy"] is True
    assert results["scans"]["osv"] is False
    assert "osv was requested but is not enabled" in caplog.text
    assert scan._ci_exit_code(results) == 1


def test_the_default_selection_is_not_an_error(env):
    results = scan.scan_ci(env.repo, env.config, scan.CI_PR, checkout(env.tmp), RELAXED)

    assert False not in results["scans"].values()
    assert scan._ci_exit_code(results) == 0


def test_a_request_for_an_enabled_scanner_is_unchanged(env):
    results = scan.scan_ci(
        env.repo, env.config, scan.CI_PR, checkout(env.tmp), RELAXED, scanners=["trivy"]
    )

    assert results["scans"] == {"trivy": True}


# --- manifests without lock or restore artifacts ---------------------------


def write(root, name, text="{}"):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def single_gap(root) -> str:
    gaps = dependency_coverage.find_gaps(root)
    assert len(gaps) == 1
    return gaps[0]


def test_a_project_file_without_restore_artifacts_is_reported(tmp_path):
    write(tmp_path, "src/App/App.csproj", "<Project/>")

    gap = single_gap(tmp_path)

    assert gap.startswith("dotnet: 1 manifest(s) without")
    assert "src/App/App.csproj" in gap
    assert "restore" in gap


def test_restore_artifacts_or_a_lock_file_resolve_a_project(tmp_path):
    write(tmp_path, "a/A.csproj", "<Project/>")
    write(tmp_path, "a/obj/project.assets.json")
    write(tmp_path, "b/B.fsproj", "<Project/>")
    write(tmp_path, "b/packages.lock.json")

    assert not dependency_coverage.find_gaps(tmp_path)


def test_a_package_file_needs_a_lock_file_here_or_in_a_parent_folder(tmp_path):
    deps = json.dumps({"dependencies": {"libfoo": "^1.0.0"}})
    write(tmp_path, "web/package.json", deps)
    write(tmp_path, "mono/package.json", deps)
    write(tmp_path, "mono/lock-holder/pnpm-lock.yaml", "")  # a sibling folder
    write(tmp_path, "ws/package-lock.json")
    write(tmp_path, "ws/packages/inner/package.json", deps)

    gap = single_gap(tmp_path)

    assert gap.startswith("npm: 2 manifest(s)")
    assert "web/package.json" in gap and "mono/package.json" in gap
    assert "ws/" not in gap


def test_manifests_without_dependencies_and_vendored_folders_are_ignored(tmp_path):
    write(tmp_path, "tool/package.json", json.dumps({"name": "x", "scripts": {}}))
    write(
        tmp_path,
        "node_modules/dep/package.json",
        json.dumps({"dependencies": {"y": "1"}}),
    )

    assert not dependency_coverage.find_gaps(tmp_path)


def test_long_lists_are_shortened(tmp_path):
    for index in range(8):
        write(tmp_path, f"p{index}/P{index}.csproj", "<Project/>")

    gap = single_gap(tmp_path)

    assert gap.startswith("dotnet: 8 manifest(s)")
    assert "+3 more" in gap


def test_the_run_warns_in_the_log_and_the_summary(env, caplog, capsys):
    source = checkout(env.tmp)
    write(source, "svc/Svc.csproj", "<Project/>")
    caplog.set_level(logging.WARNING)

    results = scan.scan_ci(env.repo, env.config, scan.CI_PR, source, RELAXED)
    scan._print_summary([results])

    assert "Dependency coverage - dotnet" in caplog.text
    assert "WARNING: dotnet:" in capsys.readouterr().out
    assert scan._ci_exit_code(results) == 0  # a warning, not a failure


def test_a_clean_run_has_no_warning(env, capsys):
    results = scan.scan_ci(env.repo, env.config, scan.CI_PR, checkout(env.tmp), RELAXED)
    scan._print_summary([results])

    assert not results["warnings"]
    assert "WARNING" not in capsys.readouterr().out


def test_scanner_options_given_twice_add_up():
    args = scan._build_parser().parse_args(
        ["--ci-pr", "-s", "trivy", "-s", "osv", "gitleaks"]
    )

    assert args.scanner == ["trivy", "osv", "gitleaks"]


def test_the_database_hint_names_only_scanners_that_use_databases(caplog):
    with caplog.at_level("ERROR"):
        scan._explain_frozen_failures({"trivy": False, "zap": False, "osv": True})

    assert "frozen databases (trivy)" in caplog.text
    assert "Failed (zap)" in caplog.text
    assert "missing local database" in caplog.text
