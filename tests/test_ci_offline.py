"""Pull request runs never reach the network: command lines of both executors.

The real scanner runners run behind a recording executor (recorded ``docker``
calls, stub programs on PATH for the native executor), so the assertions look
at the command lines that would be issued.
"""

# The tests reach into module internals and replace module attributes.
# pylint: disable=protected-access,redefined-outer-name

import shutil
import subprocess

import pytest

from scripts import scan, scanners
from scripts.baseline_gate import BaselineRequest
from scripts.executors.base import DC_ONLINE_ANALYZER_ARGS
from tests.ci_modes_support import RELAXED, build_env, checkout, forbid_tracker_writes
from tests.executor_recording import install_docker_fake, install_native_stubs
from tests.scan_support import clear_tracker_environment

SCANNERS = ["trivy", "osv", "dependency_check"]


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    clear_tracker_environment(monkeypatch)
    for name in ("TRIVY_IMAGE_SCAN", "DC_EXTRA_ARGS", "DC_NO_UPDATE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("NVD_API_KEY", "synthetic-nvd-key")


@pytest.fixture(name="env")
def env_fixture(tmp_path, monkeypatch):
    env = build_env(tmp_path, monkeypatch)
    forbid_tracker_writes(monkeypatch)
    monkeypatch.setattr(scanners, "REPOS_DIR", scan.REPOS_DIR)
    monkeypatch.setattr(scanners, "REPORTS_DIR", scan.REPORTS_DIR)
    monkeypatch.setattr(
        scan,
        "SCANNER_MAP",
        {
            "trivy": scanners.run_trivy,
            "osv": scanners.run_osv,
            "dependency_check": scanners.run_dependency_check,
        },
    )
    env.config.global_config.scanners = list(SCANNERS)
    return env


def use_executor(env, monkeypatch, name):
    """Selects the executor; returns a function giving the recorded command lines."""
    monkeypatch.setenv("SCAN_EXECUTOR", name)
    if name == "docker":
        real_run = subprocess.run
        calls = install_docker_fake(monkeypatch, scan.REPORTS_DIR / "demo")
        fake_run = subprocess.run

        def run(cmd, **kwargs):  # git stays real: the baseline needs a history
            target = real_run if cmd[0] == "git" else fake_run
            return target(cmd, check=kwargs.pop("check", False), **kwargs)

        monkeypatch.setattr(subprocess, "run", run)
        return lambda: [argv for argv, _timeout in calls if "exec" in argv]
    git = shutil.which("git")  # before PATH only holds the stubs
    bin_dir, log = install_native_stubs(env.tmp, monkeypatch)
    (bin_dir / "git").symlink_to(git)
    return lambda: [
        line.split() for line in log.read_text(encoding="utf-8").splitlines()
    ]


def run_pr(env, mode=scan.CI_PR, source=None, **options):
    return scan.scan_ci(
        env.repo,
        env.config,
        mode,
        source or checkout(env.tmp),
        RELAXED,
        scanners=SCANNERS,
        **options,
    )


def joined(commands, marker):
    """The command lines (as text) that run the scanner named by ``marker``."""
    return [" ".join(argv) for argv in commands if marker in " ".join(argv)]


def assert_frozen(commands, executor):
    (trivy,) = joined(commands, " fs ")
    assert "--skip-db-update" in trivy
    assert "--offline-scan" in trivy
    (osv,) = joined(commands, "osv-scanner")
    assert "--offline-vulnerabilities" in osv
    assert " --offline " in osv  # no transitive resolution through a remote service
    assert "--download-offline-databases" not in osv
    (dependency_check,) = joined(commands, "dependency-check") or joined(
        commands, "run-scan.sh"
    )
    if executor == "docker":
        assert "DC_NO_UPDATE=true" in dependency_check
        assert "DC_OFFLINE=true" in dependency_check
    else:
        assert dependency_check.count("--noupdate") == 1
        for flag in DC_ONLINE_ANALYZER_ARGS:
            assert flag in dependency_check


@pytest.mark.parametrize("executor", ["docker", "native"])
def test_a_pull_request_run_without_a_baseline_uses_frozen_databases(
    env, monkeypatch, executor
):
    commands = use_executor(env, monkeypatch, executor)

    results = run_pr(env)

    assert results["scans"] == dict.fromkeys(SCANNERS, True)
    assert_frozen(commands(), executor)


@pytest.mark.parametrize("executor", ["docker", "native"])
def test_a_pull_request_run_with_a_baseline_uses_frozen_databases_on_both_sides(
    env, monkeypatch, executor, fixture_repo
):
    commands = use_executor(env, monkeypatch, executor)
    fixture_repo.checkout("new_vuln_dep")

    results = run_pr(env, source=fixture_repo.path, baseline=BaselineRequest("main"))

    assert results["scans"].get("baseline") is None
    recorded = commands()
    assert len(joined(recorded, "osv-scanner")) == 2  # head and base
    for osv in joined(recorded, "osv-scanner"):
        assert "--offline-vulnerabilities" in osv
        assert "--download-offline-databases" not in osv
    assert len(joined(recorded, " fs ")) == 2
    assert all("--skip-db-update" in line for line in joined(recorded, " fs "))


@pytest.mark.parametrize("executor", ["docker", "native"])
def test_a_main_run_keeps_the_database_cache_fresh(env, monkeypatch, executor):
    commands = use_executor(env, monkeypatch, executor)

    run_pr(env, mode=scan.CI_MAIN)

    recorded = commands()
    (osv,) = joined(recorded, "osv-scanner")
    assert "--offline-vulnerabilities --download-offline-databases" in osv
    assert not joined(recorded, "--skip-db-update")
    assert not joined(recorded, "DC_NO_UPDATE")


def test_a_missing_database_fails_the_scan_closed_with_a_message(
    env, monkeypatch, caplog
):
    use_executor(env, monkeypatch, "native")
    # OSV prints an empty result next to its error when the database is missing
    monkeypatch.setenv("STUB_OSV_EXIT", "127")

    results = run_pr(env)

    assert results["scans"]["osv"] is False
    assert results["scans"]["trivy"] is True
    assert scan._ci_exit_code(results) == 1
    assert "OSV-Scanner failed" in caplog.text
    assert "never download" in caplog.text


@pytest.mark.parametrize("status", [0, 1])
def test_osv_exits_for_clean_and_findings_are_results(env, monkeypatch, status):
    use_executor(env, monkeypatch, "native")
    monkeypatch.setenv("STUB_OSV_EXIT", str(status))

    assert run_pr(env)["scans"]["osv"] is True


# --- image scans -----------------------------------------------------------


def with_image_reference(env):
    source = checkout(env.tmp)
    (source / "Dockerfile").write_text("FROM alpine:3.20\n", encoding="utf-8")
    return source


def image_calls(commands):
    return joined(commands, " image ")


def test_pull_requests_do_not_scan_images_by_default(env, monkeypatch):
    commands = use_executor(env, monkeypatch, "docker")

    run_pr(env, source=with_image_reference(env))

    assert not image_calls(commands())


def test_pull_requests_scan_images_on_request(env, monkeypatch):
    commands = use_executor(env, monkeypatch, "docker")

    run_pr(env, source=with_image_reference(env), image_scans=True)

    assert len(image_calls(commands())) == 1


def test_the_main_run_still_scans_images_by_default(env, monkeypatch):
    commands = use_executor(env, monkeypatch, "docker")

    run_pr(env, mode=scan.CI_MAIN, source=with_image_reference(env))

    assert len(image_calls(commands())) == 1


def test_the_environment_switch_still_turns_the_main_run_images_off(env, monkeypatch):
    commands = use_executor(env, monkeypatch, "docker")
    monkeypatch.setenv("TRIVY_IMAGE_SCAN", "false")

    run_pr(env, mode=scan.CI_MAIN, source=with_image_reference(env))

    assert not image_calls(commands())


def test_the_image_option_is_only_known_to_the_ci_modes(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["scan.py", "--project", "demo", "--image-scans"])

    with pytest.raises(SystemExit):
        scan.main()

    assert "--image-scans" in capsys.readouterr().err
