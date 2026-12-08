"""Tests for the scanner executors (docker golden values, native stubs)."""

import json
from pathlib import Path

import pytest

from scripts import scanners
from scripts.executors import (
    DEFAULT_EXECUTOR,
    Executor,
    ExecutorUnsupportedError,
    get_executor,
)
from scripts.executors.docker import DockerExecutor
from scripts.executors.native import NativeExecutor
from tests.executor_recording import (
    REPO_NAME,
    install_docker_fake,
    install_native_stubs,
    make_repo,
    prepare_workspace,
    run_all_docker_runners,
)

GOLDEN = Path(__file__).parent / "golden" / "docker_argv.json"


# --------------------------------------------------------------------------
# Selection
# --------------------------------------------------------------------------


def test_default_executor_is_docker(monkeypatch):
    monkeypatch.delenv("SCAN_EXECUTOR", raising=False)
    assert DEFAULT_EXECUTOR == "docker"
    assert isinstance(get_executor(), DockerExecutor)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("docker", DockerExecutor),
        ("native", NativeExecutor),
        (" Native ", NativeExecutor),
    ],
)
def test_executor_selection(monkeypatch, value, expected):
    monkeypatch.setenv("SCAN_EXECUTOR", value)
    assert isinstance(get_executor(), expected)


def test_unknown_executor_is_rejected(monkeypatch):
    monkeypatch.setenv("SCAN_EXECUTOR", "podman")
    with pytest.raises(ValueError, match="podman"):
        get_executor()


# --------------------------------------------------------------------------
# Docker executor: identical command lines as before the refactoring
# --------------------------------------------------------------------------


def test_docker_executor_matches_golden_argv(tmp_path, monkeypatch):
    monkeypatch.delenv("SCAN_EXECUTOR", raising=False)
    recorded = run_all_docker_runners(tmp_path, monkeypatch)
    golden = json.loads(GOLDEN.read_text(encoding="utf-8"))
    assert recorded == golden


def test_golden_covers_all_container_runners():
    golden = json.loads(GOLDEN.read_text(encoding="utf-8"))
    assert set(golden) == {
        "trivy",
        "osv",
        "dependency_check",
        "gitleaks",
        "zap",
        "sonarqube",
    }
    assert sum(len(calls) for calls in golden.values()) == 13


# --------------------------------------------------------------------------
# Native executor with stub programs on a temporary PATH
# --------------------------------------------------------------------------


@pytest.fixture(name="native_env")
def native_env_fixture(tmp_path, monkeypatch):
    """Native executor, synthetic workspace, stub programs on PATH."""
    monkeypatch.setenv("SCAN_EXECUTOR", "native")
    report_dir = prepare_workspace(tmp_path / "ws", monkeypatch)
    monkeypatch.setenv("TRIVY_IMAGE_SCAN", "false")
    bin_dir, log = install_native_stubs(tmp_path, monkeypatch)
    return report_dir, bin_dir, log


def _logged(log: Path) -> list[str]:
    return log.read_text(encoding="utf-8").splitlines() if log.exists() else []


def test_native_trivy_writes_report_without_docker(native_env):
    report_dir, _bin, log = native_env
    report = scanners.run_trivy(make_repo(), report_dir)
    assert report == report_dir / "trivy" / "trivy-T0.json"
    assert report.exists()
    (line,) = _logged(log)
    assert " fs " in line
    assert str(scanners.REPOS_DIR / REPO_NAME) in line
    assert "docker" not in line


def test_native_osv_returns_stdout_only(native_env):
    report_dir, _bin, log = native_env
    report = scanners.run_osv(make_repo(), report_dir)
    assert report is not None
    assert json.loads(report.read_text(encoding="utf-8")) == {"results": []}
    assert "--no-ignore" in "\n".join(_logged(log))


def test_native_gitleaks_writes_report(native_env):
    report_dir, _bin, _log = native_env
    report = scanners.run_gitleaks(make_repo(), report_dir)
    assert report == report_dir / "gitleaks" / "gitleaks-T0.json"
    assert report.read_text(encoding="utf-8").strip() == "[]"


def test_native_dependency_check_renames_report(native_env, monkeypatch):
    report_dir, _bin, log = native_env
    monkeypatch.setenv("NVD_API_KEY", "synthetic-nvd-key")
    report = scanners.run_dependency_check(make_repo(), report_dir)
    assert report == report_dir / "dependency_check" / "dependency_check-T0.json"
    assert report.exists()
    assert not (
        report_dir / "dependency_check" / "dependency-check-report.json"
    ).exists()
    # The API key must not appear in the command line.
    assert "synthetic-nvd-key" not in "\n".join(_logged(log))
    assert "--propertyfile" in "\n".join(_logged(log))


@pytest.mark.parametrize(
    ("program", "runner", "folder"),
    [
        ("trivy", scanners.run_trivy, "trivy"),
        ("gitleaks", scanners.run_gitleaks, "gitleaks"),
        ("dependency-check", scanners.run_dependency_check, "dependency_check"),
    ],
)
def test_native_scanner_error_discards_even_a_valid_partial_report(
    native_env, program, runner, folder
):
    report_dir, bin_dir, _log = native_env
    binary = bin_dir / program
    binary.write_text(
        binary.read_text(encoding="utf-8").replace("exit 0\n", "exit 2\n"),
        encoding="utf-8",
    )

    assert runner(make_repo(), report_dir) is None
    assert not list((report_dir / folder).glob("*.json"))


def test_native_sonarqube_uses_project_base_dir(native_env):
    _report_dir, _bin, log = native_env
    assert scanners.run_sonarqube_scan(make_repo()) is True
    (line,) = _logged(log)
    assert f"-Dsonar.projectBaseDir={scanners.REPOS_DIR / REPO_NAME}" in line
    assert "docker" not in line


@pytest.mark.parametrize(
    ("program", "runner"),
    [
        ("trivy", scanners.run_trivy),
        ("osv-scanner", scanners.run_osv),
        ("gitleaks", scanners.run_gitleaks),
        ("dependency-check", scanners.run_dependency_check),
    ],
)
def test_native_missing_program_is_not_completed(native_env, caplog, program, runner):
    report_dir, bin_dir, _log = native_env
    (bin_dir / program).unlink()
    with caplog.at_level("ERROR"):
        assert runner(make_repo(), report_dir) is None
    assert "not found on PATH" in caplog.text
    assert program in caplog.text


def test_native_missing_sonar_scanner_is_not_completed(native_env, caplog):
    _report_dir, bin_dir, _log = native_env
    (bin_dir / "sonar-scanner").unlink()
    with caplog.at_level("ERROR"):
        assert scanners.run_sonarqube_scan(make_repo()) is False
    assert "sonar-scanner" in caplog.text


def test_native_zap_aborts_with_clear_message(native_env, caplog):
    report_dir, _bin, log = native_env
    with caplog.at_level("WARNING"):
        assert scanners.run_zap(make_repo(), report_dir) is None
    assert "SCAN_EXECUTOR=docker" in caplog.text
    assert not _logged(log)


def test_native_image_scan_aborts_before_any_scan(native_env, monkeypatch, caplog):
    report_dir, _bin, log = native_env
    monkeypatch.setenv("TRIVY_IMAGE_SCAN", "true")
    with caplog.at_level("ERROR"):
        assert scanners.run_trivy(make_repo(), report_dir) is None
    assert "TRIVY_IMAGE_SCAN=false" in caplog.text
    assert not _logged(log)


def test_native_image_scan_methods_raise():
    executor = NativeExecutor()
    with pytest.raises(ExecutorUnsupportedError):
        executor.trivy_image(REPO_NAME, "alpine:3.20", 0, "HIGH", 60)
    with pytest.raises(ExecutorUnsupportedError):
        executor.zap_prepare(REPO_NAME, Path("."))


def test_native_unused_deps_is_skipped_with_warning(native_env, caplog):
    report_dir, _bin, _log = native_env
    with caplog.at_level("WARNING"):
        assert scanners.run_unused_deps(make_repo(), report_dir) is None
    assert "unused_deps is skipped" in caplog.text
    assert not (report_dir / "unused_deps").exists()


def test_docker_executor_keeps_unused_deps_available(monkeypatch):
    monkeypatch.delenv("SCAN_EXECUTOR", raising=False)
    assert get_executor().available("unused_deps") is True


# --------------------------------------------------------------------------
# Native executor: suppressions, configuration isolation, empty scans
# --------------------------------------------------------------------------


def test_native_dependency_check_applies_the_container_suppressions(native_env):
    """The same suppression file as the container wrapper."""
    report_dir, _bin, log = native_env
    scanners.run_dependency_check(make_repo(), report_dir)
    line = "\n".join(_logged(log))
    suppressions = (
        Path(__file__).parent.parent
        / "scanners"
        / "dependency-check"
        / "config"
        / "suppressions.xml"
    )
    assert suppressions.is_file()
    assert f"--suppression {suppressions}" in line


def test_native_dependency_check_suppression_file_can_be_replaced(
    native_env, monkeypatch, tmp_path
):
    report_dir, _bin, log = native_env
    own = tmp_path / "own.xml"
    own.write_text("<suppressions/>", encoding="utf-8")
    monkeypatch.setenv("DC_SUPPRESSION_FILE", str(own))
    scanners.run_dependency_check(make_repo(), report_dir)
    assert f"--suppression {own}" in "\n".join(_logged(log))


CWD_STUB = """#!/bin/sh
pwd >> "$STUB_CWD"
while [ $# -gt 0 ]; do
  if [ "$1" = "--output" ]; then echo '{"Results": []}' > "$2"; fi
  shift
done
exit 0
"""


def test_native_scanners_do_not_run_in_the_working_directory(
    native_env, monkeypatch, tmp_path
):
    """The trivy.yaml/.trivyignore files of the current directory must not be read."""
    report_dir, bin_dir, _log = native_env
    cwd_log = tmp_path / "cwd.log"
    monkeypatch.setenv("STUB_CWD", str(cwd_log))
    (bin_dir / "trivy").write_text(CWD_STUB, encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    scanners.run_trivy(make_repo(), report_dir)
    ran_in = cwd_log.read_text(encoding="utf-8").strip()
    assert ran_in and Path(ran_in).resolve() != tmp_path.resolve()
    assert not Path(ran_in).exists()  # the empty directory is removed again


def test_native_osv_without_packages_is_a_skip_not_a_failure(native_env):
    """The osv-scanner exits 128 with empty stdout if there is nothing to scan."""
    report_dir, bin_dir, _log = native_env
    (bin_dir / "osv-scanner").write_text("#!/bin/sh\nexit 128\n", encoding="utf-8")
    scanners.SKIPPED_SCANNERS.clear()
    assert scanners.run_osv(make_repo(), report_dir) is None
    assert scanners.SKIPPED_SCANNERS == {"osv"}
    scanners.SKIPPED_SCANNERS.clear()


def test_native_osv_crash_is_not_a_skip(native_env):
    report_dir, bin_dir, _log = native_env
    (bin_dir / "osv-scanner").write_text("#!/bin/sh\nexit 3\n", encoding="utf-8")
    scanners.SKIPPED_SCANNERS.clear()
    assert scanners.run_osv(make_repo(), report_dir) is None
    assert not scanners.SKIPPED_SCANNERS


# --------------------------------------------------------------------------
# Database policy of the baseline gate (Executor.scanner_databases)
# --------------------------------------------------------------------------


def _docker_calls(tmp_path, monkeypatch, frozen):
    """Commands of the container-backed runners under a database policy."""
    monkeypatch.delenv("SCAN_EXECUTOR", raising=False)
    report_dir = prepare_workspace(tmp_path / "ws", monkeypatch)
    monkeypatch.setenv("TRIVY_IMAGE_SCAN", "false")
    calls = install_docker_fake(monkeypatch, report_dir)
    repo = make_repo()
    with Executor.scanner_databases(frozen):
        scanners.run_trivy(repo, report_dir)
        scanners.run_osv(repo, report_dir)
        scanners.run_dependency_check(repo, report_dir)
    return [argv for argv, _timeout in calls if argv[0] == "docker" and "exec" in argv]


def test_docker_frozen_databases(tmp_path, monkeypatch):
    trivy, osv, dependency_check = _docker_calls(tmp_path, monkeypatch, True)

    assert trivy[3:7] == ["trivy", "fs", "--skip-db-update", "--offline-scan"]
    assert osv[3:7] == [
        "/osv-scanner",
        "--offline-vulnerabilities",
        "--offline",
        "--format",
    ]
    assert "--download-offline-databases" not in osv
    assert "sh" not in osv
    assert dependency_check[:7] == [
        "docker",
        "exec",
        "-e",
        "DC_NO_UPDATE=true",
        "-e",
        "DC_OFFLINE=true",
        "dependency_check_scanner",
    ]


def test_docker_head_side_downloads_the_osv_database(tmp_path, monkeypatch):
    trivy, osv, dependency_check = _docker_calls(tmp_path, monkeypatch, False)

    assert "--skip-db-update" not in trivy
    assert osv[3:6] == [
        "/osv-scanner",
        "--offline-vulnerabilities",
        "--download-offline-databases",
    ]
    assert "DC_NO_UPDATE=true" not in dependency_check


def test_docker_without_policy_keeps_the_commands(tmp_path, monkeypatch):
    trivy, osv, dependency_check = _docker_calls(tmp_path, monkeypatch, None)

    assert "--skip-db-update" not in trivy
    assert "--offline-vulnerabilities" not in osv
    assert "DC_NO_UPDATE=true" not in dependency_check


def test_native_frozen_databases(native_env, monkeypatch):
    report_dir, _bin, log = native_env
    monkeypatch.setenv("NVD_API_KEY", "synthetic-nvd-key")
    repo = make_repo()
    with Executor.scanner_databases(True):
        scanners.run_trivy(repo, report_dir)
        scanners.run_osv(repo, report_dir)
        scanners.run_dependency_check(repo, report_dir)
    trivy, osv, dependency_check = _logged(log)

    assert " fs --skip-db-update --offline-scan " in trivy
    assert " --offline-vulnerabilities --offline --format " in osv
    assert "download" not in osv
    assert " --noupdate --disableCentral " in dependency_check
    assert dependency_check.count("--noupdate") == 1


def test_native_head_side_downloads_the_osv_database(native_env):
    report_dir, _bin, log = native_env
    with Executor.scanner_databases(False):
        scanners.run_osv(make_repo(), report_dir)

    (osv,) = _logged(log)
    assert " --offline-vulnerabilities --download-offline-databases --format " in osv


def test_native_frozen_dependency_check_has_one_noupdate(native_env, monkeypatch):
    report_dir, _bin, log = native_env
    monkeypatch.setenv("NVD_API_KEY", "synthetic-nvd-key")
    monkeypatch.setenv("DC_NO_UPDATE", "true")
    with Executor.scanner_databases(True):
        scanners.run_dependency_check(make_repo(), report_dir)

    (line,) = _logged(log)
    assert line.count("--noupdate") == 1


def test_the_database_policy_ends_with_the_block():
    with Executor.scanner_databases(True):
        assert DockerExecutor().databases_frozen is True
        assert NativeExecutor().databases_frozen is True
    assert DockerExecutor().databases_frozen is None


def test_docker_frozen_image_scan_skips_the_database_update(monkeypatch):
    seen: list[list[str]] = []
    monkeypatch.setattr(
        "scripts.executors.docker.run_cmd",
        lambda cmd, *_args, **_kwargs: seen.append(cmd) or (True, ""),
    )
    with Executor.scanner_databases(True):
        DockerExecutor().trivy_image(REPO_NAME, "img:1", 0, "HIGH", 120)

    assert seen[0][3:6] == ["trivy", "image", "--skip-db-update"]
