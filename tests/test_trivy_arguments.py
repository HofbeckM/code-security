"""Trivy command lines: exclusions only for file system scans, no outbound notices."""

import re
from pathlib import Path

import yaml

from scripts import scanners
from scripts.executors.base import TRIVY_SKIP_DIRS, trivy_fs_args
from scripts.executors.docker import DockerExecutor
from tests.executor_recording import (
    REPO_NAME,
    install_docker_fake,
    install_native_stubs,
    make_repo,
    prepare_workspace,
)

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "scanners/trivy/config/trivy.yaml"
QUIET = ["--skip-version-check", "--disable-telemetry"]


def _skipped(argv):
    return [argv[i + 1] for i, arg in enumerate(argv) if arg == "--skip-dirs"]


def test_file_system_scan_skips_the_build_and_environment_folders():
    argv = trivy_fs_args("HIGH", "/out.json", "/src")

    assert _skipped(argv) == list(TRIVY_SKIP_DIRS)
    assert "**/node_modules" in TRIVY_SKIP_DIRS


def test_the_shared_configuration_carries_no_exclusions(monkeypatch):
    """TRIVY_CONFIG is loaded by every subcommand, also by ``trivy image``."""
    config = yaml.safe_load(CONFIG.read_text(encoding="utf-8"))

    assert "skip-dirs" not in config.get("scan", {})
    assert "skip-files" not in config.get("scan", {})


def test_image_scan_has_no_exclusions_and_no_outbound_notices(tmp_path, monkeypatch):
    report_dir = prepare_workspace(tmp_path / "ws", monkeypatch)
    calls = install_docker_fake(monkeypatch, report_dir)

    DockerExecutor().trivy_image(REPO_NAME, "alpine:3.20", 0, "HIGH", 60)

    (argv,) = [call[0] for call in calls]
    assert "image" in argv
    assert "--skip-dirs" not in argv
    assert all(flag in argv for flag in QUIET)


def test_file_system_scan_has_no_outbound_notices_in_either_mode():
    for frozen in (None, False, True):
        argv = trivy_fs_args("HIGH", "/out.json", "/src", frozen)
        assert all(flag in argv for flag in QUIET), frozen


def test_native_executor_passes_the_same_arguments(tmp_path, monkeypatch):
    monkeypatch.setenv("SCAN_EXECUTOR", "native")
    report_dir = prepare_workspace(tmp_path / "ws", monkeypatch)
    monkeypatch.setenv("TRIVY_IMAGE_SCAN", "false")
    _bin, log = install_native_stubs(tmp_path, monkeypatch)

    scanners.run_trivy(make_repo(), report_dir)

    (line,) = [row for row in log.read_text("utf-8").splitlines() if " fs " in row]
    assert all(flag in line for flag in QUIET)
    assert "--skip-dirs **/node_modules" in line


def test_scanner_images_switch_the_notices_off_by_environment():
    for dockerfile in ("scanners/trivy/Dockerfile", "agent/Dockerfile"):
        text = (ROOT / dockerfile).read_text(encoding="utf-8")
        assert re.search(r"TRIVY_SKIP_VERSION_CHECK=true", text), dockerfile
        assert re.search(r"TRIVY_DISABLE_TELEMETRY=true", text), dockerfile
