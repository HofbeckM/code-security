"""Shared helpers for tests that run scan.py with fake scanners and trackers."""

from pathlib import Path

from scripts import scan
from scripts.config_manager import ConfigManager

TRACKER_ENVIRONMENT = (
    "DEFECTDOJO_URL",
    "DEFECTDOJO_API_KEY",
    "DEFECTDOJO_READ_API_KEY",
    "SARIF_EXCLUDED_TOOLS",
    "MCP_EXCLUDED_TOOLS",
)


def clear_tracker_environment(monkeypatch) -> None:
    """Removes every variable that would make a test talk to a tracker."""
    for name in TRACKER_ENVIRONMENT:
        monkeypatch.delenv(name, raising=False)


def load_config(tmp_path: Path, text: str) -> ConfigManager:
    """Writes ``text`` as repositories.yaml below ``tmp_path`` and loads it."""
    path = tmp_path / "repositories.yaml"
    path.write_text(text, encoding="utf-8")
    return ConfigManager(path)


def redirect_scan_directories(monkeypatch, reports, repos, modules=(scan,)) -> None:
    """Points the report and repository directories of ``modules`` elsewhere."""
    for module in modules:
        monkeypatch.setattr(module, "REPORTS_DIR", reports)
        monkeypatch.setattr(module, "REPOS_DIR", repos)


def prepare_docker_scan(monkeypatch, tmp_path, config_text, workspace):
    """Config plus environment for runs with real scanner containers."""
    from scripts import scanners  # pylint: disable=import-outside-toplevel

    redirect_scan_directories(
        monkeypatch, workspace.reports, workspace.repos, (scan, scanners)
    )
    monkeypatch.setenv("SCAN_EXECUTOR", "docker")
    monkeypatch.setenv("TRIVY_IMAGE_SCAN", "false")
    monkeypatch.delenv("HOST_PROJECT_ROOT", raising=False)
    return load_config(tmp_path, config_text)
