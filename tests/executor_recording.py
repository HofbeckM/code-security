"""Helpers that record every external command a scanner runner issues.

The recorder replaces ``subprocess.run`` so that the full command lines
(including the ones issued by ``process_utils`` helpers) can be compared with
golden values. A fake report is written wherever the runner expects one, so
that every runner reaches its later steps (image scans, merges, cleanup).
"""

import json
import stat
import subprocess
from pathlib import Path

from scripts import process_utils, scanners
from scripts.config_manager import DeploymentConfig, RepositoryConfig

REPO_NAME = "demo"
STAMP = "T0"
REPO_ROOT_ON_HOST = "/host/project"


def make_repo(**overrides) -> RepositoryConfig:
    """Repository with one enabled deployment for the DAST runner."""
    values = {
        "key": REPO_NAME,
        "name": REPO_NAME,
        "deployments": [
            DeploymentConfig(name="stage", url="http://app.test", zap_scan_type="full")
        ],
    }
    values.update(overrides)
    return RepositoryConfig(**values)


def prepare_workspace(root: Path, monkeypatch) -> Path:
    """Point the scanner modules at a synthetic workspace; return report dir."""
    repos = root / "repos"
    reports = root / "reports"
    source = repos / REPO_NAME
    source.mkdir(parents=True)
    (source / "Dockerfile").write_text("FROM alpine:3.20\n", encoding="utf-8")
    monkeypatch.setattr(scanners, "REPOS_DIR", repos)
    monkeypatch.setattr(scanners, "REPORTS_DIR", reports)
    monkeypatch.setattr(process_utils, "PROJECT_ROOT", root)
    monkeypatch.setattr(scanners, "timestamp", lambda: STAMP)
    monkeypatch.setenv("HOST_PROJECT_ROOT", REPO_ROOT_ON_HOST)
    monkeypatch.setenv("SONAR_TOKEN", "synthetic-token")
    for name in ("TRIVY_SEVERITY", "TRIVY_IMAGE_SCAN", "NETWORK_NAME"):
        monkeypatch.delenv(name, raising=False)
    report_dir = reports / REPO_NAME
    report_dir.mkdir(parents=True)
    return report_dir


def _container_to_host(arg: str, report_dir: Path) -> Path | None:
    """Maps a container report path to the host report directory."""
    for prefix in (f"/reports/{REPO_NAME}/", f"/zap/reports/{REPO_NAME}/"):
        if arg.startswith(prefix):
            return report_dir / arg[len(prefix) :]
    return None


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def install_docker_fake(monkeypatch, report_dir: Path) -> list[list]:
    """Replace subprocess.run; returns the list receiving [argv, timeout]."""
    calls: list[list] = []

    def fake_run(cmd, **kwargs):
        calls.append([list(cmd), kwargs.get("timeout")])
        stdout = ""
        if cmd[:2] == ["docker", "inspect"]:
            stdout = "true"
        elif "/osv-scanner" in " ".join(cmd):
            stdout = '{"results": []}'
        for flag in ("--output", "--report-path"):
            if flag in cmd:
                target = _container_to_host(cmd[cmd.index(flag) + 1], report_dir)
                if target is not None:
                    _write(target, json.dumps({"Results": [], "alerts": []}))
        if "/scanner/run-scan.sh" in cmd:
            name = cmd[-1]
            _write(report_dir / "dependency_check" / name, "{}")
        return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    return calls


def run_all_docker_runners(root: Path, monkeypatch) -> dict[str, list[list]]:
    """Runs every container-backed runner; returns the recorded commands."""
    report_dir = prepare_workspace(root, monkeypatch)
    calls = install_docker_fake(monkeypatch, report_dir)
    repo = make_repo()
    recorded: dict[str, list[list]] = {}
    runners = {
        "trivy": lambda: scanners.run_trivy(repo, report_dir),
        "osv": lambda: scanners.run_osv(repo, report_dir),
        "dependency_check": lambda: scanners.run_dependency_check(repo, report_dir),
        "gitleaks": lambda: scanners.run_gitleaks(repo, report_dir),
        "zap": lambda: scanners.run_zap(repo, report_dir),
        "sonarqube": lambda: scanners.run_sonarqube_scan(repo),
    }
    for name, runner in runners.items():
        start = len(calls)
        runner()
        recorded[name] = calls[start:]
    return recorded


# Stub programs for the native executor: log every call, write what the runners
# expect. OSV exits with ``STUB_OSV_EXIT`` (default 0) next to its empty result.
NATIVE_STUB = """#!/bin/sh
echo "$0 $*" >> "$STUB_LOG"
case "${0##*/}" in
  trivy)
    while [ $# -gt 0 ]; do
      if [ "$1" = "--output" ]; then echo '{"Results": []}' > "$2"; fi
      shift
    done ;;
  gitleaks)
    while [ $# -gt 0 ]; do
      if [ "$1" = "--report-path" ]; then echo '[]' > "$2"; fi
      shift
    done ;;
  osv-scanner)
    echo '{"results": []}'
    echo 'warning on stderr' >&2
    exit "${STUB_OSV_EXIT:-0}" ;;
  dependency-check)
    while [ $# -gt 0 ]; do
      if [ "$1" = "--out" ]; then echo '{}' > "$2/dependency-check-report.json"; fi
      shift
    done ;;
esac
exit 0
"""
NATIVE_PROGRAMS = (
    "trivy",
    "osv-scanner",
    "gitleaks",
    "dependency-check",
    "sonar-scanner",
)


def install_native_stubs(root: Path, monkeypatch) -> tuple[Path, Path]:
    """Puts the stub programs alone on PATH; returns (bin directory, call log)."""
    bin_dir = root / "bin"
    bin_dir.mkdir()
    log = root / "stub.log"
    monkeypatch.setenv("STUB_LOG", str(log))
    monkeypatch.setenv("PATH", str(bin_dir))
    for program in NATIVE_PROGRAMS:
        path = bin_dir / program
        path.write_text(NATIVE_STUB, encoding="utf-8")
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return bin_dir, log
