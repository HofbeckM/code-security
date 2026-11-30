"""
Native executor: scanners run as programs found on ``PATH``.

Used where no Docker daemon is available (e.g. a CI agent without access to
the Docker socket). Reports are written straight into the report directory on
the host; no container paths are involved.
"""

import os
import shlex
import shutil
import tempfile
from pathlib import Path

from scripts.executors.base import Executor, RunResult, gitleaks_args, trivy_fs_args
from scripts.process_utils import run_cmd
from utils.helpers import setup_logging

logger = setup_logging("executors")

# Program names looked up on PATH, first match wins.
_PROGRAMS = {
    "trivy": ("trivy",),
    "osv": ("osv-scanner",),
    "gitleaks": ("gitleaks",),
    "dependency_check": ("dependency-check", "dependency-check.sh"),
    "sonarqube": ("sonar-scanner",),
}

# Scanners the native executor cannot run, with the reason shown to the user.
_UNSUPPORTED = {
    "zap": "ZAP needs the long-running ZAP container; use SCAN_EXECUTOR=docker",
    "unused_deps": (
        "unused_deps is skipped with the native executor (it needs the target "
        "project's installed environment); the scanner counts as not completed"
    ),
}

# Official mirror of the Dependency-Check project; used when no NVD API key
# and no own datafeed is configured (same default as the container wrapper).
_DEFAULT_NVD_DATAFEED = (
    "https://dependency-check.github.io/DependencyCheck_Builder/nvd_cache/"
    "nvdcve-{0}.json.gz"
)


def _program(scanner: str) -> str | None:
    """Resolved path of the scanner program, None if it is not on PATH."""
    for candidate in _PROGRAMS.get(scanner, ()):
        found = shutil.which(candidate)
        if found:
            return found
    return None


class NativeExecutor(Executor):
    """Runs scanners as local programs."""

    name = "native"
    supports_image_scans = False

    def available(self, scanner: str) -> bool:
        if scanner in _UNSUPPORTED:
            logger.warning("[%s] %s", scanner, _UNSUPPORTED[scanner])
            return False
        if scanner not in _PROGRAMS:
            logger.error("[%s] unknown scanner for the native executor", scanner)
            return False
        if _program(scanner) is None:
            logger.error(
                "[%s] program not found on PATH (looked for: %s); install it "
                "or use SCAN_EXECUTOR=docker",
                scanner,
                ", ".join(_PROGRAMS[scanner]),
            )
            return False
        return True

    def trivy_fs(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self,
        repo_name: str,
        repo_path: Path,
        report_dir: Path,
        report_name: str,
        severity: str,
    ) -> RunResult:
        out_dir = report_dir / "trivy"
        out_dir.mkdir(parents=True, exist_ok=True)
        return run_cmd(
            trivy_fs_args(severity, str(out_dir / report_name), str(repo_path)),
            f"trivy-{repo_name}",
            timeout=600,
        )

    def osv(self, repo_name: str, repo_path: Path) -> RunResult:
        return run_cmd(
            ["osv-scanner", "--format", "json", "--recursive", str(repo_path)],
            f"osv-{repo_name}",
            timeout=300,
            log_output_on_error=False,
            discard_stderr=True,
        )

    def gitleaks(
        self, repo_name: str, repo_path: Path, report_dir: Path, report_name: str
    ) -> RunResult:
        out_dir = report_dir / "gitleaks"
        out_dir.mkdir(parents=True, exist_ok=True)
        return run_cmd(
            gitleaks_args(str(repo_path), str(out_dir / report_name)),
            f"gitleaks-{repo_name}",
            timeout=300,
        )

    def dependency_check(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self,
        repo_name: str,
        repo_path: Path,
        report_dir: Path,
        report_name: str,
        timeout: int,
    ) -> RunResult:
        out_dir = report_dir / "dependency_check"
        out_dir.mkdir(parents=True, exist_ok=True)
        args = [
            "--scan",
            str(repo_path),
            "--project",
            repo_name,
            "--format",
            "JSON",
            "--prettyPrint",
            "--out",
            str(out_dir),
            "--disableAssembly",
        ]
        datafeed = os.getenv("DC_NVD_DATAFEED", "").strip()
        api_key = os.getenv("NVD_API_KEY", "").strip()
        property_file: Path | None = None
        if datafeed:
            args += ["--nvdDatafeed", datafeed]
        elif api_key:
            # Handed over as a property file (mode 0600), not as an argument,
            # so that the key does not show up in the process list.
            property_file = _write_property_file(f"nvd.api.key={api_key}\n")
            args += ["--propertyfile", str(property_file)]
        else:
            args += ["--nvdDatafeed", _DEFAULT_NVD_DATAFEED]
        if os.getenv("DC_NO_UPDATE", "false").lower() in ("true", "1", "yes"):
            args.append("--noupdate")
        args += shlex.split(os.getenv("DC_EXTRA_ARGS", ""))
        try:
            ok, output = run_cmd(
                [_program("dependency_check") or "dependency-check", *args],
                f"dependency-check-{repo_name}",
                timeout=timeout,
            )
        finally:
            if property_file is not None:
                property_file.unlink(missing_ok=True)
        raw_report = out_dir / "dependency-check-report.json"
        if raw_report.exists():
            # Pipeline naming convention: <scanner>-YYYYmmdd-HHMMSS.json
            os.replace(raw_report, out_dir / report_name)
        return ok, output

    def sonarqube(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self,
        repo_name: str,
        repo_path: Path,
        project_key: str,
        host_url: str,
        token: str,
        timeout: int,
    ) -> RunResult:
        return run_cmd(
            [
                "sonar-scanner",
                f"-Dsonar.projectKey={project_key}",
                f"-Dsonar.projectName={repo_name}",
                f"-Dsonar.host.url={host_url}",
                f"-Dsonar.token={token}",
                f"-Dsonar.projectBaseDir={repo_path}",
                "-Dsonar.sources=.",
                # Analyze everything as source code, ignoring test paths of the
                # repo's own sonar-project.properties (see the docker executor).
                "-Dsonar.tests=",
            ],
            f"sonarqube-{repo_name}",
            timeout=timeout,
        )


def _write_property_file(content: str) -> Path:
    """Writes a temporary file readable only by the current user."""
    handle, name = tempfile.mkstemp(prefix="dc-", suffix=".properties")
    with os.fdopen(handle, "w", encoding="utf-8") as stream:
        stream.write(content)
    return Path(name)
