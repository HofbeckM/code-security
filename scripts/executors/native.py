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

from scripts import build_profile as profiles
from scripts.executors.base import (
    Executor,
    RunResult,
    dc_frozen_args,
    gitleaks_args,
    osv_db_args,
    sonar_source_args,
    trivy_fs_args,
)
from scripts.process_utils import run_cmd
from utils.helpers import setup_logging

logger = setup_logging("executors")

PROJECT_ROOT = Path(__file__).resolve().parents[2]

# Same suppressions as the Dependency-Check container (see its Dockerfile).
DEFAULT_DC_SUPPRESSIONS = (
    PROJECT_ROOT / "scanners" / "dependency-check" / "config" / "suppressions.xml"
)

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
    skipped_scanners = frozenset({"unused_deps"})

    @staticmethod
    def _run(cmd: list[str], label: str, **options) -> RunResult:
        """
        Runs a program in an empty working directory.

        Scanners read configuration and ignore files from the working
        directory (``trivy.yaml``, ``.trivyignore``, ``.gitleaksignore``,
        ``sonar-project.properties``); in a pipeline that is the checkout of
        the project under test, which must not influence the scan.
        """
        with tempfile.TemporaryDirectory(prefix="scan-cwd-") as workdir:
            return run_cmd(cmd, label, cwd=workdir, **options)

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
        return self._run(
            trivy_fs_args(
                severity,
                str(out_dir / report_name),
                str(repo_path),
                self.databases_frozen,
            ),
            f"trivy-{repo_name}",
            timeout=600,
        )

    def osv(self, repo_name: str, repo_path: Path) -> RunResult:
        status: list[int] = []
        result = self._run(
            [
                "osv-scanner",
                *osv_db_args(self.databases_frozen),
                "--format",
                "json",
                "--recursive",
                # The installation's .gitignore commonly excludes repos/.
                # That parent must not hide the complete staged checkout.
                "--no-ignore",
                str(repo_path),
            ],
            f"osv-{repo_name}",
            timeout=300,
            log_output_on_error=False,
            discard_stderr=True,
            status_out=status,
        )
        self._record_osv_outcome(status, result[1])
        return result

    def gitleaks(
        self, repo_name: str, repo_path: Path, report_dir: Path, report_name: str
    ) -> RunResult:
        out_dir = report_dir / "gitleaks"
        out_dir.mkdir(parents=True, exist_ok=True)
        return self._run(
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
        suppressions = Path(
            os.getenv("DC_SUPPRESSION_FILE", "") or DEFAULT_DC_SUPPRESSIONS
        )
        if suppressions.is_file():
            args += ["--suppression", str(suppressions)]
        elif os.getenv("DC_SUPPRESSION_FILE"):
            logger.warning("DC_SUPPRESSION_FILE not found: %s", suppressions)
        args += shlex.split(os.getenv("DC_EXTRA_ARGS", ""))
        if self.databases_frozen:
            args += [a for a in dc_frozen_args() if a not in args]
        try:
            ok, output = self._run(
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
        build_profile: profiles.BuildProfile | None = None,
    ) -> RunResult:
        if build_profile is None:
            return self._sonar_scanner(
                repo_name, repo_path, project_key, host_url, token, timeout
            )
        if build_profile.kind == "dotnet":
            return self._sonar_dotnet(
                repo_name,
                repo_path,
                project_key,
                host_url,
                token,
                timeout,
                build_profile,
            )
        built, output = profiles.run_build(build_profile, repo_path)
        if not built:
            return False, output
        return self._sonar_scanner(
            repo_name, repo_path, project_key, host_url, token, timeout
        )

    def _sonar_scanner(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self,
        repo_name: str,
        repo_path: Path,
        project_key: str,
        host_url: str,
        token: str,
        timeout: int,
    ) -> RunResult:
        return self._run(
            [
                "sonar-scanner",
                f"-Dsonar.projectKey={project_key}",
                f"-Dsonar.projectName={repo_name}",
                f"-Dsonar.host.url={host_url}",
                f"-Dsonar.projectBaseDir={repo_path}",
                *sonar_source_args(),
            ],
            f"sonarqube-{repo_name}",
            timeout=timeout,
            # The token travels in the environment, not in the argument list.
            env={**os.environ, "SONAR_TOKEN": token},
        )

    def _sonar_dotnet(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self,
        repo_name: str,
        repo_path: Path,
        project_key: str,
        host_url: str,
        token: str,
        timeout: int,
        build_profile: profiles.BuildProfile,
    ) -> RunResult:
        """
        ``begin`` -> build command -> ``end`` of the SonarScanner for .NET.

        Only begin and end get the token (begin from a private settings file,
        both also in their environment; never in the arguments). The build,
        which runs code of the scanned repository, does not. A failed build
        ends the run without ``end``.
        """
        scanner = shutil.which("dotnet-sonarscanner")
        if scanner is None:
            message = "dotnet-sonarscanner not found on PATH"
            logger.error("[sonarqube] %s", message)
            return False, message
        try:
            workdir = profiles.resolve_working_dir(repo_path, build_profile.working_dir)
        except profiles.BuildProfileError as exc:
            logger.error("[sonarqube] %s", exc)
            return False, str(exc)
        step_env = {**profiles.build_environment(), "SONAR_TOKEN": token}
        label = f"sonarqube-{repo_name}"
        with profiles.dotnet_settings(token) as settings_file:
            ok, output = run_cmd(
                [
                    scanner,
                    *profiles.dotnet_begin_args(
                        project_key, repo_name, host_url, settings_file
                    ),
                ],
                f"{label}-begin",
                timeout=timeout,
                cwd=workdir,
                env=step_env,
            )
            if not ok:
                return False, output
            # The build runs foreign code: it must not find the token.
            profiles.blank_dotnet_settings(settings_file)
            built, output = profiles.run_build(build_profile, repo_path)
            if not built:
                logger.error("[sonarqube] build failed, analysis not completed")
                return False, output
            if not profiles.dotnet_settings_untouched(settings_file):
                message = "the build changed the analysis settings file"
                logger.error("[sonarqube] %s, analysis not completed", message)
                return False, message
            return run_cmd(
                [scanner, *profiles.dotnet_end_args()],
                f"{label}-end",
                timeout=timeout,
                cwd=workdir,
                env=step_env,
            )


def _write_property_file(content: str) -> Path:
    """Writes a temporary file readable only by the current user."""
    handle, name = tempfile.mkstemp(prefix="dc-", suffix=".properties")
    with os.fdopen(handle, "w", encoding="utf-8") as stream:
        stream.write(content)
    return Path(name)
