"""
Executor interface: how a scanner program is actually run.

The runners in scripts/scanners.py decide *what* to scan and how to read the
result; an executor decides *where* the scanner program runs - inside a
long-running scanner container (``docker``) or as a program found on ``PATH``
(``native``). Every method returns ``(ok, output)`` like ``run_cmd``.
"""

import contextlib
import contextvars
from abc import ABC, abstractmethod
from collections.abc import Iterator
from pathlib import Path

from scripts.build_profile import BuildProfile

# Temporary individual reports of the Trivy image scans (merged into the
# Trivy report and deleted afterwards).
TRIVY_IMAGE_SUBDIR = "trivy_images"

RunResult = tuple[bool, str]

# Exit code of osv-scanner if the source contains nothing it can scan.
OSV_NO_PACKAGES_EXIT = 128


def trivy_report_args(severity: str, output: str) -> list[str]:
    """Trivy arguments selecting severities and the JSON report file."""
    return ["--severity", severity, "--format", "json", "--output", output]


# Database policy of the scans running right now (see Executor.scanner_databases):
# None = scanners handle their databases as usual, False = head side of a
# baseline comparison, True = frozen base side.
_DATABASES_FROZEN: contextvars.ContextVar[bool | None] = contextvars.ContextVar(
    "scanner_databases_frozen", default=None
)


def trivy_db_args(frozen: bool | None) -> list[str]:
    """Trivy option placed directly behind the subcommand (``fs``, ``image``)."""
    return ["--skip-db-update"] if frozen else []


def osv_db_args(frozen: bool | None) -> list[str]:
    """
    OSV options for a baseline comparison.

    Both sides work from a local copy of the OSV database
    (``--offline-vulnerabilities``) so that they see the same advisories; the
    head side downloads it, the frozen base side must not.
    """
    if frozen is None:
        return []
    return ["--offline-vulnerabilities"] + (
        [] if frozen else ["--download-offline-databases"]
    )


def trivy_fs_args(
    severity: str, output: str, target: str, frozen: bool | None = None
) -> list[str]:
    """Trivy filesystem scan arguments shared by all executors."""
    return [
        "trivy",
        "fs",
        *trivy_db_args(frozen),
        "--insecure",
        *trivy_report_args(severity, output),
        "--skip-java-db-update",
        target,
    ]


def gitleaks_args(source: str, report_path: str) -> list[str]:
    """Gitleaks arguments shared by all executors."""
    return [
        "gitleaks",
        "detect",
        "--source",
        source,
        "--report-format",
        "json",
        "--report-path",
        report_path,
        "--no-git",
        # Secrets never end up in the report (and thus in tickets/AI).
        "--redact",
    ]


def sonar_source_args() -> list[str]:
    """Sonar arguments selecting the sources, shared by all executors."""
    return [
        "-Dsonar.sources=.",
        # A repo's own sonar-project.properties is often tailored to the layout
        # of its build pipeline (e.g. paths prefixed with the project folder).
        # If the test paths do not exist in the shallow clone, the scanner
        # fails hard with "Invalid value of sonar.tests". Overridden as empty,
        # it analyzes everything as source code.
        "-Dsonar.tests=",
    ]


class ExecutorUnsupportedError(RuntimeError):
    """The selected executor cannot perform this operation."""


class Executor(ABC):
    """Runs scanner programs for the runners in scripts/scanners.py."""

    name = "base"

    # Whether Trivy image scans (registry/daemon access) are possible.
    supports_image_scans = False

    # Whether the scanners see the host file system (a link to a checkout
    # works) or run in containers that only see mounted directories.
    shares_host_paths = False

    # Scanners this executor deliberately does not run (not a failure).
    skipped_scanners: frozenset[str] = frozenset()

    # Set by osv(): the last call found no package source to scan.
    osv_found_no_packages = False

    @staticmethod
    @contextlib.contextmanager
    def scanner_databases(frozen: bool | None) -> Iterator[None]:
        """
        Scans inside this block use the database policy of the baseline gate.

        Trivy and Dependency-Check skip their database update on the frozen
        side (``frozen=True``), OSV works from a local database copy on both
        sides. ``None`` leaves the databases alone. Applies to every executor
        created inside the block.
        """
        token = _DATABASES_FROZEN.set(frozen)
        try:
            yield
        finally:
            _DATABASES_FROZEN.reset(token)

    @property
    def databases_frozen(self) -> bool | None:
        """Database policy in effect (see ``scanner_databases``)."""
        return _DATABASES_FROZEN.get()

    @abstractmethod
    def available(self, scanner: str) -> bool:
        """
        True if the scanner can run with this executor.

        Logs the reason if not (container not running, program missing,
        scanner not supported). A scanner that is not available counts as
        not completed, so nothing is closed in the trackers.
        """

    @abstractmethod
    def trivy_fs(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self,
        repo_name: str,
        repo_path: Path,
        report_dir: Path,
        report_name: str,
        severity: str,
    ) -> RunResult:
        """Filesystem scan; writes ``<report_dir>/trivy/<report_name>``."""

    @abstractmethod
    def osv(self, repo_name: str, repo_path: Path) -> RunResult:
        """
        OSV scan; the JSON report is the returned output (stdout only).

        Sets ``osv_found_no_packages`` if there was nothing to scan.
        """

    @abstractmethod
    def dependency_check(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self,
        repo_name: str,
        repo_path: Path,
        report_dir: Path,
        report_name: str,
        timeout: int,
    ) -> RunResult:
        """Writes ``<report_dir>/dependency_check/<report_name>``."""

    @abstractmethod
    def gitleaks(
        self, repo_name: str, repo_path: Path, report_dir: Path, report_name: str
    ) -> RunResult:
        """Writes ``<report_dir>/gitleaks/<report_name>`` (if there are leaks)."""

    @abstractmethod
    def sonarqube(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self,
        repo_name: str,
        repo_path: Path,
        project_key: str,
        host_url: str,
        token: str,
        timeout: int,
        build_profile: BuildProfile | None = None,
    ) -> RunResult:
        """
        Runs the SonarQube analysis of ``repo_path``.

        With a build profile the analysis observes the project's own build
        (see scripts/build_profile.py).
        """

    def trivy_image(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self,
        repo_name: str,
        image: str,
        index: int,
        severity: str,
        timeout: int,
    ) -> RunResult:
        """Scans one image; writes ``trivy_images/image-<index>.json``."""
        raise ExecutorUnsupportedError(
            f"image scans are not supported by the '{self.name}' executor"
        )

    def cleanup_trivy_images(self, repo_name: str) -> bool:
        """Removes the temporary image reports."""
        raise ExecutorUnsupportedError(
            f"image scans are not supported by the '{self.name}' executor"
        )

    def zap_prepare(self, repo_name: str, report_dir: Path) -> bool:
        """Prepares the ZAP report directory."""
        raise ExecutorUnsupportedError(
            f"ZAP is not supported by the '{self.name}' executor"
        )

    def zap_scan(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self,
        repo_name: str,
        label: str,
        url: str,
        scan_type: str,
        report_name: str,
        timeout: int,
    ) -> RunResult:
        """Scans one deployment; writes ``zap/<report_name>`` into the reports."""
        raise ExecutorUnsupportedError(
            f"ZAP is not supported by the '{self.name}' executor"
        )
