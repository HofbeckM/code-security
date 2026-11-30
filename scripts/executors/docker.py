"""Docker executor: scanners run in the long-running scanner containers."""

import os
from pathlib import Path

from scripts import sonar_analysis
from scripts.build_profile import BuildProfile
from scripts.executors.base import (
    TRIVY_IMAGE_SUBDIR,
    Executor,
    RunResult,
    gitleaks_args,
    osv_db_args,
    sonar_source_args,
    trivy_db_args,
    trivy_fs_args,
    trivy_quiet_args,
    trivy_report_args,
)
from scripts.process_utils import (
    ensure_container_running,
    ensure_report_dirs,
    host_path,
    run_cmd,
)
from utils.helpers import setup_logging

logger = setup_logging("executors")

# Scanner container names (from docker-compose.yml)
SCANNER_CONTAINERS = {
    "trivy": "trivy_scanner",
    "osv": "osv_scanner",
    "gitleaks": "gitleaks_scanner",
    "dependency_check": "dependency_check_scanner",
    "zap": "zap_scanner",
}

MSG_CONTAINER_NOT_RUNNING = "Container %s is not running!"

# An empty value (as in .env.example) selects the pinned default as well.
SONAR_SCANNER_IMAGE = (
    os.getenv("SONAR_SCANNER_IMAGE", "").strip()
    or "sonarsource/sonar-scanner-cli:12.5.0.4351_8.5.0"
    "@sha256:8bb84373f00346f9a579adb7ccb2999f8cd050ab7167fa9ae08a16069de03c84"
)

# zap_scan.py scan types per deployment setting zap_scan_type
_ZAP_TYPES = {"baseline": "spider", "full": "full", "api": "full"}


def _zap_dir(repo_name: str) -> str:
    return f"/zap/reports/{repo_name}/zap"


class DockerExecutor(Executor):
    """Runs scanners with ``docker exec`` / ``docker run``."""

    name = "docker"
    supports_image_scans = True

    def available(self, scanner: str) -> bool:
        container = SCANNER_CONTAINERS.get(scanner)
        if container is None:
            # unused_deps runs on the host, SonarQube in a throwaway container
            return True
        if not ensure_container_running(container):
            logger.error(MSG_CONTAINER_NOT_RUNNING, container)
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
        container = SCANNER_CONTAINERS["trivy"]
        # Created on the host side (world-writable): the unprivileged container
        # user can write into them and the next run can empty them again.
        ensure_report_dirs(report_dir, "trivy", TRIVY_IMAGE_SUBDIR)
        return run_cmd(
            [
                "docker",
                "exec",
                container,
                *trivy_fs_args(
                    severity,
                    f"/reports/{repo_name}/trivy/{report_name}",
                    f"/scan/{repo_name}",
                    self.databases_frozen,
                ),
            ],
            f"trivy-{repo_name}",
            timeout=600,
        )

    def trivy_image(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self,
        repo_name: str,
        image: str,
        index: int,
        severity: str,
        timeout: int,
    ) -> RunResult:
        return run_cmd(
            [
                "docker",
                "exec",
                SCANNER_CONTAINERS["trivy"],
                "trivy",
                "image",
                *trivy_db_args(self.databases_frozen),
                "--insecure",
                # First the registry (current state of the tag), then the local
                # Docker daemon (e.g. locally built or already pulled images).
                "--image-src",
                "remote,docker",
                "--scanners",
                "vuln",
                *trivy_report_args(
                    severity,
                    f"/reports/{repo_name}/{TRIVY_IMAGE_SUBDIR}/image-{index}.json",
                ),
                "--skip-java-db-update",
                *trivy_quiet_args(),
                "--timeout",
                f"{max(timeout - 30, 60)}s",
                image,
            ],
            f"trivy-image-{repo_name}-{index}",
            timeout=timeout,
        )

    def cleanup_trivy_images(self, repo_name: str) -> bool:
        ok, _ = run_cmd(
            [
                "docker",
                "exec",
                SCANNER_CONTAINERS["trivy"],
                "rm",
                "-rf",
                f"/reports/{repo_name}/{TRIVY_IMAGE_SUBDIR}",
            ],
            "cleanup-trivy-images",
            timeout=60,
        )
        return ok

    def osv(self, repo_name: str, repo_path: Path) -> RunResult:
        # OSV writes to stdout instead of --output
        # Binary is located at /osv-scanner (not in PATH)
        # stderr is redirected inside the container, only stdout (JSON) is captured
        status: list[int] = []
        result = run_cmd(
            [
                "docker",
                "exec",
                SCANNER_CONTAINERS["osv"],
                "sh",
                "-c",
                " ".join(
                    [
                        "/osv-scanner",
                        *osv_db_args(self.databases_frozen),
                        f"--format json --recursive /scan/{repo_name} 2>/dev/null",
                    ]
                ),
            ],
            f"osv-{repo_name}",
            timeout=300,
            status_out=status,
        )
        self._record_osv_outcome(status, result[1])
        return result

    def dependency_check(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self,
        repo_name: str,
        repo_path: Path,
        report_dir: Path,
        report_name: str,
        timeout: int,
    ) -> RunResult:
        container = SCANNER_CONTAINERS["dependency_check"]
        # Dependency-Check runs as UID 1000: the host side creates the
        # (world-writable) report directory.
        ensure_report_dirs(report_dir, "dependency_check")
        # The scan logic (NVD key, suppressions, report renaming) lives in the
        # container wrapper so that the API key does not show up in the
        # process list.
        return run_cmd(
            [
                "docker",
                "exec",
                *(
                    ["-e", "DC_NO_UPDATE=true", "-e", "DC_OFFLINE=true"]
                    if self.databases_frozen
                    else []
                ),
                container,
                "/scanner/run-scan.sh",
                repo_name,
                report_name,
            ],
            f"dependency-check-{repo_name}",
            timeout=timeout,
        )

    def gitleaks(
        self, repo_name: str, repo_path: Path, report_dir: Path, report_name: str
    ) -> RunResult:
        container = SCANNER_CONTAINERS["gitleaks"]
        ensure_report_dirs(report_dir, "gitleaks")
        return run_cmd(
            [
                "docker",
                "exec",
                container,
                *gitleaks_args(
                    f"/scan/{repo_name}",
                    f"/reports/{repo_name}/gitleaks/{report_name}",
                ),
            ],
            f"gitleaks-{repo_name}",
            timeout=300,
        )

    def zap_prepare(self, repo_name: str, report_dir: Path) -> bool:
        return ensure_report_dirs(report_dir, "zap")

    def zap_scan(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self,
        repo_name: str,
        label: str,
        url: str,
        scan_type: str,
        report_name: str,
        timeout: int,
    ) -> RunResult:
        return run_cmd(
            [
                "docker",
                "exec",
                "-e",
                "ZAP_HOST=localhost",
                "-e",
                "ZAP_PORT=8080",
                SCANNER_CONTAINERS["zap"],
                "python3",
                "/zap/scripts/zap_scan.py",
                url,
                "--type",
                _ZAP_TYPES.get(scan_type, "spider"),
                "--output",
                f"{_zap_dir(repo_name)}/{report_name}",
            ],
            label,
            timeout=timeout,
        )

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
        if build_profile is not None:
            message = (
                "a build profile needs the project's toolchain; "
                "use SCAN_EXECUTOR=native (CI agent image)"
            )
            logger.error("[sonarqube] %s", message)
            return False, message
        # The working files (report-task.txt names the task of the upload) go to
        # a folder of the host, so that the export can tell this run's analysis
        # from another one (scripts/sonar_analysis.py).
        work_dir = sonar_analysis.prepare_work_dir(repo_path)
        # Run sonar-scanner-cli in the Docker network. The token travels in the
        # environment ("-e SONAR_TOKEN" without a value takes it from the
        # environment of this call), never in the argument list.
        return run_cmd(
            [
                "docker",
                "run",
                "--rm",
                "--network",
                os.getenv("NETWORK_NAME", "devsecops-net"),
                "-v",
                # Read-only source tree; the scanner's own working files go
                # to a directory outside of it (see sonar.working.directory).
                f"{host_path(repo_path)}:/usr/src:ro",
                "-v",
                f"{host_path(work_dir)}:/tmp/.scannerwork",
                "-e",
                "SONAR_TOKEN",
                SONAR_SCANNER_IMAGE,
                f"-Dsonar.projectKey={project_key}",
                f"-Dsonar.projectName={repo_name}",
                f"-Dsonar.host.url={host_url}",
                "-Dsonar.working.directory=/tmp/.scannerwork",
                *sonar_source_args(),
            ],
            f"sonarqube-{repo_name}",
            timeout=timeout,
            env={**os.environ, "SONAR_TOKEN": token},
        )
