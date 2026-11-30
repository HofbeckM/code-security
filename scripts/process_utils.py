"""
Process and container helpers for the scan scripts.

Deliberately kept outside scripts/scan.py: the functions are generic
(subprocess calls, Docker container status, write permissions on the report
mount) and can therefore be imported without the orchestrator.
"""

import logging
import os
import re
import subprocess
from pathlib import Path

logger = logging.getLogger("scan-cli")

PROJECT_ROOT = Path(__file__).parent.parent

# How many output lines of a failed command are logged.
_ERROR_TAIL_LINES = 15
_ERROR_LINE_MAX = 500

# Arguments carrying credentials must not end up in the log:
# the Azure DevOps PAT is base64-encoded in the Authorization header, the
# SonarQube token is in the -Dsonar.token flag.
_SECRET_PATTERNS = (
    re.compile(r"(Authorization:\s*\S+\s+)\S+", re.IGNORECASE),
    re.compile(r"(-Dsonar\.token=)\S+"),
    re.compile(r"(://[^/\s:]+:)[^@/\s]+(?=@)"),
)


def redact(text: str) -> str:
    """Replaces credentials in a text with '***'."""
    for pattern in _SECRET_PATTERNS:
        text = pattern.sub(r"\g<1>***", text)
    return text


def host_path(path: Path | str) -> str:
    """
    Translates a path inside the container into the corresponding host path.

    If a scan itself runs in a container (arq-worker),
    "docker run -v" mounts would otherwise point nowhere: the Docker daemon
    lives on the host and does not know /workspace. HOST_PROJECT_ROOT is set
    for this in docker-compose.yml; without the variable (native run) the
    path is returned unchanged.
    """
    host_root = os.getenv("HOST_PROJECT_ROOT", "").strip()
    if not host_root:
        return str(path)
    try:
        relative = Path(path).relative_to(PROJECT_ROOT)
    except ValueError:
        return str(path)
    separator = "\\" if "\\" in host_root else "/"
    return separator.join([host_root.rstrip("/\\"), *relative.parts])


def run_cmd(
    cmd: list[str],
    label: str,
    timeout: int = 600,
    capture: bool = True,
    log_output_on_error: bool = True,
    discard_stderr: bool = False,
    status_out: list[int] | None = None,
    cwd: Path | str | None = None,
) -> tuple[bool, str]:
    """
    Runs a shell command and logs the result.

    log_output_on_error=False for commands whose stdout is the report itself
    (e.g. OSV): they return exit != 0 when there are findings, and the log
    would otherwise fill up with JSON fragments.

    discard_stderr=True drops stderr instead of merging it into the output
    (stdout is still captured) - for programs that print the report to stdout
    and warnings to stderr.

    status_out: if given, the exit code is appended (for callers that must tell
    apart specific exit codes). cwd: working directory of the program.
    """
    logger.info("[%s] %s", label, redact(" ".join(cmd)))
    stream_options: dict = (
        {"stdout": subprocess.PIPE, "stderr": subprocess.DEVNULL}
        if discard_stderr
        else {"capture_output": capture}
    )
    try:
        result = subprocess.run(
            cmd,
            **stream_options,
            text=True,
            # Without an explicit encoding Python decodes with the system locale
            # (cp1252 on Windows) and chokes on the scanners' UTF-8 JSON.
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
            cwd=cwd,
        )
        if status_out is not None:
            status_out.append(result.returncode)
        output = (result.stdout or "") + (result.stderr or "")
        ok = result.returncode == 0
        if ok:
            logger.info("[%s] OK", label)
        else:
            # Many scanners return exit code != 0 when there are findings
            logger.warning("[%s] Exit %d", label, result.returncode)
            # Without the last output lines a failure cannot be diagnosed
            # from the log - only the exit code would be visible.
            if log_output_on_error:
                tail = [line for line in output.strip().splitlines() if line.strip()]
                for line in tail[-_ERROR_TAIL_LINES:]:
                    logger.warning("[%s] > %s", label, redact(line[:_ERROR_LINE_MAX]))
        return ok, output
    except subprocess.TimeoutExpired:
        logger.exception("[%s] Timeout after %ds", label, timeout)
        return False, "TIMEOUT"
    except FileNotFoundError as exc:
        logger.exception("[%s] Command not found", label)
        return False, str(exc)


def ensure_container_running(container: str) -> bool:
    """Checks whether a Docker container is running."""
    ok, out = run_cmd(
        ["docker", "inspect", "-f", "{{.State.Running}}", container],
        f"check-{container}",
        timeout=10,
    )
    return ok and "true" in out.lower()


def ensure_shared_dir(path: Path) -> None:
    """
    Ensures that a bind-mount directory can be entered by unprivileged
    containers.

    If repos/ or reports/ are set to 0700, osv_scanner (UID 100) and
    dependency_check_scanner (UID 1000) already fail to enter them - trivy and
    gitleaks keep running as root and mask the error, so the run then looks
    partially successful.
    """
    path.mkdir(parents=True, exist_ok=True)
    mode = path.stat().st_mode & 0o777
    if mode & 0o055 != 0o055:
        try:
            path.chmod(mode | 0o055)
            logger.info("Added permissions on %s (was %o)", path, mode)
        except OSError as exc:
            logger.warning("Cannot adjust permissions on %s: %s", path, exc)


def ensure_report_dir_writable(container: str, repo_name: str) -> None:
    """
    Makes /reports/<repo> writable inside the container.

    Scanners like Dependency-Check run unprivileged (UID 1000), but the
    report directory is created on the host side and is owned by root there.
    The container then fails with "mkdir: Permission denied" and produces no
    report. The fix runs once as root inside the container itself so that it
    works on Windows as well as on Linux (os.chmod does not reach through the
    bind mount on Windows hosts).
    """
    make_writable_dirs(container, [f"/reports/{repo_name}"])


def run_as_root(
    container: str, command: list[str], name: str, timeout: int = 30
) -> bool:
    """Runs a command as root inside a running container (docker exec -u 0)."""
    ok, _ = run_cmd(
        ["docker", "exec", "-u", "0", container, *command], name, timeout=timeout
    )
    return ok


def make_writable_dirs(container: str, paths: list[str], timeout: int = 30) -> bool:
    """Creates directories inside a container as root and makes them writable."""
    quoted = " ".join(f"'{p}'" for p in paths)
    return run_as_root(
        container,
        ["sh", "-c", f"mkdir -p {quoted} && chmod a+rwX {quoted}"],
        f"mkdir-{container}",
        timeout,
    )
