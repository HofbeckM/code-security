"""
Isolation of pipeline runs (--ci, --ci-pr).

A pipeline run must never see results, files or credentials of another run:

- a per-project lock serializes runs that share ``reports/<project>`` and
  ``repos/<project>``;
- the report directory is emptied before the scans and the reports of
  scanners that did not succeed are removed afterwards, so that only a
  scanner that really ran counts as complete;
- the checkout is made visible to the scanners as ``repos/<project>`` (always
  a copy, never a link: Trivy scans nothing through a link as its root) and is
  removed again after the run, whatever its outcome (the reports stay);
- in pull request runs the write credentials of the ticket trackers are
  removed from the process environment and the scanner configuration files of
  the scanned repository are not copied.
"""

import contextlib
import os
import shutil
import subprocess
import tarfile
import tempfile
import time
from collections.abc import Callable, Iterator
from pathlib import Path

import dotenv

from utils.helpers import setup_logging

try:
    import fcntl
except ImportError:  # pragma: no cover - not available on Windows
    fcntl = None

logger = setup_logging("ci-workspace")

LOCK_TIMEOUT = float(os.getenv("CI_LOCK_TIMEOUT", "3600"))

# Credentials that allow writing to a ticket tracker. They are not needed to
# scan and must not be inherited by scanner or build programs of a pull
# request run.
WRITE_CREDENTIALS = (
    "DEFECTDOJO_API_KEY",
    "FARADAY_PASSWORD",
    "FARADAY_API_KEY",
    "GITHUB_ISSUES_TOKEN",
    "GITHUB_TOKEN",
)

# Pull request runs also lose the NVD API key: they never need it, because the
# Dependency-Check data comes from the mirror or the cache of the installation.
PR_REMOVED_SECRETS = (*WRITE_CREDENTIALS, "NVD_API_KEY")

# Scanner configuration and allow-list files. A pull request could add one to
# silence its own findings, so the pull request copy of the checkout does not
# contain them; the central configuration of the installation applies.
SCANNER_CONFIG_FILES = frozenset(
    {
        ".gitleaksignore",
        ".gitleaks.toml",
        "gitleaks.toml",
        ".trivyignore",
        ".trivyignore.yaml",
        ".trivyignore.yml",
        "trivy.yaml",
        "trivy.yml",
        "trivy-secret.yaml",
        "osv-scanner.toml",
        ".osv-scanner.toml",
        "suppressions.xml",
        "dependency-check-suppressions.xml",
        "dependency-check-suppression.xml",
        "sonar-project.properties",
    }
)

STAGED_MARKER_PREFIX = ".ci-staged-"


class CiLockError(RuntimeError):
    """Another pipeline run of the same project did not finish in time."""


@contextlib.contextmanager
def project_lock(
    reports_dir: Path, project: str, timeout: float | None = None
) -> Iterator[None]:
    """Exclusive lock for the pipeline runs of one project."""
    if fcntl is None:  # pragma: no cover
        logger.warning("No file locking on this platform - runs are not serialized")
        yield
        return
    deadline = time.monotonic() + (LOCK_TIMEOUT if timeout is None else timeout)
    reports_dir.mkdir(parents=True, exist_ok=True)
    with open(reports_dir / f".ci-{project}.lock", "a", encoding="utf-8") as handle:
        while True:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise CiLockError(
                        f"another pipeline run of '{project}' is still active"
                    ) from None
                time.sleep(0.2)
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def _remove_files(directory: Path) -> bool:
    """Deletes all files below a directory; the directories stay (they may
    belong to a container user)."""
    ok = True
    for path in sorted(directory.rglob("*"), reverse=True):
        if path.is_dir() and not path.is_symlink():
            continue
        try:
            path.unlink()
        except OSError as exc:
            logger.error("Cannot remove %s: %s", path, exc)
            ok = False
    return ok


def reset_reports(report_dir: Path) -> bool:
    """Empties the report directory: a run only sees its own reports."""
    if not report_dir.is_dir():
        return True
    return _remove_files(report_dir)


def discard_unsuccessful(report_dir: Path, scans: dict[str, bool | None]) -> bool:
    """
    Removes the reports of every scanner that did not succeed in this run.

    Whatever a failed or skipped scanner left behind (partial files) must not
    make it count as complete.
    """
    ok = True
    for key, success in scans.items():
        if success is True:
            continue
        directory = report_dir / key.removesuffix("_scan")
        if directory.is_dir():
            ok = _remove_files(directory) and ok
    return ok


def _guard_dotenv() -> None:
    """
    Keeps ``load_dotenv`` from bringing the write credentials back.

    Several modules read ``.env`` when they are imported, and some are
    imported lazily, after the credentials were removed.
    """
    original = dotenv.load_dotenv
    if getattr(original, "keeps_write_credentials_out", False):
        return

    def guarded(*args, **kwargs):
        loaded = original(*args, **kwargs)
        for name in PR_REMOVED_SECRETS:
            os.environ.pop(name, None)
        return loaded

    guarded.keeps_write_credentials_out = True
    dotenv.load_dotenv = guarded


def scrub_write_credentials() -> list[str]:
    """Removes the tracker write credentials and the NVD key from this process."""
    _guard_dotenv()
    removed = [name for name in PR_REMOVED_SECRETS if os.environ.pop(name, None)]
    for name in removed:
        logger.warning(
            "%s is ignored in pull request mode (removed from the environment)", name
        )
    return removed


def _make_readable(root: Path) -> None:
    """Containers run as other users; the copy must be readable for them."""
    for path in [root, *root.rglob("*")]:
        if path.is_symlink():
            continue
        mode = path.stat().st_mode
        path.chmod(mode | (0o555 if path.is_dir() else 0o444))


def _config_filter(source: Path) -> Callable[[str, list[str]], set[str]]:
    def ignore(directory: str, names: list[str]) -> set[str]:
        hits = {n for n in names if n.lower() in SCANNER_CONFIG_FILES}
        for name in sorted(hits):
            shown = (Path(directory) / name).relative_to(source)
            logger.warning(
                "Ignored scanner configuration of the scanned repository "
                "(the central configuration applies): %s",
                shown,
            )
        return hits

    return ignore


def stage_source(
    repos_dir: Path, project: str, source: Path, *, sanitize: bool
) -> bool:
    """
    Makes the checkout visible to the scanners as repos/<project>.

    The scanners get a copy, never a link. Trivy does not enter a link given as
    its root and reports no finding at all, and containers cannot follow a link
    to the host. A copy also lets sanitize leave out the scanner configuration
    files of the repository. The folder is a plain directory for every executor
    (read-only root, tmpfs and bind mounts alike).
    An existing link or a copy made by an earlier run is replaced; any other
    directory is never touched.
    """
    source = source.resolve()
    target = repos_dir.resolve() / project
    if source.is_relative_to(target):
        logger.error("Source %s is inside the staging destination %s", source, target)
        return False
    repos_dir.mkdir(parents=True, exist_ok=True)
    target = repos_dir / project
    marker = repos_dir / f"{STAGED_MARKER_PREFIX}{project}"
    if target.is_symlink():
        target.unlink()
    elif target.exists():
        if not marker.exists():
            logger.error("%s exists and is not a link - refusing to replace it", target)
            return False
        shutil.rmtree(target)
    marker.unlink(missing_ok=True)
    ignore_configs = _config_filter(source) if sanitize else None
    excluded = repos_dir.resolve() if source != repos_dir.resolve() else target

    def ignore(directory: str, names: list[str]) -> set[str]:
        hits = ignore_configs(directory, names) if ignore_configs else set()
        # A self-scan stages the checkout under its own repos/ directory.
        # Never copy that directory back into itself (or include other clones).
        hits.update(name for name in names if Path(directory) / name == excluded)
        return hits

    shutil.copytree(
        source,
        target,
        symlinks=True,
        ignore=ignore,
    )
    _make_readable(target)
    marker.touch()
    return True


def stage_revision(repos_dir: Path, project: str, git_dir: Path, revision: str) -> bool:
    """
    Exports a commit (the merge base of a pull request) as repos/<project>.

    ``git archive`` leaves the checkout and its metadata untouched; the export
    goes through ``stage_source`` like a pull request copy, so the scanner
    configuration files of the old tree are left out as well.
    """
    with tempfile.TemporaryDirectory(prefix="ci-revision-") as tmp:
        tree = Path(tmp) / "tree"
        tree.mkdir()
        try:
            with subprocess.Popen(
                ["git", "-C", str(git_dir), "archive", "--format=tar", revision],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            ) as proc:
                with tarfile.open(fileobj=proc.stdout, mode="r|") as archive:
                    archive.extractall(tree, filter="data")
                _, error = proc.communicate()
                if proc.returncode:
                    logger.error("git archive failed: %s", error.decode().strip())
                    return False
        except (OSError, tarfile.TarError):
            logger.exception("The revision %s could not be exported", revision)
            return False
        return stage_source(repos_dir, project, tree, sanitize=True)


def unstage(repos_dir: Path, project: str) -> None:
    """Removes a link or copy made by ``stage_source`` (never other folders)."""
    target = repos_dir / project
    marker = repos_dir / f"{STAGED_MARKER_PREFIX}{project}"
    if target.is_symlink():
        target.unlink()
    elif target.is_dir() and marker.exists():
        shutil.rmtree(target, ignore_errors=True)
    marker.unlink(missing_ok=True)


@contextlib.contextmanager
def staged_for_run(repos_dir: Path, project: str) -> Iterator[None]:
    """Removes the link or copy of the checkout when the run ends (or fails)."""
    try:
        yield
    finally:
        unstage(repos_dir, project)
