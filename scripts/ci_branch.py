"""
Branch binding of the main pipeline run (``--ci``).

``--ci`` writes shared state: it syncs the ticket trackers (closing tickets
that the scanned tree no longer shows) and uploads the SonarQube analysis under
the project key. A run on any other branch would overwrite that state with the
result of that branch, so ``--ci`` refuses to run unless the checked-out branch
is the configured default branch of the project. Pull request runs
(``--ci-pr``) are not bound to a branch.
"""

import argparse
import os
import subprocess
from pathlib import Path

from scripts.config_manager import ConfigManager, RepositoryConfig
from utils.helpers import setup_logging

logger = setup_logging("ci-branch")

_HEADS = "refs/heads/"
# Pipeline variables naming the ref of the run, in the order they are read.
_REF_VARIABLES = ("BUILD_SOURCEBRANCH", "GITHUB_REF")


def _normalize(ref: str) -> str:
    """``refs/heads/x`` -> ``x``; other refs (tags, pull requests) stay as given."""
    return ref[len(_HEADS) :] if ref.startswith(_HEADS) else ref


def _checkout_branch(source: Path) -> str | None:
    try:
        result = subprocess.run(
            ["git", "-C", str(source), "symbolic-ref", "--short", "-q", "HEAD"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    name = result.stdout.strip()
    return name if result.returncode == 0 and name else None


def checked_out_branch(source: Path, option: str | None) -> str | None:
    """
    The branch the run stands on: ``--branch``, then the pipeline's ref
    variable, then the checkout itself. ``None`` if none of them says.
    """
    if option:
        return _normalize(option)
    for variable in _REF_VARIABLES:
        value = os.environ.get(variable, "").strip()
        if value:
            return _normalize(value)
    return _checkout_branch(source)


def expected_branch(repo: RepositoryConfig, config: ConfigManager, found: bool) -> str:
    """The branch of the project's configuration, else the global default branch."""
    return repo.branch if found else config.global_config.default_branch


def verify_default_branch(
    args: argparse.Namespace,
    repo: RepositoryConfig,
    config: ConfigManager,
    found: bool,
) -> bool:
    """False (and the reason in the log) if a ``--ci`` run is on the wrong branch."""
    if not args.ci:
        return True
    expected = expected_branch(repo, config, found)
    actual = checked_out_branch(args.source, args.branch)
    if actual is None:
        logger.error(
            "--ci runs on branch '%s' only, but the branch of the checkout is "
            "unknown: pass --branch or run from a pipeline that sets the ref",
            expected,
        )
        return False
    if actual != expected:
        logger.error(
            "--ci runs on branch '%s' only (tracker sync and SonarQube upload "
            "under the project key), but this run is on '%s'; use --ci-pr or "
            "start the run on '%s'",
            expected,
            actual,
            expected,
        )
        return False
    return True
