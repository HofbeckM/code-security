"""Tests for scripts/backup.sh with a recording stand-in for docker (no Docker)."""

import os
import re
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[1] / "scripts" / "backup.sh"
# Answers every query as "empty instance": zero tables, zero findings, no files.
FAKE_DOCKER = """\
#!/bin/sh
echo "$*" >> "$FAKE_DOCKER_LOG"
case "$*" in
*psql*) echo 0 ;;
esac
"""


@pytest.fixture(name="backup")
def backup_fixture(tmp_path):
    """A complete backup directory of an empty synthetic instance."""
    directory = tmp_path / "defectdojo-synthetic"
    directory.mkdir()
    (directory / "database.dump").write_bytes(b"dump")
    (directory / "media.tar").write_bytes(b"tar")
    subprocess.run(
        ["sha256sum", "database.dump", "media.tar"],
        cwd=directory,
        check=True,
        stdout=(directory / "SHA256SUMS").open("w"),
    )
    return directory


def run_restore(tmp_path, backup, *extra):
    docker = tmp_path / "fake-docker"
    docker.write_text(FAKE_DOCKER, encoding="utf-8")
    docker.chmod(0o755)
    log = tmp_path / "docker.log"
    log.touch()
    env = {
        **os.environ,
        "DD_BACKUP_DOCKER": str(docker),
        "FAKE_DOCKER_LOG": str(log),
    }
    result = subprocess.run(
        ["sh", str(SCRIPT), "restore", str(backup), *extra],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    return result, log.read_text(encoding="utf-8")


def test_restore_without_yes_is_refused_even_for_an_empty_instance(tmp_path, backup):
    result, calls = run_restore(tmp_path, backup)

    assert result.returncode != 0
    assert "--yes" in result.stderr
    assert "pg_restore" not in calls and "-delete" not in calls


def test_restore_with_yes_replaces_database_and_media(tmp_path, backup):
    result, calls = run_restore(tmp_path, backup, "--yes")

    assert result.returncode == 0, result.stderr
    assert "pg_restore" in calls and "-delete" in calls


def test_the_default_backup_directory_is_not_tracked_by_git():
    default = re.search(r"DD_BACKUP_DIR:-\./([\w-]+)", SCRIPT.read_text()).group(1)

    checked = subprocess.run(
        ["git", "check-ignore", "-q", f"{default}/defectdojo-x/database.dump"],
        cwd=SCRIPT.parents[1],
        check=False,
    )

    assert checked.returncode == 0, default
