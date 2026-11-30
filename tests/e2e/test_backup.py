"""End-to-end test of scripts/backup.sh against a throwaway DefectDojo.

Backs up a populated instance (database and uploaded files), starts a fresh
instance, restores into it, and compares the findings and the media files.
Also covers the safety properties: restrictive permissions, no valid backup
after an abort, and no restore (not even into a fresh instance) without ``--yes``.

    .venv/bin/python -m pytest -m e2e tests/e2e/test_backup.py -v
"""

# pylint: disable=redefined-outer-name

import os
import signal
import stat
import subprocess
import time
from datetime import date
from pathlib import Path

import pytest

from tests.e2e.defectdojo import PROJECT, DefectDojoApi, defectdojo_instance

pytestmark = pytest.mark.e2e

SCRIPT = Path(__file__).parents[2] / "scripts" / "backup.sh"
DB_CONTAINER = f"{PROJECT}-postgres-1"
MEDIA_CONTAINER = f"{PROJECT}-uwsgi-1"
FINDING_TITLES = ["First Finding", "Second Finding", "Third Finding"]
EVIDENCE = b"synthetic evidence file\n"
# Delays the media step so that a signal arrives while a backup is half done.
SLOW_DOCKER = """\
#!/bin/sh
case "$*" in
*" tar "*) sleep 60 ;;
esac
exec docker "$@"
"""


def _env(backup_dir: Path, docker: str = "docker") -> dict[str, str]:
    return {
        **os.environ,
        "DD_BACKUP_DIR": str(backup_dir),
        "DD_BACKUP_DB_CONTAINER": DB_CONTAINER,
        "DD_BACKUP_MEDIA_CONTAINER": MEDIA_CONTAINER,
        "DD_BACKUP_DOCKER": docker,
    }


def _run(env: dict[str, str], *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["sh", str(SCRIPT), *args],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )


def _populate(api: DefectDojoApi) -> None:
    """A product with three findings, one of them with an uploaded file."""
    today = date.today().isoformat()
    prod_type = api.request("POST", "/product_types/", json={"name": "Backup"}).json()
    product = api.request(
        "POST",
        "/products/",
        json={
            "name": "backup-demo",
            "description": "demo",
            "prod_type": prod_type["id"],
        },
    ).json()
    engagement = api.request(
        "POST",
        "/engagements/",
        json={
            "name": "main",
            "product": product["id"],
            "target_start": today,
            "target_end": today,
        },
    ).json()
    test_type = api.request(
        "POST", "/test_types/", json={"name": "Backup", "static_tool": True}
    ).json()
    test = api.request(
        "POST",
        "/tests/",
        json={
            "engagement": engagement["id"],
            "test_type": test_type["id"],
            "title": "t",
            "target_start": f"{today}T00:00:00Z",
            "target_end": f"{today}T00:00:00Z",
        },
    ).json()
    ids = []
    for title in FINDING_TITLES:
        finding = api.request(
            "POST",
            "/findings/",
            json={
                "title": title,
                "severity": "High",
                "numerical_severity": "S1",
                "description": "synthetic",
                "test": test["id"],
                "found_by": [test_type["id"]],
                "active": True,
                "verified": False,
                "date": today,
            },
        ).json()
        ids.append(finding["id"])
    api.request(
        "POST",
        f"/findings/{ids[0]}/files/",
        data={"title": "evidence"},
        files={"file": ("evidence.txt", EVIDENCE)},
    )


def _titles(api: DefectDojoApi) -> list[str]:
    return sorted(f["title"] for f in api.findings("backup-demo"))


def _media() -> str:
    """Relative path and SHA-256 of every media file, sorted."""
    result = subprocess.run(
        [
            "docker",
            "exec",
            MEDIA_CONTAINER,
            "sh",
            "-c",
            "cd /app/media && find . -type f -exec sha256sum {} + | sort -k2",
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=120,
    )
    return result.stdout


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def _wait_for(predicate, seconds: float = 60.0) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.2)
    raise TimeoutError("condition not reached")


def _abort(tmp_path: Path, sig: int) -> Path:
    """Starts a backup, signals its whole process group half way, returns the dir."""
    slow = tmp_path / "slow-docker.sh"
    slow.write_text(SLOW_DOCKER, encoding="utf-8")
    slow.chmod(0o700)
    target = tmp_path / f"aborted-{sig}"
    process = subprocess.Popen(  # pylint: disable=consider-using-with
        ["sh", str(SCRIPT)],
        env=_env(target, str(slow)),
        start_new_session=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    _wait_for(lambda: any(target.glob(".partial-*/database.dump")))
    os.killpg(process.pid, sig)
    process.wait(timeout=60)
    assert process.returncode != 0
    return target


def test_backup_and_restore_into_fresh_instance(tmp_path):
    backups = tmp_path / "backups"

    with defectdojo_instance() as source:
        _populate(source.admin)
        titles = _titles(source.admin)
        media = _media()
        assert titles == sorted(FINDING_TITLES)
        assert media.strip(), "no media file was uploaded"

        # aborted runs leave nothing that looks like a backup
        for sig in (signal.SIGTERM, signal.SIGKILL):
            target = _abort(tmp_path, sig)
            assert not list(target.glob("defectdojo-*"))
        assert not list((tmp_path / f"aborted-{signal.SIGTERM}").glob(".partial-*"))

        created = _run(_env(backups))
        assert created.returncode == 0, created.stderr
        (backup,) = backups.glob("defectdojo-*")
        assert not list(backups.glob(".partial-*"))

        # owner-only permissions on the directories and every file
        assert _mode(backups) == 0o700
        assert _mode(backup) == 0o700
        files = sorted(path.name for path in backup.iterdir())
        assert files == ["SHA256SUMS", "database.dump", "media.tar"]
        for path in backup.iterdir():
            assert _mode(path) == 0o600, path

        # a populated instance is not overwritten without --yes either
        refused = _run(_env(backups), "restore", str(backup))
        assert refused.returncode != 0
        assert "--yes" in refused.stderr
        assert _titles(source.admin) == titles

    with defectdojo_instance() as fresh:
        assert _titles(fresh.admin) == []
        # even an empty-looking instance is not touched without --yes
        refused = _run(_env(backups), "restore", str(backup))
        assert refused.returncode != 0
        assert "--yes" in refused.stderr
        assert _titles(fresh.admin) == []

        restored = _run(_env(backups), "restore", str(backup), "--yes")
        assert restored.returncode == 0, restored.stderr

        # the restored database carries the old admin token
        restored_api = DefectDojoApi(fresh.url, source.admin_key)
        assert _titles(restored_api) == titles
        assert _media() == media

        confirmed = _run(_env(backups), "restore", str(backup), "--yes")
        assert confirmed.returncode == 0, confirmed.stderr
        assert _titles(restored_api) == titles


def test_restore_rejects_a_damaged_backup(tmp_path):
    backup = tmp_path / "defectdojo-damaged"
    backup.mkdir()
    (backup / "database.dump").write_bytes(b"x")
    (backup / "media.tar").write_bytes(b"x")
    (backup / "SHA256SUMS").write_text(f"{'0' * 64}  database.dump\n", encoding="utf-8")
    result = _run(_env(tmp_path), "restore", str(backup), "--yes")
    assert result.returncode != 0
    assert "checksum" in result.stderr
