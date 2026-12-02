"""Redis credentials and command dispatch of the Faraday image."""

import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
DEPLOYMENT = ROOT / "deployment" / "faraday"
ENTRYPOINT = """#!/bin/sh
set -e
if [ "$#" -gt 0 ]; then
    exec "$@"
fi
exec faraday-server --bind 0.0.0.0
"""


def test_upstream_server_and_explicit_commands_receive_the_redis_hook(tmp_path):
    entrypoint = tmp_path / "entrypoint.sh"
    entrypoint.write_text(ENTRYPOINT, encoding="utf-8")
    subprocess.run(
        [sys.executable, str(DEPLOYMENT / "patch_entrypoint.py"), str(entrypoint)],
        check=True,
    )
    text = entrypoint.read_text(encoding="utf-8")
    assert 'exec /redis-auth-entrypoint.sh "$@"' in text
    assert "exec /redis-auth-entrypoint.sh faraday-server --bind 0.0.0.0" in text


def test_unknown_upstream_entrypoint_fails_before_modification(tmp_path):
    entrypoint = tmp_path / "entrypoint.sh"
    original = ENTRYPOINT.replace("exec faraday-server", "exec unknown-server")
    entrypoint.write_text(original, encoding="utf-8")
    done = subprocess.run(
        [sys.executable, str(DEPLOYMENT / "patch_entrypoint.py"), str(entrypoint)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert done.returncode != 0
    assert "Unknown Faraday entrypoint" in done.stderr
    assert entrypoint.read_text(encoding="utf-8") == original


@pytest.mark.parametrize(
    "password", ["ordinary", "pass&word", "pass|word", "percent%26"]
)
def test_redis_password_is_written_literally_and_target_exit_is_preserved(
    tmp_path, password
):
    config = tmp_path / ".faraday" / "config" / "server.ini"
    config.parent.mkdir(parents=True)
    config.write_text(
        "[server]\n#celery_broker_url = old\ncelery_backend_url = old\n"
        "redis_session_storage = old\nunrelated = keep\n",
        encoding="utf-8",
    )
    url = f"redis://:{password}@valkey:6379/0"
    done = subprocess.run(
        [
            "bash",
            str(DEPLOYMENT / "redis-auth-entrypoint.sh"),
            sys.executable,
            "-c",
            "raise SystemExit(7)",
        ],
        env={**os.environ, "FARADAY_HOME": str(tmp_path), "REDIS_URL": url},
        check=False,
    )
    assert done.returncode == 7
    text = config.read_text(encoding="utf-8")
    for key in ("celery_broker_url", "celery_backend_url", "redis_session_storage"):
        assert f"{key} = {url}\n" in text
    assert "unrelated = keep\n" in text


def test_faraday_526_has_a_single_shared_scheduler():
    services = yaml.safe_load((ROOT / "docker-compose.yml").read_text())["services"]
    server, worker, beat = (
        services[name] for name in ("faraday", "faraday-worker", "faraday-beat")
    )
    assert server["image"] == worker["image"] == beat["image"]
    assert beat["command"][0] == "faraday-beat"
    assert beat["depends_on"]["faraday"]["condition"] == "service_healthy"
    assert beat["volumes"] == worker["volumes"]
