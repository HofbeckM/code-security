"""Verify private local files never enter root Docker build contexts."""

import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.e2e
ROOT = Path(__file__).resolve().parents[2]


def test_root_build_context_excludes_private_local_state(tmp_path):
    """Use BuildKit's actual filtering rather than duplicate its glob rules."""
    if shutil.which("docker") is None:
        pytest.skip("Docker is unavailable")
    available = subprocess.run(
        ["docker", "info", "--format", "{{.ServerVersion}}"],
        capture_output=True,
        check=False,
        timeout=120,
    )
    if available.returncode:
        pytest.skip("Docker daemon is unavailable")
    context = tmp_path / "context"
    context.mkdir()
    shutil.copyfile(ROOT / ".dockerignore", context / ".dockerignore")
    private = (
        ".env.local",
        ".git/config",
        "data/mcp_tokens.json",
        "repos/app/settings.py",
        "reports/app/scan.json",
        "secrets/reports.htpasswd",
        "defectdojo-backups/database.dump",
        "deployment/trivy/docker/config.json",
        "config/repositories.yaml.bak",
        "deployment/certs/private.key",
        "deployment/pipeline/node/node_modules/.cache/private.json",
    )
    required = (
        "pyproject.toml",
        "uv.lock",
        "scripts/scan.py",
        "utils/helpers.py",
        "config/docker-broker.yaml",
        "deployment/certs/local-root.crt",
        "scanners/dependency-check/scripts/run-scan.sh",
        "agent/requirements.lock",
        "deployment/pipeline/node/package.json",
        "deployment/pipeline/node/package-lock.json",
        "deployment/pipeline/node/cli.js",
    )
    for relative in (*private, *required):
        target = context / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("synthetic build-context fixture\n", encoding="utf-8")
    exported = tmp_path / "exported"
    subprocess.run(
        [
            "docker", "build", "--network", "none", "--provenance=false",
            "--output", f"type=local,dest={exported}", "-f", "-", str(context),
        ],
        input="FROM scratch\nCOPY . /\n",
        text=True,
        capture_output=True,
        check=True,
        timeout=120,
    )  # fmt: skip
    assert all(not (exported / path).exists() for path in private)
    assert all((exported / path).is_file() for path in required)
