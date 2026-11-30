"""Real scanner containers shared by the end-to-end tests.

Starts three throwaway containers under the names the Docker executor expects
(``trivy_scanner``, ``osv_scanner``, ``gitleaks_scanner``) from the upstream
scanner images, on a shared repos/reports folder pair, and removes them
afterwards. Refuses to run if containers of these names already exist. The
vulnerability databases are downloaded once into named volumes
(``scanner-e2e-*``) and reused.

The default images are pinned by digest: Trivy and Gitleaks use the digests
of the project's own Dockerfiles, OSV-Scanner a fixed upstream release (the
project builds its OSV image from source). Environment: ``E2E_TRIVY_IMAGE``,
``E2E_OSV_IMAGE``, ``E2E_GITLEAKS_IMAGE`` select other images (for example
the hardened images built from ``scanners/``).
"""

import os
import re
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
OSV_IMAGE = (
    "ghcr.io/google/osv-scanner:v2.2.2"
    "@sha256:fd62daecbaaed24442031574540e8af6dbaf0ab0a3e28c626bec0dd235a28346"
)


def pinned_base_image(scanner: str) -> str:
    """The ``FROM`` image (with digest) of a scanner Dockerfile of the project."""
    text = (ROOT / "scanners" / scanner / "Dockerfile").read_text(encoding="utf-8")
    match = re.search(r"^FROM\s+(\S+@sha256:[0-9a-f]{64})", text, re.MULTILINE)
    assert match, scanner
    return match.group(1)


IMAGES = {
    "trivy_scanner": os.getenv("E2E_TRIVY_IMAGE") or pinned_base_image("trivy"),
    "osv_scanner": os.getenv("E2E_OSV_IMAGE") or OSV_IMAGE,
    "gitleaks_scanner": os.getenv("E2E_GITLEAKS_IMAGE")
    or pinned_base_image("gitleaks"),
}
CACHES = {
    "trivy_scanner": ("scanner-e2e-trivy-cache", "/root/.cache/trivy"),
    "osv_scanner": ("scanner-e2e-osv-cache", "/root/.cache/osv-scanner"),
}


def docker(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", *args], capture_output=True, text=True, check=check, timeout=900
    )


def docker_available() -> bool:
    try:
        return docker("info", check=False).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


@contextmanager
def scanner_workspace(root: Path) -> Iterator[SimpleNamespace]:
    """Scanner containers on a shared repos/reports folder pair below ``root``."""
    if not docker_available():
        pytest.skip("no Docker daemon")
    repos, reports = root / "repos", root / "reports"
    repos.mkdir()
    reports.mkdir(mode=0o777)
    reports.chmod(0o777)
    taken = [
        name for name in IMAGES if docker("inspect", name, check=False).returncode == 0
    ]
    if taken:
        pytest.fail(f"containers already exist (stop them first): {taken}")
    try:
        for name, image in IMAGES.items():
            cache = CACHES.get(name)
            volumes = ["-v", f"{cache[0]}:{cache[1]}"] if cache else []
            docker(
                "run", "-d", "--name", name, "--entrypoint", "tail",
                "-v", f"{reports}:/reports", "-v", f"{repos}:/scan:ro",
                *volumes, image, "-f", "/dev/null",
            )  # fmt: skip
        # database once, so that the frozen base scan finds one
        docker("exec", "trivy_scanner", "trivy", "image", "--download-db-only")
        yield SimpleNamespace(repos=repos, reports=reports)
    finally:
        for name in IMAGES:
            if name == "trivy_scanner":
                docker("exec", name, "sh", "-c", "rm -rf /reports/*", check=False)
            docker("rm", "-f", name, check=False)
