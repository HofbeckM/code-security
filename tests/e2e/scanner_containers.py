"""Real scanner containers shared by the end-to-end tests.

Starts three throwaway containers under the names the Docker executor expects
(``trivy_scanner``, ``osv_scanner``, ``gitleaks_scanner``) on a shared
repos/reports folder pair and removes them afterwards. Leftovers of an
aborted run (marked with the label ``codeanalytics.e2e``) are removed first;
the run refuses to start if containers of these names exist without the label
(they belong to somebody else). The vulnerability databases are
downloaded once into named volumes (``scanner-e2e-*``) and reused.

The default images are the project's own hardened images, built from
``scanners/*/Dockerfile`` (the layer cache makes later runs quick) and started
as UID/GID 1000 like docker-compose.yml does; the caches are the writable
volumes of those images. Environment: ``E2E_TRIVY_IMAGE``, ``E2E_OSV_IMAGE``,
``E2E_GITLEAKS_IMAGE`` select other images with the same layout;
``E2E_UPSTREAM_IMAGES=1`` runs the pinned upstream images as root instead.
"""

import os
import re
import shutil
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.fixtures.fixture_repo import fixed_pin

ROOT = Path(__file__).resolve().parents[2]
OSV_IMAGE = (
    "ghcr.io/google/osv-scanner:v2.7.1"
    "@sha256:a70ffffc2bfd33482953e5d6b64c6fcdb30239717a07b0f0d3ab2859ce3e4cde"
)


SCANNERS = {
    # container name: (scanner folder, build context relative to the root)
    "trivy_scanner": ("trivy", "scanners/trivy"),
    "osv_scanner": ("osv", "."),
    "gitleaks_scanner": ("gitleaks", "scanners/gitleaks"),
}
UPSTREAM = os.getenv("E2E_UPSTREAM_IMAGES") == "1"
SCANNER_USER = "1000:1000"
IMAGE_VARIABLES = {
    "trivy_scanner": "E2E_TRIVY_IMAGE",
    "osv_scanner": "E2E_OSV_IMAGE",
    "gitleaks_scanner": "E2E_GITLEAKS_IMAGE",
}
# volume and mount point of the database caches (hardened images, UID 1000)
CACHES = {
    "trivy_scanner": ("scanner-e2e-trivy-cache-uid1000", "/cache/trivy"),
    "osv_scanner": ("scanner-e2e-osv-cache-uid1000", "/cache/osv-scanner"),
}
# the upstream images keep their caches below the home of root
UPSTREAM_CACHES = {
    "trivy_scanner": ("scanner-e2e-trivy-cache", "/root/.cache/trivy"),
    "osv_scanner": ("scanner-e2e-osv-cache", "/root/.cache/osv-scanner"),
}


def pinned_base_image(scanner: str) -> str:
    """The ``FROM`` image (with digest) of a scanner Dockerfile of the project."""
    text = (ROOT / "scanners" / scanner / "Dockerfile").read_text(encoding="utf-8")
    match = re.search(r"^FROM\s+(\S+@sha256:[0-9a-f]{64})", text, re.MULTILINE)
    assert match, scanner
    return match.group(1)


def image_for(name: str) -> str:
    """Image of a scanner container: override, upstream or the project's own."""
    override = os.getenv(IMAGE_VARIABLES[name])
    if override:
        return override
    scanner, context = SCANNERS[name]
    if UPSTREAM:
        return OSV_IMAGE if name == "osv_scanner" else pinned_base_image(scanner)
    tag = f"codeanalytics-e2e/{scanner}:local"
    docker("build", "-q", "-f", f"scanners/{scanner}/Dockerfile", "-t", tag, context)
    return tag


OWN_LABEL = "codeanalytics.e2e"


def _taken_by_others() -> list[str]:
    """Names in use; removes the ones an aborted run of the tests left behind."""
    others = []
    for name in SCANNERS:
        found = docker(
            "inspect", "--format", f'{{{{index .Config.Labels "{OWN_LABEL}"}}}}',
            name, check=False,
        )  # fmt: skip
        if found.returncode != 0:
            continue
        if found.stdout.strip() == "scanner":
            docker("rm", "-f", name)
        else:
            others.append(name)
    return others


def docker(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", *args],
        capture_output=True,
        text=True,
        check=check,
        timeout=900,
        cwd=ROOT,
    )


def docker_available() -> bool:
    try:
        # A formatted response checks the daemon without enumerating client
        # plugins, which can stall when WSL discovers Windows Desktop plugins.
        return (
            docker("info", "--format", "{{.ServerVersion}}", check=False).returncode
            == 0
        )
    except (OSError, subprocess.TimeoutExpired):
        return False


def prime_databases(repos: Path) -> None:
    """Prepare both database caches before any network-free PR comparison."""
    docker("exec", "trivy_scanner", "trivy", "image", "--download-db-only")
    seed = repos / ".osv-cache-seed"
    seed.mkdir()
    (seed / "requirements.txt").write_text(fixed_pin() + "\n", encoding="utf-8")
    try:
        result = docker(
            "exec", "osv_scanner", "/osv-scanner", "scan", "source",
            "--offline-vulnerabilities", "--download-offline-databases",
            "--format", "json", "--lockfile", "/scan/.osv-cache-seed/requirements.txt",
            check=False,
        )  # fmt: skip
        # A seed package can gain advisories; findings are a successful scan.
        if result.returncode not in (0, 1):
            raise RuntimeError(f"OSV cache priming failed: {result.stderr}")
    finally:
        shutil.rmtree(seed)


@contextmanager
def scanner_workspace(root: Path) -> Iterator[SimpleNamespace]:
    """Scanner containers on a shared repos/reports folder pair below ``root``."""
    if not docker_available():
        pytest.skip("no Docker daemon")
    repos, reports = root / "repos", root / "reports"
    repos.mkdir()
    reports.mkdir(mode=0o777)
    reports.chmod(0o777)
    taken = _taken_by_others()
    if taken:
        pytest.fail(f"containers already exist (stop them first): {taken}")
    try:
        caches = UPSTREAM_CACHES if UPSTREAM else CACHES
        for name in SCANNERS:
            cache = caches.get(name)
            volumes = ["-v", f"{cache[0]}:{cache[1]}"] if cache else []
            user = [] if UPSTREAM else ["--user", SCANNER_USER]
            docker(
                "run", "-d", "--name", name, "--label", f"{OWN_LABEL}=scanner",
                "--entrypoint", "tail", *user,
                "-v", f"{reports}:/reports", "-v", f"{repos}:/scan:ro",
                *volumes, image_for(name), "-f", "/dev/null",
            )  # fmt: skip
        prime_databases(repos)
        yield SimpleNamespace(repos=repos, reports=reports)
    finally:
        for name in SCANNERS:
            if name == "trivy_scanner":
                docker("exec", name, "sh", "-c", "rm -rf /reports/*", check=False)
            docker("rm", "-f", name, check=False)
