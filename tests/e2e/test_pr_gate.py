"""End-to-end test of the pull request gate with real scanner containers.

Runs the Docker executor against Trivy, OSV-Scanner and Gitleaks on a
synthetic repository (tests/fixtures/fixture_repo.py); nothing else is
scanned. Not part of the normal test run:

    .venv/bin/python -m pytest -m e2e tests/e2e/test_pr_gate.py

The test starts three throwaway containers under the names the Docker
executor expects (``trivy_scanner``, ``osv_scanner``, ``gitleaks_scanner``)
from the upstream scanner images and removes them afterwards. It refuses to
run if containers of these names already exist. The vulnerability databases
are downloaded once into named volumes (``scanner-e2e-*``) and reused.

The default images are pinned by digest: Trivy and Gitleaks use the digests
of the project's own Dockerfiles, OSV-Scanner a fixed upstream release (the
project builds its OSV image from source). Environment: ``E2E_TRIVY_IMAGE``,
``E2E_OSV_IMAGE``, ``E2E_GITLEAKS_IMAGE`` select other images (for example
the hardened images built from ``scanners/``).
"""

# pylint: disable=protected-access,redefined-outer-name

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from scripts import baseline_gate, scan, scanners
from scripts.config_manager import ConfigManager
from tests.fixtures.fixture_repo import (
    LINE_SHIFT,
    NEW_VULN_DEP,
    SECRET_FILE,
    secret_value,
)

pytestmark = pytest.mark.e2e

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
CONFIG = """\
global:
  scanners: [trivy, osv, gitleaks]
repositories:
  demo:
    name: demo
    url: https://example.invalid/acme/demo
"""


def docker(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", *args], capture_output=True, text=True, check=check, timeout=900
    )


def docker_available() -> bool:
    try:
        return docker("info", check=False).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


@pytest.fixture(scope="module", name="workspace")
def workspace_fixture(tmp_path_factory):
    """Scanner containers on a shared repos/reports folder pair."""
    if not docker_available():
        pytest.skip("no Docker daemon")
    root = tmp_path_factory.mktemp("e2e-gate")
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
        yield type("Workspace", (), {"repos": repos, "reports": reports})
    finally:
        for name in IMAGES:
            if name == "trivy_scanner":
                docker("exec", name, "sh", "-c", "rm -rf /reports/*", check=False)
            docker("rm", "-f", name, check=False)


@pytest.fixture(name="gate")
def gate_fixture(workspace, monkeypatch, fixture_repo, tmp_path):
    """Runs the pull request gate for a fixture variant; returns the outcome."""
    config_path = tmp_path / "repositories.yaml"
    config_path.write_text(CONFIG, encoding="utf-8")
    config = ConfigManager(config_path)
    for module in (scan, scanners):
        monkeypatch.setattr(module, "REPORTS_DIR", workspace.reports)
        monkeypatch.setattr(module, "REPOS_DIR", workspace.repos)
    monkeypatch.setenv("SCAN_EXECUTOR", "docker")
    monkeypatch.setenv("TRIVY_IMAGE_SCAN", "false")
    monkeypatch.delenv("HOST_PROJECT_ROOT", raising=False)
    monkeypatch.delenv("DEFECTDOJO_URL", raising=False)

    def run(project: str, variant: str, *options: str) -> dict:
        # created here, not by a container: the folder must belong to us
        (workspace.reports / project).mkdir(mode=0o777, exist_ok=True)
        (workspace.reports / project).chmod(0o777)
        fixture_repo.git("checkout", "-q", "main" if variant == "base" else variant)
        args = scan._build_parser().parse_args(
            ["--ci-pr", "--source", str(fixture_repo.path), "-p", project, *options]
        )
        code = scan._scan_ci_project(config, args)
        out = workspace.reports / project / baseline_gate.JSON_FILE
        data = json.loads(out.read_text(encoding="utf-8")) if out.is_file() else None
        return {"code": code, "data": data, "reports": workspace.reports / project}

    run.repo = fixture_repo
    yield run
    for project in workspace.repos.iterdir():
        shutil.rmtree(project, ignore_errors=True)


def test_a_new_vulnerable_dependency_turns_the_gate_red(gate):
    outcome = gate("e2e-new-dep", NEW_VULN_DEP, "--baseline-ref", "main")

    assert outcome["code"] == 2
    data = outcome["data"]
    assert data["counts"]["gating"] > 0
    assert {row["file"] for row in data["new"]} == {"requirements.txt"}
    assert {"trivy", "osv"} <= set(data["compared_tools"])
    assert all("jinja2" in row["name"].lower() for row in data["new"])


def test_a_pure_line_shift_keeps_the_gate_green(gate):
    outcome = gate("e2e-shift", LINE_SHIFT, "--baseline-ref", "main")

    assert outcome["code"] == 0
    data = outcome["data"]
    assert data["counts"]["new"] == 0
    assert {"trivy", "osv", "gitleaks"} <= set(data["compared_tools"])
    # the old findings exist on both sides - the gate saw them and ignored them
    old = list((outcome["reports"] / "gitleaks").glob("gitleaks-*.json"))
    assert json.loads(old[0].read_text(encoding="utf-8"))


def test_without_a_baseline_the_gate_is_an_error(gate):
    outcome = gate("e2e-nobase", NEW_VULN_DEP, "--gate-policy", "new-only")

    assert outcome["code"] == 1
    assert outcome["data"] is None


def add_secret_line(
    repo, suffix: str, name: str = "extra.py", prefix: str = "", extra=None
) -> None:
    repo.git("checkout", "-q", "-b", "pr", "fixed")
    target = repo.path / "app" / name
    target.write_text(f'{prefix}TOKEN = "{secret_value()}"{suffix}\n', encoding="utf-8")
    for other, text in (extra or {}).items():
        (repo.path / other).write_text(text, encoding="utf-8")
    repo.git("add", "-A")
    repo.git("commit", "-q", "-m", "test: add a token")
    assert SECRET_FILE  # the fixture's own secret file is not touched


def test_an_inline_allow_marker_cannot_hide_a_new_secret(gate):
    add_secret_line(gate.repo, "  # gitleaks:allow")

    outcome = gate("e2e-marker", "pr", "--baseline-ref", "fixed")

    # Gitleaks itself honours the marker: it reports nothing for the head ...
    head = list((outcome["reports"] / "gitleaks").glob("gitleaks-*.json"))
    assert json.loads(head[0].read_text(encoding="utf-8")) == []
    # ... and the gate is red anyway, because of the marker.
    assert outcome["code"] == 2
    assert [row["rule"] for row in outcome["data"]["new"]] == [
        baseline_gate.MARKER_RULE
    ]


def test_the_same_secret_without_a_marker_is_found_by_gitleaks(gate):
    add_secret_line(gate.repo, "")

    outcome = gate("e2e-secret", "pr", "--baseline-ref", "fixed")

    assert outcome["code"] == 2
    rows = outcome["data"]["new"]
    assert [row["tool"] for row in rows] == ["gitleaks"]
    assert rows[0]["file"] == "app/extra.py"  # repo-relative, not the container path
    assert secret_value() not in json.dumps(outcome["data"])


@pytest.mark.parametrize(
    ("project", "kwargs"),
    [
        ("e2e-attr", {"extra": {".gitattributes": "*.py -diff\n"}}),
        ("e2e-binary", {"extra": {".gitattributes": "*.py binary\n"}}),
        ("e2e-plus", {"name": "extra.txt", "prefix": "++ "}),
    ],
)
def test_a_marker_cannot_be_smuggled_past_the_detector(gate, project, kwargs):
    add_secret_line(gate.repo, "  # gitleaks:allow", **kwargs)

    outcome = gate(project, "pr", "--baseline-ref", "fixed")

    assert outcome["code"] == 2
    assert [row["rule"] for row in outcome["data"]["new"]] == [
        baseline_gate.MARKER_RULE
    ]


@pytest.mark.parametrize(
    "separator",
    ["\r", "\x0c", " ", "\u0085"],
    ids=lambda sep: f"U+{ord(sep):04X}",
)
def test_a_marker_behind_a_unicode_line_break_cannot_hide_a_secret(gate, separator):
    add_secret_line(gate.repo, f"{separator}# gitleaks:allow")

    outcome = gate(f"e2e-sep-{ord(separator):04x}", "pr", "--baseline-ref", "fixed")

    head = list((outcome["reports"] / "gitleaks").glob("gitleaks-*.json"))
    assert json.loads(head[0].read_text(encoding="utf-8")) == []
    assert outcome["code"] == 2
    assert [row["rule"] for row in outcome["data"]["new"]] == [
        baseline_gate.MARKER_RULE
    ]
