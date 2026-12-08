"""End-to-end test of the pull request gate with real scanner containers.

Runs the Docker executor against Trivy, OSV-Scanner and Gitleaks on a
synthetic repository (tests/fixtures/fixture_repo.py); nothing else is
scanned. Not part of the normal test run:

    .venv/bin/python -m pytest -m e2e tests/e2e/test_pr_gate.py

The scanner containers and their images are described in
``scanner_containers.py``.
"""

# pylint: disable=protected-access,redefined-outer-name

import json
import shutil

import pytest

from scripts import baseline_gate, scan
from tests.e2e.scanner_containers import scanner_workspace
from tests.fixtures.fixture_repo import (
    LINE_SHIFT,
    NEW_VULN_DEP,
    SECRET_FILE,
    secret_value,
)
from tests.scan_support import prepare_docker_scan

pytestmark = pytest.mark.e2e

CONFIG = """\
global:
  scanners: [trivy, osv, gitleaks]
repositories:
  demo:
    name: demo
    url: https://example.invalid/acme/demo
"""


@pytest.fixture(scope="module", name="workspace")
def workspace_fixture(tmp_path_factory):
    """Scanner containers on a shared repos/reports folder pair."""
    with scanner_workspace(tmp_path_factory.mktemp("e2e-gate")) as workspace:
        yield workspace


@pytest.fixture(name="gate")
def gate_fixture(workspace, monkeypatch, fixture_repo, tmp_path):
    """Runs the pull request gate for a fixture variant; returns the outcome."""
    config = prepare_docker_scan(monkeypatch, tmp_path, CONFIG, workspace)
    monkeypatch.delenv("DEFECTDOJO_URL", raising=False)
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


def assert_marker_cannot_hide_secret(outcome):
    """The marker defense remains mandatory even if Trivy also finds the token."""
    assert outcome["code"] == 2
    rows = outcome["data"]["new"]
    markers = [row for row in rows if row["rule"] == baseline_gate.MARKER_RULE]
    assert len(markers) == 1
    for row in rows:
        if row not in markers:
            assert row["tool"] == "trivy"
            assert row["rule"] == "secret/aws-access-key-id"
            assert row["file"] == markers[0]["file"]
    assert secret_value() not in json.dumps(outcome["data"])


def test_an_inline_allow_marker_cannot_hide_a_new_secret(gate):
    add_secret_line(gate.repo, "  # gitleaks:allow")

    outcome = gate("e2e-marker", "pr", "--baseline-ref", "fixed")

    # Gitleaks itself honours the marker: it reports nothing for the head ...
    head = list((outcome["reports"] / "gitleaks").glob("gitleaks-*.json"))
    assert json.loads(head[0].read_text(encoding="utf-8")) == []
    # ... and the gate is red anyway, because of the marker.
    assert_marker_cannot_hide_secret(outcome)


def test_the_same_secret_without_a_marker_is_found_by_gitleaks(gate):
    add_secret_line(gate.repo, "")

    outcome = gate("e2e-secret", "pr", "--baseline-ref", "fixed")

    assert outcome["code"] == 2
    rows = outcome["data"]["new"]
    assert {row["tool"] for row in rows} == {"trivy", "gitleaks"}
    # Repo-relative, not a container path; both scanners contribute to the gate.
    assert {row["file"] for row in rows} == {"app/extra.py"}
    assert next(row for row in rows if row["tool"] == "trivy")["rule"] == (
        "secret/aws-access-key-id"
    )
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

    assert_marker_cannot_hide_secret(outcome)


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
    assert_marker_cannot_hide_secret(outcome)
