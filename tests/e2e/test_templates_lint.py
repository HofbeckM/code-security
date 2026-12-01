"""Lints the GitHub workflow template with actionlint (image pinned by digest).

Not part of the normal test run (needs Docker and the image):

    .venv/bin/python -m pytest -m e2e tests/e2e/test_templates_lint.py
"""

import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.e2e

ACTIONLINT = (
    "rhysd/actionlint:1.7.12"
    "@sha256:b1934ee5f1c509618f2508e6eb47ee0d3520686341fec936f3b79331f9315667"
)
GITHUB_TEMPLATES = Path(__file__).resolve().parents[2] / "templates" / "github"


def test_github_templates_pass_actionlint():
    workflows = sorted(p.name for p in GITHUB_TEMPLATES.glob("*.yml"))
    assert workflows
    result = subprocess.run(
        [
            "docker", "run", "--rm", "--network", "none",
            "-v", f"{GITHUB_TEMPLATES}:/repo:ro", "-w", "/repo",
            ACTIONLINT, "-no-color", *workflows,
        ],
        capture_output=True,
        text=True,
        check=False,
    )  # fmt: skip
    assert result.returncode == 0, result.stdout + result.stderr
