"""Secret-scan exclusions must not hide live environment files."""

import re
import tomllib
from pathlib import Path

import pytest

CONFIG = Path(__file__).resolve().parents[1] / "scanners/gitleaks/config/gitleaks.toml"


@pytest.mark.parametrize("name", [".env", ".env.local", "web/.env", "web/.env.local"])
def test_real_environment_files_are_not_path_allowlisted(name):
    config = tomllib.loads(CONFIG.read_text(encoding="utf-8"))
    assert not any(re.search(pattern, name) for pattern in config["allowlist"]["paths"])


@pytest.mark.parametrize("name", [".env.example", ".env.template", "web/.env.example"])
def test_environment_templates_keep_their_documentation_exclusion(name):
    config = tomllib.loads(CONFIG.read_text(encoding="utf-8"))
    assert any(re.search(pattern, name) for pattern in config["allowlist"]["paths"])
