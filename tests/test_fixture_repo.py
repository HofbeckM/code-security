"""Tests for the synthetic fixture repository generator (offline)."""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.fixtures import fixture_repo as fx
from tests.fixtures.fixture_repo import FixtureRepo, build_fixture_repo


def _read(repo: FixtureRepo, variant: str, name: str) -> str:
    repo.checkout(variant)
    return (repo.path / name).read_text(encoding="utf-8")


def test_structure_and_branches(fixture_repo: FixtureRepo) -> None:
    branches = set(fixture_repo.git("branch", "--format=%(refname:short)").split())
    assert branches == {"main", *fx.VARIANTS[1:]}
    for name in (fx.DEPENDENCY_FILE, fx.SECRET_FILE, fx.SMELL_FILE):
        assert (fixture_repo.path / name).is_file()


def test_commit_history(fixture_repo: FixtureRepo) -> None:
    assert fixture_repo.git("rev-list", "--count", "main") == "1"
    for variant in (fx.LINE_SHIFT, fx.NEW_VULN_DEP, fx.FIXED):
        assert fixture_repo.git("rev-list", "--count", variant) == "2"
        assert fixture_repo.git(
            "merge-base", variant, "main"
        ) == fixture_repo.commit_of(fx.BASE)
    assert fixture_repo.git("rev-list", "--count", fx.REGRESSED) == "3"
    assert fixture_repo.git(
        "merge-base", fx.REGRESSED, fx.FIXED
    ) == fixture_repo.commit_of(fx.FIXED)


def test_base_has_all_findings(fixture_repo: FixtureRepo) -> None:
    assert fx.vulnerable_pin() in _read(fixture_repo, fx.BASE, fx.DEPENDENCY_FILE)
    assert fx.secret_value() in _read(fixture_repo, fx.BASE, fx.SECRET_FILE)


def test_line_shift_moves_lines_only(fixture_repo: FixtureRepo) -> None:
    for name in (fx.DEPENDENCY_FILE, fx.SECRET_FILE, fx.SMELL_FILE):
        base = _read(fixture_repo, fx.BASE, name).splitlines()
        shifted = _read(fixture_repo, fx.LINE_SHIFT, name).splitlines()
        assert len(shifted) > len(base)
        assert [line for line in shifted if line in base] != []
        assert all(line in shifted for line in base)
    base_secret = _read(fixture_repo, fx.BASE, fx.SECRET_FILE).splitlines()
    shifted_secret = _read(fixture_repo, fx.LINE_SHIFT, fx.SECRET_FILE).splitlines()
    key_line = next(line for line in base_secret if fx.secret_value() in line)
    assert shifted_secret.index(key_line) != base_secret.index(key_line)


def test_new_vuln_dep_adds_dependency(fixture_repo: FixtureRepo) -> None:
    pins = _read(fixture_repo, fx.NEW_VULN_DEP, fx.DEPENDENCY_FILE)
    assert fx.vulnerable_pin() in pins
    assert fx.second_vulnerable_pin() in pins
    assert fx.secret_value() in _read(fixture_repo, fx.NEW_VULN_DEP, fx.SECRET_FILE)


def test_fixed_removes_findings(fixture_repo: FixtureRepo) -> None:
    pins = _read(fixture_repo, fx.FIXED, fx.DEPENDENCY_FILE)
    assert fx.fixed_pin() in pins
    assert fx.vulnerable_pin() not in pins
    assert fx.secret_value() not in _read(fixture_repo, fx.FIXED, fx.SECRET_FILE)
    assert "def handle" in _read(fixture_repo, fx.FIXED, fx.SMELL_FILE)


def test_regressed_reintroduces_findings(fixture_repo: FixtureRepo) -> None:
    assert fx.vulnerable_pin() in _read(fixture_repo, fx.REGRESSED, fx.DEPENDENCY_FILE)
    assert fx.secret_value() in _read(fixture_repo, fx.REGRESSED, fx.SECRET_FILE)


def test_generation_is_reproducible(tmp_path) -> None:
    first = build_fixture_repo(tmp_path / "a")
    second = build_fixture_repo(tmp_path / "b")
    for variant in fx.VARIANTS:
        assert first.commit_of(variant) == second.commit_of(variant)


def test_secret_not_literal_in_generator_source() -> None:
    source = Path(fx.__file__).read_text(encoding="utf-8")
    assert fx.secret_value() not in source
    assert fx.vulnerable_pin() not in source


def test_secret_is_not_an_allowlisted_documentation_key() -> None:
    """The default Gitleaks rule skips values ending in ``EXAMPLE``."""
    value = fx.secret_value()
    assert re.fullmatch(r"AKIA[A-Z2-7]{16}", value)
    assert not value.endswith("EXAMPLE")


GITLEAKS_IMAGE = "zricethezav/gitleaks:v8.30.1"  # same version as the scanner image


def _docker_image_available(image: str) -> bool:
    if shutil.which("docker") is None:
        return False
    probe = subprocess.run(
        ["docker", "image", "inspect", image], capture_output=True, check=False
    )
    return probe.returncode == 0


def _gitleaks_rules(repo: FixtureRepo, variant: str) -> list[str]:
    repo.checkout(variant)
    result = subprocess.run(
        [
            "docker", "run", "--rm", "--network", "none",
            "-v", f"{repo.path}:/r:ro", GITLEAKS_IMAGE,
            "detect", "--source", "/r", "--no-git", "--redact",
            "--report-format", "json", "--report-path", "-",
            "--no-banner", "--log-level", "error",
        ],
        capture_output=True,
        text=True,
        check=False,
    )  # fmt: skip
    return [item["RuleID"] for item in json.loads(result.stdout or "[]")]


@pytest.mark.skipif(
    not _docker_image_available(GITLEAKS_IMAGE),
    reason="Gitleaks image not available locally",
)
def test_gitleaks_detects_secret_only_where_expected(
    fixture_repo: FixtureRepo,
) -> None:
    for variant in (fx.BASE, fx.LINE_SHIFT, fx.NEW_VULN_DEP, fx.REGRESSED):
        assert _gitleaks_rules(fixture_repo, variant) == ["aws-access-token"]
    assert not _gitleaks_rules(fixture_repo, fx.FIXED)
