"""Shared pytest fixtures."""

from pathlib import Path

import pytest

from tests.fixtures.fixture_repo import FixtureRepo, build_fixture_repo


@pytest.fixture(name="fixture_repo")
def fixture_repo_fixture(tmp_path: Path) -> FixtureRepo:
    """Provide a freshly generated synthetic repository."""
    return build_fixture_repo(tmp_path / "fixture-repo")
