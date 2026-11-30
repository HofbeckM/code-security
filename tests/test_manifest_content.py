"""A manifest without any dependency is not a scan failure (empty means clean)."""

import json

import pytest

from scripts import dependency_coverage
from scripts.manifest_content import lists_packages

EMPTY = {
    "requirements.txt": "# nothing here\n\n-r other.txt\n",
    "package-lock.json": json.dumps(
        {"name": "a", "lockfileVersion": 3, "packages": {"": {"name": "a"}}}
    ),
    "npm-shrinkwrap.json": json.dumps({"lockfileVersion": 1, "dependencies": {}}),
    "yarn.lock": "# yarn lockfile v1\n\n",
    "pnpm-lock.yaml": "lockfileVersion: '9.0'\nimporters:\n  .: {}\n",
    "Pipfile.lock": json.dumps({"default": {}, "develop": {}}),
    "poetry.lock": "# generated\n",
    "uv.lock": 'version = 1\n\n[[package]]\nname = "app"\nversion = "0.1"\n',
    "Cargo.lock": 'version = 3\n\n[[package]]\nname = "app"\nversion = "0.1.0"\n',
    "Gemfile.lock": "GEM\n  remote: https://rubygems.org/\n  specs:\n\nDEPENDENCIES\n",
    "composer.lock": json.dumps({"packages": [], "packages-dev": []}),
    "packages.lock.json": json.dumps({"version": 1, "dependencies": {"net9.0": {}}}),
    "go.mod": "module example.test/app\n\ngo 1.22\n",
    "pom.xml": "<project><modelVersion>4.0.0</modelVersion></project>",
}

FILLED = {
    "requirements.txt": "# c\nflask==3.0.0\n",
    "package-lock.json": json.dumps(
        {"packages": {"": {}, "node_modules/left": {"version": "1.0.0"}}}
    ),
    "npm-shrinkwrap.json": json.dumps({"dependencies": {"left": {"version": "1.0.0"}}}),
    "yarn.lock": '# yarn lockfile v1\n\nleft@^1:\n  version "1.0.0"\n',
    "pnpm-lock.yaml": "lockfileVersion: '9.0'\npackages:\n  left@1.0.0: {}\n",
    "Pipfile.lock": json.dumps({"default": {"flask": {"version": "==3.0.0"}}}),
    "poetry.lock": '[[package]]\nname = "flask"\nversion = "3.0.0"\n',
    "uv.lock": '[[package]]\nname = "app"\n\n[[package]]\nname = "flask"\n',
    "Cargo.lock": '[[package]]\nname = "app"\n\n[[package]]\nname = "serde"\n',
    "Gemfile.lock": "GEM\n  specs:\n    rack (3.0.0)\n",
    "composer.lock": json.dumps({"packages": [{"name": "a/b"}]}),
    "packages.lock.json": json.dumps(
        {"dependencies": {"net9.0": {"Left": {"resolved": "1.0.0"}}}}
    ),
    "go.mod": "module example.test/app\n\nrequire example.test/left v1.0.0\n",
    "pom.xml": "<project><dependencies><dependency/></dependencies></project>",
}


@pytest.mark.parametrize("name", sorted(EMPTY))
def test_a_manifest_without_dependencies_lists_no_package(tmp_path, name):
    path = tmp_path / name
    path.write_text(EMPTY[name], encoding="utf-8")

    assert lists_packages(path) is False


@pytest.mark.parametrize("name", sorted(FILLED))
def test_a_manifest_with_dependencies_lists_packages(tmp_path, name):
    path = tmp_path / name
    path.write_text(FILLED[name], encoding="utf-8")

    assert lists_packages(path) is True


@pytest.mark.parametrize("name", ["package-lock.json", "pnpm-lock.yaml", "go.mod"])
def test_an_unreadable_manifest_still_counts_as_scannable(tmp_path, name):
    (tmp_path / name).write_bytes(b"\xff\xfe{ not valid")

    assert lists_packages(tmp_path / name) is True


def test_a_tree_with_only_empty_manifests_has_nothing_to_scan(tmp_path):
    for name, content in EMPTY.items():
        (tmp_path / name).write_text(content, encoding="utf-8")

    assert dependency_coverage.scannable_manifests(tmp_path) == []


def test_a_real_manifest_next_to_empty_ones_is_still_expected(tmp_path):
    (tmp_path / "requirements.txt").write_text("# none\n", encoding="utf-8")
    (tmp_path / "web").mkdir()
    (tmp_path / "web/requirements.txt").write_text("flask==3.0.0\n", encoding="utf-8")

    assert dependency_coverage.scannable_manifests(tmp_path) == ["web/requirements.txt"]
