"""
Tells whether a lock or requirement file lists any package.

The software-composition scanners find no package in an empty manifest, and
that is the correct result. A run must only call a scan broken when a file
that does list packages yields none. Anything that cannot be read or parsed
counts as listing packages, so that the stricter reading applies.
"""

import json
import re
from pathlib import Path

import yaml

_PACKAGE_TABLE = re.compile(r"^\[\[package\]\]", re.MULTILINE)
_GEM_SPEC = re.compile(r"^ {4}\S", re.MULTILINE)
_POM_DEPENDENCY = re.compile(r"<dependency[\s>/]")
_GO_REQUIRE = re.compile(r"^\s*require\b", re.MULTILINE)


def _json(text: str):
    return json.loads(text)


def _requirements(text: str) -> bool:
    lines = (line.strip() for line in text.splitlines())
    return any(line and not line.startswith(("#", "-")) for line in lines)


def _package_lock(text: str) -> bool:
    data = _json(text)
    packages = data.get("packages")
    if isinstance(packages, dict):
        return any(key != "" for key in packages)
    return bool(data.get("dependencies"))


def _yarn_lock(text: str) -> bool:
    return any(line.strip() and not line.startswith("#") for line in text.splitlines())


def _pnpm_lock(text: str) -> bool:
    data = yaml.safe_load(text) or {}
    if data.get("packages") or data.get("snapshots"):
        return True
    importers = data.get("importers") or {}
    return any(
        entry.get(kind)
        for entry in importers.values()
        if isinstance(entry, dict)
        for kind in ("dependencies", "devDependencies", "optionalDependencies")
    )


def _pipfile_lock(text: str) -> bool:
    data = _json(text)
    return bool(data.get("default") or data.get("develop"))


def _several_packages(text: str) -> bool:
    # The project itself is listed as one package in these lock files.
    return len(_PACKAGE_TABLE.findall(text)) > 1


def _poetry_lock(text: str) -> bool:
    return bool(_PACKAGE_TABLE.search(text))


def _composer_lock(text: str) -> bool:
    data = _json(text)
    return bool(data.get("packages") or data.get("packages-dev"))


def _nuget_lock(text: str) -> bool:
    data = _json(text)
    return any(data_ for data_ in (data.get("dependencies") or {}).values())


_READERS = {
    "package-lock.json": _package_lock,
    "npm-shrinkwrap.json": _package_lock,
    "yarn.lock": _yarn_lock,
    "pnpm-lock.yaml": _pnpm_lock,
    "Pipfile.lock": _pipfile_lock,
    "poetry.lock": _poetry_lock,
    "uv.lock": _several_packages,
    "Cargo.lock": _several_packages,
    "Gemfile.lock": lambda text: bool(_GEM_SPEC.search(text)),
    "composer.lock": _composer_lock,
    "packages.lock.json": _nuget_lock,
    "go.mod": lambda text: bool(_GO_REQUIRE.search(text)),
    "pom.xml": lambda text: bool(_POM_DEPENDENCY.search(text)),
}


def lists_packages(path: Path) -> bool:
    """False only for a readable file that lists no package."""
    reader = (
        _requirements
        if path.name.startswith("requirements") and path.suffix == ".txt"
        else _READERS.get(path.name)
    )
    if reader is None:
        return True
    try:
        return reader(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, AttributeError, TypeError, yaml.YAMLError):
        return True
