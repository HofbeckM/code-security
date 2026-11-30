"""
Detects dependency manifests that the scanners cannot resolve.

The software-composition scanners read lock files and restore artifacts. A
clean checkout that only holds the manifests (for example a project file
without the restored package assets) yields no findings for the transitive
packages, and the run still ends green. ``find_gaps`` names these manifests so
that a run can warn instead of staying silent.
"""

import json
import os
from dataclasses import dataclass
from pathlib import Path

from scripts.manifest_content import lists_packages

# Folders that never hold a project's own manifests.
_SKIPPED_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__"})
_MAX_NAMED = 5


@dataclass(frozen=True)
class Ecosystem:
    """Manifest pattern, the artifacts that resolve it and the way to get them."""

    name: str
    manifests: tuple[str, ...]  # glob patterns, matched per file name
    resolved_by: tuple[str, ...]  # paths relative to the manifest folder
    inherit: bool  # a lock file in a parent folder (workspace) also counts
    remedy: str


ECOSYSTEMS = (
    Ecosystem(
        "dotnet",
        ("*.csproj", "*.fsproj", "*.vbproj"),
        ("obj/project.assets.json", "packages.lock.json"),
        False,
        "run the package restore (or the build) before the scan",
    ),
    Ecosystem(
        "npm",
        ("package.json",),
        ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"),
        True,
        "commit the lock file or run the install before the scan",
    ),
    Ecosystem(
        "python-pipenv",
        ("Pipfile",),
        ("Pipfile.lock",),
        False,
        "commit Pipfile.lock",
    ),
    Ecosystem(
        "rust",
        ("Cargo.toml",),
        ("Cargo.lock",),
        True,
        "commit Cargo.lock",
    ),
    Ecosystem(
        "ruby",
        ("Gemfile",),
        ("Gemfile.lock",),
        False,
        "commit Gemfile.lock",
    ),
    Ecosystem(
        "php",
        ("composer.json",),
        ("composer.lock",),
        False,
        "commit composer.lock",
    ),
)


def _has_dependencies(manifest: Path) -> bool:
    """A package.json without dependencies has nothing to resolve."""
    if manifest.name != "package.json":
        return True
    try:
        data = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return True
    if not isinstance(data, dict):
        return True
    return any(data.get(key) for key in ("dependencies", "devDependencies"))


def _manifests(root: Path, ecosystem: Ecosystem) -> list[Path]:
    found: list[Path] = []
    for pattern in ecosystem.manifests:
        for path in root.rglob(pattern):
            relative = path.relative_to(root)
            if _SKIPPED_DIRS.intersection(relative.parts[:-1]):
                continue
            if path.is_file() and _has_dependencies(path):
                found.append(path)
    return sorted(found)


def _is_resolved(root: Path, manifest: Path, ecosystem: Ecosystem) -> bool:
    folders = [manifest.parent]
    if ecosystem.inherit:
        folders += [p for p in manifest.parents if root in p.parents or p == root]
    return any(
        (folder / name).is_file()
        for folder in folders
        for name in ecosystem.resolved_by
    )


def find_gaps(root: Path) -> list[str]:
    """
    One sentence per ecosystem that has manifests without lock/restore artifacts.

    Empty if every manifest is resolved. Paths are relative to ``root``.
    """
    gaps: list[str] = []
    for ecosystem in ECOSYSTEMS:
        open_manifests = [
            m
            for m in _manifests(root, ecosystem)
            if not _is_resolved(root, m, ecosystem)
        ]
        if not open_manifests:
            continue
        named = ", ".join(str(m.relative_to(root)) for m in open_manifests[:_MAX_NAMED])
        more = len(open_manifests) - _MAX_NAMED
        gaps.append(
            f"{ecosystem.name}: {len(open_manifests)} manifest(s) without "
            f"{' or '.join(ecosystem.resolved_by)} ({named}"
            f"{f', +{more} more' if more > 0 else ''}); their dependencies "
            f"cannot be resolved and are not scanned - {ecosystem.remedy}"
        )
    return gaps


# Files the software-composition scanners read directly (locks, requirement
# lists, module files). A source tree with one of them that yields no package
# at all was not scanned, whatever the exit code of the scanner says.
_SCANNABLE_NAMES = frozenset(
    {
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "Pipfile.lock",
        "poetry.lock",
        "uv.lock",
        "Cargo.lock",
        "Gemfile.lock",
        "composer.lock",
        "packages.lock.json",
        "go.mod",
        "pom.xml",
    }
)

# Folders the scanners leave out on their own (see scanners/trivy/config).
_SCAN_PRUNED_DIRS = _SKIPPED_DIRS | frozenset(
    {"env", ".mypy_cache", ".pytest_cache", "htmlcov", "reports", "dist", "build"}
)


def _is_scannable(name: str) -> bool:
    return name in _SCANNABLE_NAMES or (
        name.startswith("requirements") and name.endswith(".txt")
    )


def scannable_manifests(root: Path) -> list[str]:
    """
    Paths (relative to ``root``) of files that the scanners must find packages in.

    A file that lists no package is left out: finding nothing in it is correct.
    """
    found: list[str] = []
    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in _SCAN_PRUNED_DIRS)
        found += [
            (Path(folder) / name).relative_to(root).as_posix()
            for name in sorted(files)
            if _is_scannable(name) and lists_packages(Path(folder) / name)
        ]
    return found
