"""Generator for a synthetic git repository used by unit and e2e tests.

Nothing sensitive or vulnerable is committed to this code base: the secret
pattern and the vulnerable dependency pin are assembled at runtime and only
exist inside the generated repository (usually below ``tmp_path``).

Branches of the generated repository:

``main``         variant ``base``: one vulnerable dependency, one secret
                 pattern, one code smell.
``line_shift``   same findings as ``base``, but moved to other lines.
``new_vuln_dep`` ``base`` plus an additional vulnerable dependency.
``fixed``        dependency raised, secret removed (code smell remains).
``regressed``    ``fixed`` plus the vulnerable pin and the secret again.
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

BASE = "base"
LINE_SHIFT = "line_shift"
NEW_VULN_DEP = "new_vuln_dep"
FIXED = "fixed"
REGRESSED = "regressed"
VARIANTS = (BASE, LINE_SHIFT, NEW_VULN_DEP, FIXED, REGRESSED)

DEPENDENCY_FILE = (
    "require" + "ments" + ".txt"
)  # assembled: scanners detect it as manifest
SECRET_FILE = "app/settings.py"
SMELL_FILE = "app/handlers.py"

_GIT_ENV = {
    "GIT_AUTHOR_NAME": "Fixture Bot",
    "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
    "GIT_COMMITTER_NAME": "Fixture Bot",
    "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
    "GIT_AUTHOR_DATE": "2024-01-01T00:00:00+00:00",
    "GIT_COMMITTER_DATE": "2024-01-01T00:00:00+00:00",
}


def vulnerable_pin() -> str:
    """Return a pin of a library version with known advisories."""
    return "pyyaml" + "==" + "5.3.1"


def second_vulnerable_pin() -> str:
    """Return a second pin with known advisories."""
    return "jinja2" + "==" + "2.10"


def fixed_pin() -> str:
    """Return the raised, unaffected pin."""
    return "pyyaml" + "==" + "6.0.2"


def secret_value() -> str:
    """Build an access-key-shaped value at runtime.

    The AWS documentation key (suffix ``EXAMPLE``) is not used: the default
    Gitleaks rule explicitly allowlists it, so it would never be reported.
    """
    return "AKIA" + "ZQXW3C7R" + "NDKV4PLM"


def _settings_source(with_secret: bool, shift: int) -> str:
    padding = "# padding line\n" * shift
    lines = [padding + '"""Application settings."""\n', "\n", "DEBUG = False\n"]
    if with_secret:
        lines.append(f'ACCESS_KEY = "{secret_value()}"\n')
    return "".join(lines)


def _handlers_source(shift: int) -> str:
    padding = "# padding line\n" * shift
    return (
        padding + '"""Request handlers."""\n\n\n'
        "def handle(value, flag, other, extra):\n"
        "    if flag:\n"
        "        if other:\n"
        "            if extra:\n"
        "                if value:\n"
        "                    return 1\n"
        "                return 2\n"
        "            return 3\n"
        "        return 4\n"
        "    return 5\n"
    )


def _pins_source(pins: list[str], shift: int) -> str:
    return "# pinned dependencies\n" * shift + "".join(f"{pin}\n" for pin in pins)


@dataclass
class FixtureRepo:
    """Handle to a generated repository."""

    path: Path

    def git(self, *args: str) -> str:
        """Run git in the repository and return stripped stdout."""
        return _git(self.path, *args)

    def checkout(self, variant: str) -> None:
        """Switch the working tree to a variant."""
        self.git("checkout", "-q", "main" if variant == BASE else variant)

    def commit_of(self, variant: str) -> str:
        """Return the commit hash of a variant."""
        return self.git("rev-parse", "main" if variant == BASE else variant)


def _git(cwd: Path, *args: str) -> str:
    env = {**os.environ, **_GIT_ENV, "GIT_CONFIG_GLOBAL": os.devnull}
    result = subprocess.run(
        ["git", *args],
        cwd=cwd,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def _write(root: Path, name: str, content: str) -> None:
    target = root / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


def _render(root: Path, pins: list[str], with_secret: bool, shift: int = 0) -> None:
    _write(root, DEPENDENCY_FILE, _pins_source(pins, shift))
    _write(root, SECRET_FILE, _settings_source(with_secret, shift))
    _write(root, SMELL_FILE, _handlers_source(shift))


def _commit_variant(
    repo: Path,
    name: str,
    pins: list[str],
    with_secret: bool,
    shift: int = 0,
) -> None:
    _render(repo, pins, with_secret, shift)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", f"chore: variant {name}")


def build_fixture_repo(target: Path) -> FixtureRepo:
    """Create the synthetic repository in ``target`` (must not exist yet)."""
    target.mkdir(parents=True)
    _git(target, "init", "-q", "-b", "main")
    _git(target, "config", "commit.gpgsign", "false")
    vuln, vuln2 = vulnerable_pin(), second_vulnerable_pin()

    _commit_variant(target, BASE, [vuln], with_secret=True)
    for name, pins, secret, shift in (
        (LINE_SHIFT, [vuln], True, 3),
        (NEW_VULN_DEP, [vuln, vuln2], True, 0),
        (FIXED, [fixed_pin()], False, 0),
    ):
        _git(target, "checkout", "-q", "-b", name, "main")
        _commit_variant(target, name, pins, secret, shift)
    _git(target, "checkout", "-q", "-b", REGRESSED, FIXED)
    _commit_variant(target, REGRESSED, [vuln], with_secret=True)
    _git(target, "checkout", "-q", "main")
    return FixtureRepo(target)
