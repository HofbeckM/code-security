"""
Secrets of a pipeline run arrive as files, not as environment variables.

A variable in the environment of the scan step is readable through
``/proc/<pid>/environ`` for every process of the same user, including the build
that runs code of the scanned repository. So the pipeline writes each secret to a
file (mode 0600) in an earlier step and names it with ``<NAME>_FILE`` (for
example ``SONAR_TOKEN_FILE``) or with ``--secrets-file`` (lines ``NAME=value``).
This module reads the files, deletes them, removes the ``*_FILE`` variables and
puts the values into ``os.environ`` for this process only (the kernel's copy of
the original environment is not changed by that, and the process is made
undumpable by ``process_guard``).
"""

import logging
import os
import stat
from pathlib import Path

from scripts import ci_workspace

logger = logging.getLogger("secret-inputs")

# Names that scan.py takes from the environment; each may come from a file.
SECRET_NAMES = ("SONAR_TOKEN", "NVD_API_KEY", *ci_workspace.WRITE_CREDENTIALS)


class SecretInputError(ValueError):
    """A secret file is unusable; the run must not continue."""


def _read_and_remove(path: Path) -> str:
    """Content of a private file; the file is overwritten and deleted."""
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode):
            raise SecretInputError(f"{path} is not a regular file")
        if info.st_mode & 0o077:
            raise SecretInputError(f"{path} must not be accessible for group/others")
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise SecretInputError(f"cannot read {path}: {exc}") from exc
    try:
        with path.open("r+b") as stream:
            stream.write(b"\0" * info.st_size)
            stream.flush()
            os.fsync(stream.fileno())
        path.unlink()
    except OSError as exc:
        logger.warning("could not delete %s: %s", path, exc)
    return text


def _parse_lines(text: str, source: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        name, separator, value = line.partition("=")
        name = name.strip()
        if not separator or name not in SECRET_NAMES:
            raise SecretInputError(f"{source}: only NAME=value with a known name")
        values[name] = value.strip()
    return values


def load(secrets_file: Path | None = None) -> list[str]:
    """
    Reads ``--secrets-file`` and every ``<NAME>_FILE``; returns the names set.

    Values from files win over plain environment variables of the same name.
    The ``*_FILE`` variables are removed from the environment afterwards.
    """
    values: dict[str, str] = {}
    for name in SECRET_NAMES:
        reference = os.environ.pop(f"{name}_FILE", "")
        if reference:
            values[name] = _read_and_remove(Path(reference)).strip()
    if secrets_file is not None:
        values.update(_parse_lines(_read_and_remove(secrets_file), secrets_file))
    for name, value in values.items():
        os.environ[name] = value
    return sorted(values)


def plain_variables() -> list[str]:
    """Secret names that were handed over as plain environment variables."""
    return [name for name in SECRET_NAMES if os.environ.get(name)]
