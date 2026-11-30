"""
Risk-accepted finding identities as a file, so a pull request run needs no tracker key.

The main run (``--ci``) writes ``accepted-keys.json`` next to its reports; the
pipeline hands the file to pull request runs (``--ci-pr --accepted-keys-file``),
which then read no ticket store at all. The file holds only the finding
identities (dedup keys) of the accepted risks: no secrets, no descriptions.

Format (version 1)::

    {"version": 1, "project": "my-app", "keys": ["trivy|CVE-2024-1|a.txt|3", ...]}

A file that is not valid (broken, unknown version, other project, wrong types)
is an error: silently ignoring it would make a pull request gate pass or fail
for the wrong reason.
"""

import json
import os
import re
from collections.abc import Iterable
from pathlib import Path

FILE_NAME = "accepted-keys.json"
VERSION = 1
MAX_BYTES = 16 * 1024 * 1024
_FIELDS = {"version", "project", "keys"}
# Same alphabet as the --project option (see scripts/scan.py)
_PROJECT = re.compile(r"[A-Za-z0-9._-]+")


class AcceptedKeysError(Exception):
    """The accepted-keys file could not be written or is not usable."""


def write(path: Path, project: str, keys: Iterable[str]) -> None:
    """Writes the keys atomically (sorted, so equal sets give equal files)."""
    document = {"version": VERSION, "project": project, "keys": sorted(set(keys))}
    temporary = path.with_name(path.name + ".tmp")
    try:
        temporary.write_text(
            json.dumps(document, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        os.replace(temporary, path)
    except OSError as exc:
        raise AcceptedKeysError(f"cannot write {path}: {exc}") from exc


def _fail(path: Path, reason: str) -> AcceptedKeysError:
    return AcceptedKeysError(f"{path}: {reason}")


def load(path: Path, project: str) -> set[str]:
    """Reads and validates the file; raises AcceptedKeysError if it is not usable."""
    try:
        if not path.is_file():
            raise _fail(path, "not a regular file")
        if path.stat().st_size > MAX_BYTES:
            raise _fail(path, f"larger than {MAX_BYTES} bytes")
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _fail(path, f"cannot be read ({exc})") from exc
    if not isinstance(document, dict) or set(document) != _FIELDS:
        raise _fail(path, f"expected an object with exactly {sorted(_FIELDS)}")
    if document["version"] != VERSION or isinstance(document["version"], bool):
        raise _fail(path, f"unsupported version {document['version']!r}")
    file_project = document["project"]
    if not isinstance(file_project, str) or not _PROJECT.fullmatch(file_project):
        raise _fail(path, "invalid project name")
    if file_project != project:
        raise _fail(path, f"written for project {file_project!r}, not {project!r}")
    keys = document["keys"]
    if not isinstance(keys, list) or not all(
        isinstance(key, str) and key for key in keys
    ):
        raise _fail(path, "'keys' must be a list of non-empty strings")
    return set(keys)
