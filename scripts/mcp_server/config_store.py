"""
Write access to config/repositories.yaml without losing comments.

The file is heavily commented. YAML round-trip libraries attach comments to
the preceding node - when a repository is appended or removed they move to
the wrong place or get lost. Changes are therefore made line by line and then
verified: the result is parsed again and must match the expected structure
exactly, otherwise nothing is written.
"""

import copy
import json
import os
import re
import shutil
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

try:
    import fcntl
except ImportError:  # Windows: in-process lock only
    fcntl = None  # type: ignore[assignment]
from typing import Any

import yaml

from scripts.config_manager import DEFAULT_CONFIG_FILE, PROJECT_ROOT
from scripts.scan_runs import open_lock_file

_ENTRY_INDENT = "  "
_FIELD_INDENT = "    "
_ITEM_INDENT = "      "

_TOP_KEY_RE = re.compile(r"^[A-Za-z_][\w-]*\s*:")
_ENTRY_KEY_RE = re.compile(r"^ {2}(\w[\w-]*):\s*(#.*)?$", re.ASCII)
_FIELD_RE = re.compile(r"^ {4}(\w[\w-]*):(.*)$", re.ASCII)
_ITEM_RE = re.compile(r"^ {6}- ([^#\s]+)(\s+#.*)?$")

_lock = threading.Lock()

# Comments as in the shipped repositories.yaml, so that newly written
# scan_types lists look exactly like the hand-maintained ones.
_SCAN_TYPE_COMMENTS = {
    "trivy": "Vulnerability Scanning",
    "gitleaks": "Secret Detection",
    "osv": "Dependency Vulnerabilities (OSV.dev)",
    "dependency_check": "Dependency Vulnerabilities (OWASP / NVD)",
    "sonarqube": "SAST / Code Quality",
    "unused_deps": "Unused Dependencies & Dead Code",
    "zap": "DAST against the deployments",
}
# Repository fields written as YAML block lists
LIST_FIELDS = ("scan_types", "trackers")


def _item_line(item: str, comment: str | None = None, field: str = "scan_types") -> str:
    if comment is None:
        default = _SCAN_TYPE_COMMENTS.get(item) if field == "scan_types" else None
        if not default:
            return f"{_ITEM_INDENT}- {item}"
        comment = f"{' ' * max(1, 18 - len(item))}# {default}"
    return f"{_ITEM_INDENT}- {item}{comment}"


class ConfigEditError(RuntimeError):
    """The configuration could not be changed safely."""


def config_path() -> Path:
    return Path(os.getenv("REPOSITORIES_CONFIG", str(DEFAULT_CONFIG_FILE)))


def _is_blank(line: str) -> bool:
    return not line.strip()


def _scalar(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    # JSON strings are valid double-quoted YAML strings.
    return json.dumps(str(value), ensure_ascii=False)


def _quoted_end(text: str) -> int:
    """Length of a quoted YAML string at the start of the text (otherwise 0)."""
    quote = text[:1]
    if quote not in ('"', "'"):
        return 0
    i = 1
    while i < len(text):
        char = text[i]
        if quote == '"' and char == "\\":
            i += 2
        elif char != quote:
            i += 1
        elif quote == "'" and text[i + 1 : i + 2] == "'":
            # '' is an escaped ' in single-quoted YAML strings.
            i += 2
        else:
            break
    return i + 1


def _split_value_comment(rest: str) -> tuple[str, str]:
    """Splits 'value  # comment' into value and comment (incl. preceding space)."""
    stripped = rest.lstrip()
    lead = len(rest) - len(stripped)
    end = _quoted_end(stripped)
    # Search for "<whitespace>#" first, then collect the whitespace before it -
    # "\s+#" directly would be quadratic on long whitespace runs without "#".
    match = re.search(r"\s#", stripped[end:])
    if not match:
        return rest, ""
    cut = lead + end + match.start()
    while cut > lead + end and rest[cut - 1].isspace():
        cut -= 1
    return rest[:cut], rest[cut:]


# ==========================================================================
# Line ranges
# ==========================================================================


def _repositories_block(lines: list[str]) -> tuple[int, int]:
    """
    Range [start, end) of the entries under 'repositories:'.

    Column-0 comments directly before the next top-level key belong to that
    key and no longer to the repository block.
    """
    header = next(
        (
            i
            for i, line in enumerate(lines)
            if re.match(r"^repositories:\s*(#.*)?$", line)
        ),
        None,
    )
    if header is None:
        raise ConfigEditError("Key 'repositories:' not found")
    end = len(lines)
    for i in range(header + 1, len(lines)):
        if _TOP_KEY_RE.match(lines[i]):
            end = i
            break
    while end > header + 1 and (
        _is_blank(lines[end - 1]) or lines[end - 1].startswith("#")
    ):
        end -= 1
    return header + 1, end


def _entry_spans(lines: list[str]) -> dict[str, tuple[int, int, int]]:
    """key -> (start incl. leading comments, key line, end exclusive)."""
    start, end = _repositories_block(lines)
    keys = [
        (i, m.group(1))
        for i in range(start, end)
        if (m := _ENTRY_KEY_RE.match(lines[i]))
    ]
    spans: dict[str, tuple[int, int, int]] = {}
    heads = []
    for key_line, _key in keys:
        head = key_line
        while head - 1 >= start and lines[head - 1].startswith(_ENTRY_INDENT + "#"):
            head -= 1
        heads.append(head)
    for n, (key_line, key) in enumerate(keys):
        stop = heads[n + 1] if n + 1 < len(keys) else end
        while stop > key_line + 1 and _is_blank(lines[stop - 1]):
            stop -= 1
        spans[key] = (heads[n], key_line, stop)
    return spans


def _field_lines(lines: list[str], key_line: int, stop: int) -> dict[str, int]:
    return {
        m.group(1): i
        for i in range(key_line + 1, stop)
        if (m := _FIELD_RE.match(lines[i]))
    }


# ==========================================================================
# Read / write
# ==========================================================================


def load() -> tuple[str, dict]:
    path = config_path()
    text = path.read_text(encoding="utf-8")
    return text, yaml.safe_load(text) or {}


@contextmanager
def _file_lock() -> Iterator[None]:
    lock_dir = PROJECT_ROOT / "data"
    lock_dir.mkdir(parents=True, exist_ok=True)
    with _lock, open_lock_file(lock_dir / ".config.lock") as handle:
        if fcntl:
            fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            yield
        finally:
            if fcntl:
                fcntl.flock(handle, fcntl.LOCK_UN)


def _copy_owner(src: Path, dst: Path) -> None:
    """Copies owner and permissions - the container runs as root."""
    st = src.stat()
    try:
        os.chown(dst, st.st_uid, st.st_gid)
    except PermissionError:
        pass
    os.chmod(dst, st.st_mode & 0o7777)


def _write(text: str) -> None:
    path = config_path()
    backup = path.with_name(path.name + ".bak")
    shutil.copy2(path, backup)
    _copy_owner(path, backup)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    _copy_owner(path, tmp)
    os.replace(tmp, path)


def modify(
    edit_text: Callable[[list[str]], list[str]],
    edit_data: Callable[[dict], None],
) -> dict:
    """
    Applies a text change and checks it against the expected structure.

    edit_text: changes the list of lines. edit_data: applies the same change
    to a copy of the parsed data (expected value).
    """
    with _file_lock():
        text, data = load()
        crlf = "\r\n" in text
        lines = text.replace("\r\n", "\n").split("\n")
        new_text = "\n".join(edit_text(lines))
        expected = copy.deepcopy(data)
        edit_data(expected)
        try:
            actual = yaml.safe_load(new_text) or {}
        except yaml.YAMLError as exc:
            raise ConfigEditError(
                f"Change would result in invalid YAML: {exc}"
            ) from exc
        if actual != expected:
            raise ConfigEditError(
                "Change could not be verified (unexpected format of "
                "config/repositories.yaml) - please edit it manually."
            )
        _write(new_text.replace("\n", "\r\n") if crlf else new_text)
        return actual


# ==========================================================================
# Operations
# ==========================================================================

_FIELD_ORDER = (
    "name",
    "url",
    "azure_devops_url",
    "provider",
    "token_env",
    "branch",
    "enabled",
    "faraday_workspace",
    "github_repository",
    "defectdojo_product",
    "quality_gate",
    "schedule",
    "branch_of",
)


def _render_entry(key: str, entry: dict, comment: str | None) -> list[str]:
    out = [""]
    if comment:
        out += [f"{_ENTRY_INDENT}# {c}".rstrip() for c in comment.splitlines()]
    out.append(f"{_ENTRY_INDENT}{key}:")
    for field in _FIELD_ORDER:
        if entry.get(field) is not None:
            out.append(f"{_FIELD_INDENT}{field}: {_scalar(entry[field])}")
    for field in LIST_FIELDS:
        if entry.get(field):
            out.append(f"{_FIELD_INDENT}{field}:")
            out += [_item_line(t, field=field) for t in entry[field]]
    return out


def add_entry(key: str, entry: dict, comment: str | None = None) -> dict:
    """Appends a repository at the end of the repositories block."""
    unknown = set(entry) - set(_FIELD_ORDER) - set(LIST_FIELDS)
    if unknown:
        raise ConfigEditError(f"Unsupported fields: {sorted(unknown)}")

    def edit_text(lines: list[str]) -> list[str]:
        start, end = _repositories_block(lines)
        if key in _entry_spans(lines):
            raise ConfigEditError(f"Repository key already exists: {key}")
        pos = end
        while pos > start and _is_blank(lines[pos - 1]):
            pos -= 1
        block = _render_entry(key, entry, comment)
        if pos == start:
            block = block[1:]
        return lines[:pos] + block + lines[pos:]

    def edit_data(data: dict) -> None:
        if data.get("repositories") is None:
            data["repositories"] = {}
        data["repositories"][key] = {k: v for k, v in entry.items() if v is not None}

    return modify(edit_text, edit_data)


def remove_entry(key: str) -> dict:
    """Removes a repository incl. the comments directly above it."""

    def edit_text(lines: list[str]) -> list[str]:
        spans = _entry_spans(lines)
        if key not in spans:
            raise ConfigEditError(f"Repository key not found: {key}")
        head, _key_line, stop = spans[key]
        result = lines[:head] + lines[stop:]
        # Avoid a double blank line at the seam.
        if (
            0 < head < len(result)
            and _is_blank(result[head - 1])
            and _is_blank(result[head])
        ):
            del result[head]
        return result

    def edit_data(data: dict) -> None:
        del data["repositories"][key]

    _text, data = load()
    custom = (data.get("schedule") or {}).get("custom_schedules")
    if isinstance(custom, dict) and key in custom:
        raise ConfigEditError(
            f"'{key}' has an entry under schedule.custom_schedules - please "
            "remove it manually first."
        )
    return modify(edit_text, edit_data)


def update_fields(key: str, changes: dict[str, Any]) -> dict:
    """
    Sets or removes (value None) fields of a repository.

    Scalars are replaced in their line (inline comment is kept), lists are
    rewritten as a list - comments of retained items are kept.
    """
    allowed = (set(_FIELD_ORDER) - {"name"}) | set(LIST_FIELDS)
    if set(changes) - allowed:
        raise ConfigEditError(f"Non-editable fields: {sorted(set(changes) - allowed)}")

    def edit_text(lines: list[str]) -> list[str]:
        for field, value in changes.items():
            lines = _set_field(lines, key, field, value)
        return lines

    def edit_data(data: dict) -> None:
        _apply_changes(data["repositories"][key], changes)

    return modify(edit_text, edit_data)


def _apply_changes(entry: dict, changes: dict[str, Any]) -> None:
    """Mirrors update_fields on the parsed data (None/empty = remove)."""
    for field, value in changes.items():
        if field in LIST_FIELDS:
            value = list(value) if value else None
        if value is None:
            entry.pop(field, None)
        else:
            entry[field] = value


def _set_field(lines: list[str], key: str, field: str, value: Any) -> list[str]:
    spans = _entry_spans(lines)
    if key not in spans:
        raise ConfigEditError(f"Repository key not found: {key}")
    _head, key_line, stop = spans[key]
    fields = _field_lines(lines, key_line, stop)
    if field in LIST_FIELDS:
        return _set_list(lines, fields, (key_line, stop), field, value or [])
    return _set_scalar(lines, fields, key_line, field, value)


def _anchor(fields: dict[str, int], key_line: int) -> int:
    present = [fields[f] for f in _FIELD_ORDER if f in fields]
    return max(present) if present else key_line


def _set_scalar(
    lines: list[str], fields: dict[str, int], key_line: int, field: str, value: Any
) -> list[str]:
    if field in fields:
        i = fields[field]
        if value is None:
            return lines[:i] + lines[i + 1 :]
        rest = _FIELD_RE.match(lines[i]).group(2)
        _old, comment = _split_value_comment(rest)
        lines = list(lines)
        lines[i] = f"{_FIELD_INDENT}{field}: {_scalar(value)}{comment}"
        return lines
    if value is None:
        return lines
    pos = _anchor(fields, key_line) + 1
    return lines[:pos] + [f"{_FIELD_INDENT}{field}: {_scalar(value)}"] + lines[pos:]


def _set_list(
    lines: list[str],
    fields: dict[str, int],
    entry_span: tuple[int, int],
    field: str,
    items: list[str],
) -> list[str]:
    key_line, stop = entry_span
    comments: dict[str, str] = {}
    if field in fields:
        start = fields[field]
        end = start + 1
        while end < stop and (m := _ITEM_RE.match(lines[end])):
            comments[m.group(1)] = m.group(2)
            end += 1
        if _FIELD_RE.match(lines[start]).group(2).split("#")[0].strip():
            # Flow style "scan_types: [a, b]" - line is replaced in block form.
            comments = {}
    else:
        start = end = _anchor(fields, key_line) + 1
    if not items:
        return lines[:start] + lines[end:]
    block = [f"{_FIELD_INDENT}{field}:"] + [
        _item_line(item, comments.get(item), field) for item in items
    ]
    return lines[:start] + block + lines[end:]
