"""Tests for the accepted-keys file (scripts/accepted_keys.py)."""

import json

import pytest

from scripts import accepted_keys

KEYS = {"trivy|CVE-2030-0001|requirements.txt|0", "gitleaks|generic-api-key|a.py|3"}


def test_written_keys_are_read_back_sorted_and_without_other_content(tmp_path):
    path = tmp_path / accepted_keys.FILE_NAME

    accepted_keys.write(path, "demo", KEYS)

    document = json.loads(path.read_text(encoding="utf-8"))
    assert document == {"version": 1, "project": "demo", "keys": sorted(KEYS)}
    assert accepted_keys.load(path, "demo") == KEYS
    assert not list(tmp_path.glob("*.tmp"))


def test_an_empty_set_is_a_valid_file(tmp_path):
    path = tmp_path / accepted_keys.FILE_NAME
    accepted_keys.write(path, "demo", set())
    assert accepted_keys.load(path, "demo") == set()


def write_raw(tmp_path, content) -> object:
    path = tmp_path / "keys.json"
    path.write_text(
        content if isinstance(content, str) else json.dumps(content), encoding="utf-8"
    )
    return path


GOOD = {"version": 1, "project": "demo", "keys": ["a|b|c|1"]}


@pytest.mark.parametrize(
    "content",
    [
        "{not json",
        "[]",
        "null",
        {**GOOD, "version": 2},
        {**GOOD, "version": True},
        {**GOOD, "version": "1"},
        {**GOOD, "project": "other"},
        {**GOOD, "project": "../x"},
        {**GOOD, "keys": "a|b"},
        {**GOOD, "keys": ["ok", 3]},
        {**GOOD, "keys": [""]},
        {**GOOD, "extra": 1},
        {"version": 1, "project": "demo"},
        {"keys": ["a"]},
    ],
)
def test_an_invalid_file_is_an_error_not_an_empty_set(tmp_path, content):
    with pytest.raises(accepted_keys.AcceptedKeysError):
        accepted_keys.load(write_raw(tmp_path, content), "demo")


def test_a_missing_file_a_directory_and_binary_content_are_errors(tmp_path):
    for path in (tmp_path / "none.json", tmp_path):
        with pytest.raises(accepted_keys.AcceptedKeysError):
            accepted_keys.load(path, "demo")
    binary = tmp_path / "b.json"
    binary.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(accepted_keys.AcceptedKeysError):
        accepted_keys.load(binary, "demo")


def test_an_oversized_file_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(accepted_keys, "MAX_BYTES", 10)
    with pytest.raises(accepted_keys.AcceptedKeysError, match="larger"):
        accepted_keys.load(write_raw(tmp_path, GOOD), "demo")


def test_an_unwritable_target_is_an_error(tmp_path):
    with pytest.raises(accepted_keys.AcceptedKeysError):
        accepted_keys.write(tmp_path / "missing" / "k.json", "demo", KEYS)
