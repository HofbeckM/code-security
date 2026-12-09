"""Private credential exports, rotating audit files and non-sensitive logging."""

# These security regressions exercise the CLI and audit setup directly.
# pylint: disable=protected-access

import logging
import os
from argparse import Namespace
from pathlib import Path

import pytest

from scripts import ci_workspace, scan, scan_runs
from scripts.mcp_server import auth, server
from utils.private_files import open_private


def test_token_cli_exports_privately_and_never_prints_the_credential(
    tmp_path, monkeypatch, capsys
):
    path = tmp_path / "tokens.json"
    monkeypatch.setenv("MCP_TOKENS_FILE", str(path))
    monkeypatch.setattr("sys.argv", ["auth", "create", "--name", "alice"])
    auth._cli()
    output = tmp_path / "token-exports" / "alice.txt"
    credential = output.read_text().strip()
    assert auth.TokenStore(path).verify(credential).name == "alice"
    assert credential not in path.read_text()
    assert output.stat().st_mode & 0o777 == 0o600
    assert output.parent.stat().st_mode & 0o777 == 0o700
    assert capsys.readouterr().out == (
        "Token created in a private file; see docs/setup-security.md.\n"
    )
    original = path.read_bytes()
    with pytest.raises(FileExistsError):
        auth.export_token("alice", "read", 90)
    assert path.read_bytes() == original


def test_invalid_token_owner_creates_no_export_directory(tmp_path):
    output = tmp_path / "not-created" / "token"
    with pytest.raises(ValueError):
        auth.export_token("../../escape", "read", 90, output)
    assert not output.parent.exists()


def test_private_lock_creation_and_existing_mode_migration(tmp_path):
    path = tmp_path / "lock"
    with scan_runs.open_lock_file(path):
        assert path.stat().st_mode & 0o777 == 0o600
    path.chmod(0o664)
    with scan_runs.open_lock_file(path):
        assert path.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("kind", ["symlink", "hardlink"])
def test_private_open_rejects_links_without_changing_the_target(tmp_path, kind):
    target, link = tmp_path / "target", tmp_path / "link"
    target.write_text("unchanged")
    target.chmod(0o644)
    if kind == "symlink":
        link.symlink_to(target)
    else:
        os.link(target, link)
    with pytest.raises((OSError, ValueError)):
        open_private(link, os.O_RDONLY)
    assert target.read_text() == "unchanged"
    assert target.stat().st_mode & 0o777 == 0o644


def test_audit_rotation_keeps_new_and_backup_files_private(tmp_path):
    path = tmp_path / "audit.log"
    path.write_text("legacy\n")
    path.chmod(0o640)
    handler = server.PrivateRotatingFileHandler(
        path, maxBytes=1, backupCount=2, encoding="utf-8"
    )
    try:
        for _ in range(3):
            handler.emit(logging.makeLogRecord({"msg": "synthetic audit event"}))
        for file in tmp_path.glob("audit.log*"):
            assert file.stat().st_mode & 0o777 == 0o600
    finally:
        handler.close()


def test_audit_setup_migrates_existing_backups(tmp_path, monkeypatch):
    path = tmp_path / "audit.log"
    backup = Path(f"{path}.1")
    backup.write_text("legacy\n", encoding="utf-8")
    backup.chmod(0o644)
    monkeypatch.setenv("MCP_AUDIT_LOG", str(path))
    original = list(server.audit_log.handlers)
    level, propagate = server.audit_log.level, server.audit_log.propagate
    try:
        server._setup_audit_log()
        assert backup.stat().st_mode & 0o777 == 0o600
        assert path.stat().st_mode & 0o777 == 0o600
    finally:
        for handler in list(server.audit_log.handlers):
            if handler not in original:
                server.audit_log.removeHandler(handler)
                handler.close()
        server.audit_log.setLevel(level)
        server.audit_log.propagate = propagate


def test_ci_credential_warnings_are_constant(monkeypatch, caplog):
    value = "synthetic-private-value-do-not-log"
    monkeypatch.setenv("DEFECTDOJO_API_KEY", value)
    with caplog.at_level(logging.WARNING):
        assert ci_workspace.scrub_write_credentials()
    assert "Write credentials removed from the pull request environment" in caplog.text
    assert value not in caplog.text
    assert "DEFECTDOJO_API_KEY" not in caplog.text


def test_scan_credential_diagnostics_never_log_names_values_or_paths(
    monkeypatch, caplog
):
    monkeypatch.setattr(scan.process_guard, "make_undumpable", lambda: None)
    monkeypatch.setattr(scan.process_guard, "become_subreaper", lambda: None)
    monkeypatch.setattr(scan.secret_inputs, "plain_variables", lambda: ["PRIVATE_KEY"])
    monkeypatch.setattr(scan.secret_inputs, "load", lambda _path: [])
    args = Namespace(secrets_file=Path("private-credential-path"))
    scan.harden_process(args)
    assert "Credentials in the scan step environment" in caplog.text
    assert "PRIVATE_KEY" not in caplog.text
    caplog.clear()

    def reject(_path):
        raise scan.secret_inputs.SecretInputError("private-credential-path=value")

    monkeypatch.setattr(scan.secret_inputs, "load", reject)
    with pytest.raises(SystemExit) as error:
        scan.harden_process(args)
    assert error.value.code == 1
    assert "Private credential input rejected" in caplog.text
    assert "private-credential-path" not in caplog.text
