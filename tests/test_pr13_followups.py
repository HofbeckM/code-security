"""Security regression cases from the PR review and branch/orchestrator additions."""

import json
from pathlib import Path
from unittest.mock import Mock

import pytest
import yaml

from scripts import airflow_orchestrator as airflow
from scripts import setup_env
from scripts.config_manager import DefectDojoSettings
from scripts.findings import parse_trivy_findings
from scripts.ide_findings import diagnostics
from scripts.trackers.defectdojo import DefectDojoTracker
from scripts.trackers.readonly import ReadOnlyDefectDojoTracker

ROOT = Path(__file__).parents[1]


def test_removing_an_earlier_secret_does_not_change_the_remaining_key(tmp_path):
    report = tmp_path / "trivy.json"
    first = {"RuleID": "test", "StartLine": 10, "Match": "never-export-this"}
    second = {**first, "StartLine": 20}
    report.write_text(
        json.dumps({"Results": [{"Target": "config.py", "Secrets": [first, second]}]})
    )
    before = parse_trivy_findings(report)
    report.write_text(
        json.dumps({"Results": [{"Target": "config.py", "Secrets": [second]}]})
    )
    after = parse_trivy_findings(report)
    assert before[1]["_dedup_key"] == after[0]["_dedup_key"]
    assert "never-export-this" not in json.dumps(before + after)


def test_branch_lookup_does_not_read_or_create_another_branch_test():
    main = DefectDojoTracker("shared", DefectDojoSettings(), "main")
    feature = DefectDojoTracker("shared", DefectDojoSettings(), "feature/main")
    main._client = Mock()  # pylint: disable=protected-access
    feature._client = Mock()  # pylint: disable=protected-access
    main.client.first = Mock(side_effect=[{"id": 1}, {"id": 2}, {"id": 3}])
    feature.client.first = Mock(side_effect=[{"id": 1}, {"id": 2}, None])
    assert main._ensure_test(False) == {"id": 3}  # pylint: disable=protected-access
    assert feature._ensure_test(False) is None  # pylint: disable=protected-access
    assert main.cache_key != feature.cache_key
    assert main.test_title != feature.test_title
    assert main.client.first.call_args.args[1]["title"] == main.test_title
    assert feature.client.first.call_args.args[1]["title"] == feature.test_title


def test_read_only_lookup_of_missing_engagement_never_creates(monkeypatch):
    monkeypatch.setenv("DEFECTDOJO_URL", "http://dojo.invalid")
    monkeypatch.setenv("DEFECTDOJO_READ_API_KEY", "synthetic-reader")
    tracker = ReadOnlyDefectDojoTracker("shared", DefectDojoSettings(), "main")
    tracker.client.request = Mock(
        side_effect=[{"results": [{"id": 1}]}, {"results": []}]
    )
    assert tracker.download() == []
    assert all(call.args[0] == "GET" for call in tracker.client.request.call_args_list)


@pytest.mark.parametrize(
    "options",
    [
        {"argv": ["sh"]},
        {"skip_clone": "false"},
        {"scanners": ["sh"]},
        {"scanners": "trivy"},
    ],
)
def test_airflow_conf_cannot_supply_commands_or_untyped_options(options):
    with pytest.raises(ValueError):
        airflow.validate_options(options)


def test_airflow_dispatch_uses_fixed_dag_and_bound_run_options(monkeypatch):
    call = Mock(return_value={"dag_run_id": "run-1"})
    monkeypatch.setattr(airflow, "api", call)
    record = {
        "repo_key": "demo",
        "run_id": "run-1",
        "options": {"scanners": ["trivy"], "skip_clone": True},
    }
    airflow.dispatch(record)
    assert call.call_args.args == ("POST", f"/dags/{airflow.dag_id('demo')}/dagRuns")
    assert call.call_args.kwargs["json"]["conf"] == {
        "run_id": "run-1",
        **record["options"],
    }
    assert airflow.dag_id("feature/a") != airflow.dag_id("feature-a")


def test_setup_creates_private_unique_credentials_and_refuses_overwrite(tmp_path):
    output, directory = tmp_path / "env", tmp_path / "secrets"
    setup_env.create(output, directory)
    setup_env.validate(output)
    content = output.read_text()
    assert "changeme_" not in content
    assert output.stat().st_mode & 0o777 == 0o600
    assert directory.stat().st_mode & 0o777 == 0o700
    assert (directory / "reports-login.txt").stat().st_mode & 0o777 == 0o600
    assert (directory / "reports.htpasswd").stat().st_mode & 0o777 == 0o600
    assert (directory / "reports.htpasswd").read_text().startswith("reports:$6$")
    with pytest.raises(ValueError):
        setup_env.create(output, directory)
    output.write_text("POSTGRES_PASSWORD=sonar\n")
    with pytest.raises(ValueError, match="POSTGRES_PASSWORD"):
        setup_env.validate(output)


def test_setup_logs_no_credentials_or_private_paths(tmp_path, monkeypatch, capsys):
    output = tmp_path / "private-output"
    directory = tmp_path / "private-login-directory"
    monkeypatch.setattr(
        "sys.argv",
        ["setup_env", "--output", str(output), "--secrets-dir", str(directory)],
    )
    setup_env.main()
    assert capsys.readouterr().out == (
        "Credential files created; see docs/setup-security.md for access.\n"
    )


def test_setup_records_nonroot_file_owner_for_containers(tmp_path, monkeypatch):
    monkeypatch.setattr(setup_env.os, "getuid", lambda: 1234, raising=False)
    monkeypatch.setattr(setup_env.os, "getgid", lambda: 2345, raising=False)
    output = tmp_path / "env"
    setup_env.create(output, tmp_path / "credentials")
    values = setup_env.dotenv_values(output)
    assert values["SCANNER_UID"] == values["MCP_UID"] == "1234"
    assert values["SCANNER_GID"] == values["MCP_GID"] == "2345"


def test_airflow_selection_excludes_arq_and_never_grants_daemon_access():
    compose = yaml.safe_load((ROOT / "docker-compose.airflow.yml").read_text())
    assert compose["services"]["arq-worker"]["profiles"] == ["arq-inactive"]
    for name in ("airflow-api", "airflow-scheduler", "airflow-dag-processor"):
        service = compose["services"][name]
        assert service["read_only"] and service["cap_drop"] == ["ALL"]
        assert not any("docker.sock" in str(m) for m in service["volumes"])
    assert (
        compose["services"]["mcp-server"]["environment"]["MCP_SCAN_EXECUTOR"]
        == "airflow"
    )


def test_ide_diagnostics_reject_escape_paths_and_strip_injected_lines():
    items = [
        {"name": "finding\nforged diagnostic", "data": "File: src/app.py\nLine: 3"},
        {"name": "escape", "data": "File: ../../etc/passwd\nLine: 1"},
        {"name": "absolute", "data": "File: /etc/passwd\nLine: 1"},
    ]
    assert list(diagnostics(items)) == [
        "src/app.py:3:1: warning: finding forged diagnostic"
    ]
