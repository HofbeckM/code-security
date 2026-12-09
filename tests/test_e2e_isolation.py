"""The DefectDojo end-to-end fixture must not depend on an earlier run."""

import subprocess
from unittest.mock import Mock, call

import pytest

from tests.e2e import defectdojo, scanner_containers


@pytest.fixture(name="calls")
def calls_fixture(monkeypatch):
    calls: list[tuple[str, ...]] = []

    def fake_compose(_env, *args, check=True):  # pylint: disable=unused-argument
        calls.append(args)
        return subprocess.CompletedProcess(args, 0, stdout="127.0.0.1:1\n", stderr="")

    monkeypatch.setattr(defectdojo, "compose", fake_compose)
    monkeypatch.setattr(defectdojo, "_wait_until_ready", lambda url: None)
    monkeypatch.setattr(defectdojo, "_token", lambda *args: "token")
    monkeypatch.setattr(defectdojo, "_create_reader", lambda *args: "reader")
    return calls


def test_leftovers_of_an_earlier_run_are_removed_before_the_start(calls):
    with defectdojo.defectdojo_instance():
        pass

    names = [call[0] for call in calls]
    assert names[0] == "down"
    assert "--volumes" in calls[0]
    assert names.index("up") > 0
    assert names[-1] == "down"


def test_a_failed_start_reports_the_output_of_compose(monkeypatch):
    def failing_run(*_args, **_kwargs):
        raise subprocess.CalledProcessError(
            1, ["docker", "compose"], output="", stderr="container name conflict"
        )

    monkeypatch.setattr(defectdojo.subprocess, "run", failing_run)

    with pytest.raises(RuntimeError, match="container name conflict"):
        defectdojo.compose({}, "up")


def _fake_docker(monkeypatch, labels: dict[str, str]):
    """Containers that exist: name -> label value ("" = without the label)."""
    removed: list[str] = []

    def fake(*args, check=True):  # pylint: disable=unused-argument
        name = args[-1]
        if args[0] == "inspect":
            code = 0 if name in labels else 1
            return subprocess.CompletedProcess(args, code, labels.get(name, ""), "")
        if args[:2] == ("rm", "-f"):
            removed.append(name)
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(scanner_containers, "docker", fake)
    return removed


def test_scanner_containers_of_an_aborted_run_are_removed(monkeypatch):
    removed = _fake_docker(monkeypatch, {"trivy_scanner": "scanner"})

    assert not scanner_containers._taken_by_others()  # pylint: disable=protected-access
    assert removed == ["trivy_scanner"]


def test_scanner_containers_of_somebody_else_are_never_removed(monkeypatch):
    removed = _fake_docker(monkeypatch, {"osv_scanner": ""})

    assert scanner_containers._taken_by_others() == [  # pylint: disable=protected-access
        "osv_scanner"
    ]
    assert not removed


@pytest.mark.parametrize("osv_exit", [0, 1, 127])
def test_frozen_scans_start_with_both_databases_and_priming_errors_fail(
    monkeypatch, tmp_path, osv_exit
):
    calls = []

    def fake(*args, check=True):  # pylint: disable=unused-argument
        calls.append(args)
        if "osv_scanner" in args:
            assert (tmp_path / ".osv-cache-seed/requirements.txt").is_file()
            return subprocess.CompletedProcess(args, osv_exit, "{}", "cache error")
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(scanner_containers, "docker", fake)
    if osv_exit == 127:
        with pytest.raises(RuntimeError, match="OSV cache priming failed"):
            scanner_containers.prime_databases(tmp_path)
    else:
        scanner_containers.prime_databases(tmp_path)
    assert "--download-db-only" in calls[0]
    assert "--download-offline-databases" in calls[1]
    assert not list(tmp_path.iterdir())


def test_finding_checks_use_the_exact_product_id_with_strict_api_filters():
    api = defectdojo.DefectDojoApi("https://dojo.example.invalid", "synthetic-token")
    api.request = Mock(
        side_effect=[
            Mock(
                json=lambda: {
                    "results": [
                        {"id": 8, "name": "demo-other"},
                        {"id": 17, "name": "demo"},
                    ]
                }
            ),
            Mock(json=lambda: {"results": [{"id": 9}, {"id": 3}]}),
        ]
    )

    assert api.findings("demo") == [{"id": 3}, {"id": 9}]
    assert api.request.call_args_list == [
        call("GET", "/products/", params={"limit": 500, "name": "demo"}),
        call("GET", "/findings/", params={"limit": 500, "product": 17}),
    ]


def test_a_missing_exact_product_never_reads_unfiltered_findings():
    api = defectdojo.DefectDojoApi("https://dojo.example.invalid", "synthetic-token")
    api.request = Mock(
        return_value=Mock(json=lambda: {"results": [{"id": 8, "name": "demo-other"}]})
    )

    assert api.findings("demo") == []
    api.request.assert_called_once_with(
        "GET", "/products/", params={"limit": 500, "name": "demo"}
    )
