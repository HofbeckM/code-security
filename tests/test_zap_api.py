"""Protect ZAP's loopback API authentication and error diagnostics."""

import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest
import requests

_SPEC = importlib.util.spec_from_file_location(
    "codeanalytics_zap_scan",
    Path(__file__).resolve().parents[1] / "scanners/zap/scripts/zap_scan.py",
)
zap_scan = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(zap_scan)


def test_api_key_is_a_header_and_does_not_mutate_query(monkeypatch):
    calls = []

    class Response:
        @staticmethod
        def raise_for_status():
            pass

        @staticmethod
        def json():
            return {"version": "test"}

    def get(url, **kwargs):
        calls.append((url, kwargs))
        return Response()

    monkeypatch.setattr(zap_scan.requests, "get", get)
    monkeypatch.setattr(zap_scan, "ZAP_API_KEY", "synthetic-test-secret")
    monkeypatch.setattr(zap_scan, "ZAP_HOST", "127.0.0.1")
    params = {"scanId": "1"}

    assert zap_scan.zap_request("JSON/core/view/version/", params) == {
        "version": "test"
    }
    assert params == {"scanId": "1"}
    url, kwargs = calls[0]
    assert url.startswith("http://127.0.0.1:")
    assert kwargs["params"] == params
    assert kwargs["headers"] == {"X-ZAP-API-Key": "synthetic-test-secret"}
    assert kwargs["timeout"] == 30


def test_failed_api_request_does_not_expose_exception_details(monkeypatch, capsys):
    def fail(*_args, **_kwargs):
        raise requests.HTTPError("http://localhost/?apikey=synthetic-test-secret")

    monkeypatch.setattr(zap_scan.requests, "get", fail)
    result = zap_scan.zap_request("JSON/core/view/version/")

    assert result == {"error": "ZAP API request failed"}
    assert capsys.readouterr().out == "ZAP API request failed\n"


def test_report_waits_for_passive_alerts(monkeypatch, tmp_path):
    remaining = iter([{"recordsToScan": "3"}, {"recordsToScan": "0"}])
    calls = []

    def request(endpoint, _params=None):
        calls.append(endpoint)
        if endpoint == "JSON/pscan/view/recordsToScan/":
            return next(remaining)
        return {"alerts": [{"risk": "Medium", "name": "synthetic delayed alert"}]}

    monkeypatch.setattr(zap_scan, "zap_request", request)
    monkeypatch.setattr(zap_scan.time, "sleep", lambda _delay: None)
    result = zap_scan.generate_report("http://fixture", str(tmp_path / "report.json"))
    assert result["total"] == 1
    assert calls == [
        "JSON/pscan/view/recordsToScan/",
        "JSON/pscan/view/recordsToScan/",
        "JSON/alert/view/alerts/",
    ]


@pytest.mark.parametrize("scan", [zap_scan.spider_scan, zap_scan.active_scan])
def test_api_failure_cannot_be_treated_as_a_completed_scan(monkeypatch, scan):
    monkeypatch.setattr(zap_scan, "zap_request", lambda *_args: {"error": "failed"})
    with pytest.raises(RuntimeError, match="did not start"):
        scan("http://fixture")


def test_unavailable_passive_queue_does_not_write_a_clean_report(monkeypatch, tmp_path):
    monkeypatch.setattr(zap_scan, "zap_request", lambda *_args: {"error": "failed"})
    output = tmp_path / "report.json"
    with pytest.raises(RuntimeError, match="invalid scan status"):
        zap_scan.generate_report("http://fixture", str(output))
    assert not output.exists()


def test_runs_get_distinct_sessions_and_release_the_lock(monkeypatch, tmp_path):
    monkeypatch.setattr(zap_scan.Path, "home", lambda: tmp_path)
    calls = []

    def request(endpoint, params):
        calls.append((endpoint, params))
        return {"Result": "OK"}

    monkeypatch.setattr(zap_scan, "zap_request", request)
    for _ in range(2):
        with zap_scan.scan_session():
            pass
    assert len(calls) == 2
    assert all(c[0] == "JSON/core/action/newSession/" for c in calls)
    assert calls[0][1]["name"] != calls[1][1]["name"]
    assert all(c[1]["overwrite"] == "false" for c in calls)
    assert (tmp_path / ".codeanalytics-scan.lock").stat().st_mode & 0o777 == 0o600


def test_failed_session_creation_does_not_run_the_scan(monkeypatch, tmp_path):
    monkeypatch.setattr(zap_scan.Path, "home", lambda: tmp_path)
    monkeypatch.setattr(zap_scan, "zap_request", lambda *_args: {"error": "failed"})
    with (
        pytest.raises(RuntimeError, match="isolated scan session"),
        zap_scan.scan_session(),
    ):
        pytest.fail("must not scan with stale findings")


def test_session_blocks_another_owner_until_it_finishes(monkeypatch, tmp_path):
    monkeypatch.setattr(zap_scan.Path, "home", lambda: tmp_path)
    monkeypatch.setattr(zap_scan, "zap_request", lambda *_args: {"Result": "OK"})
    with (tmp_path / ".codeanalytics-scan.lock").open("a") as other:
        with zap_scan.scan_session():
            with pytest.raises(BlockingIOError):
                zap_scan.fcntl.flock(
                    other, zap_scan.fcntl.LOCK_EX | zap_scan.fcntl.LOCK_NB
                )
        zap_scan.fcntl.flock(other, zap_scan.fcntl.LOCK_EX | zap_scan.fcntl.LOCK_NB)
        zap_scan.fcntl.flock(other, zap_scan.fcntl.LOCK_UN)


def test_configured_authentication_failure_never_falls_back_to_anonymous(monkeypatch):
    monkeypatch.setattr(zap_scan, "AUTH_TENANT_ID", "synthetic-tenant")
    monkeypatch.setattr(zap_scan, "get_azuread_token", lambda: None)
    monkeypatch.setattr(
        zap_scan, "spider_scan", lambda *_args: pytest.fail("anonymous scan")
    )
    args = SimpleNamespace(
        target="http://fixture", type="spider", depth=1, output="unused"
    )
    with pytest.raises(RuntimeError, match="authentication failed"):
        zap_scan._run_scan(args)  # pylint: disable=protected-access


def test_missing_alerts_are_not_an_empty_success_report(monkeypatch):
    monkeypatch.setattr(zap_scan, "zap_request", lambda *_args: {"error": "failed"})
    with pytest.raises(TypeError, match="could not be retrieved"):
        zap_scan.get_alerts("http://fixture")
