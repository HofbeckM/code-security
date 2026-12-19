"""Protect ZAP's loopback API authentication and error diagnostics."""

import requests

from scanners.zap.scripts import zap_scan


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
