"""The broker worker exports through Docker DNS, without a host bind path."""

import pytest

from scripts.format_converter import _normalize_sonar_url


@pytest.mark.parametrize(
    ("executor", "host_root", "expected"),
    [
        ("broker", "", "http://sonarqube:9000"),
        ("docker", "/host/checkout", "http://sonarqube:9000"),
        ("native", "", "http://localhost:9001"),
    ],
)
def test_sonar_export_uses_the_callers_network(
    monkeypatch, executor, host_root, expected
):
    monkeypatch.setenv("SCAN_EXECUTOR", executor)
    monkeypatch.setenv("HOST_PROJECT_ROOT", host_root)
    assert _normalize_sonar_url("http://sonarqube:9000") == expected


def test_explicit_sonar_api_address_is_preserved(monkeypatch):
    monkeypatch.setenv("SCAN_EXECUTOR", "broker")
    monkeypatch.delenv("HOST_PROJECT_ROOT", raising=False)
    assert (
        _normalize_sonar_url("https://analysis.example") == "https://analysis.example"
    )
