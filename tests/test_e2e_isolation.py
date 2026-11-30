"""The DefectDojo end-to-end fixture must not depend on an earlier run."""

import subprocess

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
