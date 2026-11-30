"""Pull request runs read their own SonarQube analysis, never a foreign one.

A fake SonarQube API (127.0.0.1, in this process) stands in for the server.
"""

# The tests replace module attributes and reach into helpers.
# pylint: disable=protected-access

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from scripts import scan, scanners, sonar_analysis
from scripts.config_manager import RepositoryConfig
from scripts.format_converter import export_own_sonarqube_findings
from scripts.sonar_analysis import SonarAnalysisError
from tests.scan_support import redirect_scan_directories

ISSUE = {
    "key": "i1",
    "rule": "py:S1",
    "severity": "MAJOR",
    "type": "BUG",
    "message": "synthetic",
    "component": "k:app.py",
    "line": 1,
    "status": "OPEN",
    "tags": [],
}


class FakeSonar:
    """The few endpoints of the export; ``latest`` is the newest analysis."""

    def __init__(self):
        self.latest = "A-own"
        self.task = {"status": "SUCCESS", "analysisId": "A-own"}
        self.issues = [ISSUE]
        self.after_issues = None  # callable run once the issues were served
        self.requests: list[str] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # silence
                pass

            def do_GET(self):  # pylint: disable=invalid-name
                url = urlparse(self.path)
                outer.requests.append(url.path)
                params = parse_qs(url.query)
                if url.path == "/api/ce/task":
                    body = {"task": {"id": params["id"][0], **outer.task}}
                elif url.path == "/api/project_analyses/search":
                    body = {"analyses": [{"key": outer.latest}]}
                elif url.path == "/api/issues/search":
                    body = {
                        "issues": (
                            outer.issues if params["severities"][0] == "MAJOR" else []
                        ),
                        "total": (
                            len(outer.issues)
                            if params["severities"][0] == "MAJOR"
                            else 0
                        ),
                    }
                    if params["severities"][0] == "INFO" and outer.after_issues:
                        outer.after_issues()
                else:
                    self.send_error(404)
                    return
                data = json.dumps(body).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture(name="sonar")
def sonar_fixture(monkeypatch):
    server = FakeSonar()
    monkeypatch.setenv("SONAR_HOST_URL", server.url)
    monkeypatch.setenv("SONAR_TOKEN", "synthetic-token")
    monkeypatch.setattr(sonar_analysis, "POLL_SECONDS", 0.01)
    yield server
    server.close()


def write_task(folder, task_id="T1"):
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "report-task.txt"
    path.write_text(
        f"projectKey=k\nceTaskId={task_id}\nserverUrl=x\n", encoding="utf-8"
    )
    return path


# --- the export itself -------------------------------------------------------


def test_the_export_of_the_own_analysis_is_written(sonar, tmp_path):
    task = write_task(tmp_path / ".scannerwork")

    result = export_own_sonarqube_findings("k", tmp_path / "out", task)

    findings = json.loads(result.read_text(encoding="utf-8"))["findings"]
    assert len(findings) == 1
    assert "/api/ce/task" in sonar.requests


def test_an_analysis_without_issues_exports_nothing_and_is_no_error(sonar, tmp_path):
    sonar.issues = []
    task = write_task(tmp_path)

    assert export_own_sonarqube_findings("k", tmp_path / "out", task) is None


def test_a_foreign_latest_analysis_before_the_export_is_an_error(sonar, tmp_path):
    sonar.latest = "A-foreign"
    task = write_task(tmp_path)

    with pytest.raises(SonarAnalysisError, match="before the export"):
        export_own_sonarqube_findings("k", tmp_path / "out", task)

    assert "/api/issues/search" not in sonar.requests
    assert not (tmp_path / "out").exists()


def test_an_upload_during_the_export_is_an_error(sonar, tmp_path):
    def foreign_upload():
        sonar.latest = "A-foreign"

    sonar.after_issues = foreign_upload
    task = write_task(tmp_path)

    with pytest.raises(SonarAnalysisError, match="after the export"):
        export_own_sonarqube_findings("k", tmp_path / "out", task)

    assert not (tmp_path / "out").exists()


def test_a_task_that_waits_is_polled_until_it_is_done(sonar, tmp_path, monkeypatch):
    waits = ["PENDING", "IN_PROGRESS"]
    sonar.task = {"status": waits[0]}

    def advance(_seconds):
        waits.pop(0)
        sonar.task = (
            {"status": waits[0]}
            if waits
            else {"status": "SUCCESS", "analysisId": "A-own"}
        )

    monkeypatch.setattr(sonar_analysis.time, "sleep", advance)

    task = write_task(tmp_path)

    assert export_own_sonarqube_findings("k", tmp_path / "out", task)
    assert not waits


@pytest.mark.parametrize("status", ["FAILED", "CANCELED"])
def test_a_failed_task_is_an_error(sonar, tmp_path, status):
    sonar.task = {"status": status}
    task = write_task(tmp_path)

    with pytest.raises(SonarAnalysisError, match=status):
        export_own_sonarqube_findings("k", tmp_path / "out", task)


def test_a_task_of_another_project_is_an_error(sonar, tmp_path):
    sonar.task = {"status": "SUCCESS", "analysisId": "A-own", "componentKey": "other"}
    task = write_task(tmp_path)

    with pytest.raises(SonarAnalysisError, match="another project"):
        export_own_sonarqube_findings("k", tmp_path / "out", task)


def test_an_unreachable_server_is_an_error(tmp_path, monkeypatch):
    monkeypatch.setenv("SONAR_HOST_URL", "http://127.0.0.1:9")
    task = write_task(tmp_path)

    with pytest.raises(SonarAnalysisError, match="request failed"):
        export_own_sonarqube_findings("k", tmp_path / "out", task)


@pytest.mark.parametrize("content", ["", "projectKey=k\n", "ceTaskId=\n"])
def test_a_report_task_without_a_task_id_is_an_error(tmp_path, content):
    path = tmp_path / "report-task.txt"
    path.write_text(content, encoding="utf-8")

    with pytest.raises(SonarAnalysisError, match="ceTaskId"):
        sonar_analysis.read_task_id(path)


def test_the_newest_report_task_is_found_in_either_working_folder(tmp_path):
    repo = tmp_path / "repos" / "demo"
    write_task(repo / ".scannerwork", "OLD")
    newer = write_task(sonar_analysis.work_dir(repo), "NEW")
    newer.touch()
    assert sonar_analysis.find_report_task(repo) == newer
    assert sonar_analysis.find_report_task(tmp_path / "none") is None


# --- the scan step -----------------------------------------------------------


@pytest.fixture(name="step_env")
def step_env_fixture(tmp_path, monkeypatch, sonar):
    repos, reports = tmp_path / "repos", tmp_path / "reports"
    (repos / "demo").mkdir(parents=True)
    redirect_scan_directories(monkeypatch, reports, repos, (scan, scanners))
    repo = RepositoryConfig(key="demo", name="demo")

    def fake_scan(_repo, _suffix=""):
        write_task(repos / "demo" / ".scannerwork")
        return True

    monkeypatch.setattr(scan, "run_sonarqube_scan", fake_scan)
    return repo, reports / "demo", sonar


def test_a_pull_request_step_succeeds_with_its_own_analysis(step_env):
    repo, report_dir, _sonar = step_env

    result = scan._run_sonarqube_step(repo, report_dir, False, "-pr-head")

    assert result == {"sonarqube_scan": True}
    assert list((report_dir / "sonarqube").glob("sonarqube-*.json"))


def test_a_pull_request_step_fails_when_the_analysis_is_not_its_own(step_env):
    repo, report_dir, sonar = step_env
    sonar.latest = "A-foreign"

    result = scan._run_sonarqube_step(repo, report_dir, False, "-pr-head")

    assert result == {"sonarqube_scan": False}
    assert not (report_dir / "sonarqube").exists() or not list(
        (report_dir / "sonarqube").glob("*.json")
    )


def test_a_pull_request_step_fails_without_a_report_task(step_env, monkeypatch):
    repo, report_dir, _sonar = step_env
    monkeypatch.setattr(scan, "run_sonarqube_scan", lambda *_a: True)

    result = scan._run_sonarqube_step(repo, report_dir, False, "-pr-head")

    assert result == {"sonarqube_scan": False}


def test_a_pull_request_step_never_exports_without_a_scan_of_its_own(step_env):
    repo, report_dir, sonar = step_env

    assert scan._run_sonarqube_step(repo, report_dir, True, "-pr-head") == {}
    assert not sonar.requests


def test_the_main_run_keeps_its_export(step_env):
    repo, report_dir, sonar = step_env
    sonar.latest = "A-other"  # not checked for the main project key

    assert scan._run_sonarqube_step(repo, report_dir, False) == {"sonarqube_scan": True}
    assert "/api/ce/task" not in sonar.requests
