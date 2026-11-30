"""
Proof that a pull request run reads its own SonarQube analysis.

Pull request runs of one project share the SonarQube projects of the
Testcenter. The export reads "the latest analysis of the project", so another
run uploading in between would give this run the issues of a foreign analysis.
The scanner writes ``report-task.txt`` with the id of the Compute Engine task
of its upload; the task names the analysis it produced. The export is accepted
only if that analysis is the latest one of the project before and after the
issues were read. Anything else is an error (fail closed).
"""

import os
import shutil
import time
from pathlib import Path

import requests

REPORT_TASK = "report-task.txt"
WORK_PREFIX = ".sonar-work-"
POLL_SECONDS = 5.0
_PRUNED = frozenset({".git", "node_modules"})
_FINAL_FAILURES = ("FAILED", "CANCELED")


class SonarAnalysisError(RuntimeError):
    """The analysis of this run could not be shown to be the one that was read."""


def work_dir(repo_path: Path) -> Path:
    """Folder next to the checkout that receives the scanner's working files."""
    return repo_path.parent / f"{WORK_PREFIX}{repo_path.name}"


def prepare_work_dir(repo_path: Path) -> Path:
    """Empty, world-writable folder (the scanner container uses its own user)."""
    folder = work_dir(repo_path)
    remove_work_dir(repo_path)
    folder.mkdir(parents=True)
    folder.chmod(0o777)
    return folder


def remove_work_dir(repo_path: Path) -> None:
    shutil.rmtree(work_dir(repo_path), ignore_errors=True)


def find_report_task(repo_path: Path) -> Path | None:
    """The newest ``report-task.txt`` of the scanner run, or ``None``."""
    found: list[Path] = []
    for root in (work_dir(repo_path), repo_path):
        for folder, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if d not in _PRUNED]
            if REPORT_TASK in files:
                found.append(Path(folder) / REPORT_TASK)
    return max(found, key=lambda path: path.stat().st_mtime, default=None)


def read_task_id(task_file: Path) -> str:
    """The ``ceTaskId`` of a ``report-task.txt``."""
    try:
        lines = task_file.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise SonarAnalysisError(f"{REPORT_TASK} not readable: {exc}") from exc
    for line in lines:
        name, _sep, value = line.partition("=")
        if name.strip() == "ceTaskId" and value.strip():
            return value.strip()
    raise SonarAnalysisError(f"{REPORT_TASK} names no ceTaskId")


def _get(url: str, token: str, **params) -> dict:
    try:
        response = requests.get(
            url,
            params=params,
            headers={"Authorization": f"Bearer {token}"},
            timeout=30,
        )
        response.raise_for_status()
        return response.json()
    except (requests.RequestException, ValueError) as exc:
        raise SonarAnalysisError(f"SonarQube request failed: {exc}") from exc


def own_analysis_id(
    sonar_url: str, token: str, task_id: str, project_key: str, timeout: int = 600
) -> str:
    """Waits for the task of this run and returns the analysis it produced."""
    deadline = time.monotonic() + timeout
    while True:
        task = _get(f"{sonar_url}/api/ce/task", token, id=task_id).get("task") or {}
        status = task.get("status")
        if status == "SUCCESS" and task.get("analysisId"):
            if task.get("componentKey", project_key) != project_key:
                raise SonarAnalysisError(
                    f"task {task_id} belongs to another project than {project_key}"
                )
            return task["analysisId"]
        if status in _FINAL_FAILURES or status == "SUCCESS":
            raise SonarAnalysisError(f"analysis task {task_id} ended as {status}")
        if time.monotonic() >= deadline:
            raise SonarAnalysisError(f"analysis task {task_id} did not finish in time")
        time.sleep(POLL_SECONDS)


def latest_analysis_id(sonar_url: str, token: str, project_key: str) -> str | None:
    data = _get(
        f"{sonar_url}/api/project_analyses/search", token, project=project_key, ps=1
    )
    analyses = data.get("analyses") or []
    return analyses[0].get("key") if analyses else None


def require_latest(
    sonar_url: str, token: str, project_key: str, analysis_id: str, when: str
) -> None:
    """Raises unless the analysis of this run is the latest one of the project."""
    latest = latest_analysis_id(sonar_url, token, project_key)
    if latest != analysis_id:
        raise SonarAnalysisError(
            f"the latest analysis of {project_key} is not the one of this run "
            f"({when}); another run uploaded to the same project"
        )
