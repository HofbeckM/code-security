"""Airflow REST dispatch and scan entrypoint; no shell or Docker API access."""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import UTC, datetime
from urllib.parse import quote, urlsplit

import requests

from scripts import scan_runs
from scripts.config_manager import SCANNERS, get_config

OPTIONS = {"scanners", "skip_clone", "skip_sonarqube", "import_only"}


def dag_id(repo_key: str) -> str:
    """Stable, collision-resistant ID, independent of punctuation in repo keys."""
    return "codeanalytics_" + hashlib.sha256(repo_key.encode()).hexdigest()[:32]


def api(method: str, path: str, **kwargs) -> dict:
    """Authenticate with FAB, then call the Airflow 3 public API."""
    base = os.environ["AIRFLOW_API_URL"].rstrip("/")
    url = urlsplit(base)
    if (
        url.scheme not in {"http", "https"}
        or not url.netloc
        or url.username is not None
    ):
        raise ValueError("Invalid AIRFLOW_API_URL")
    session = requests.Session()
    response = session.post(
        base + "/auth/token",
        json={
            "username": os.environ["AIRFLOW_API_USER"],
            "password": os.environ["AIRFLOW_API_PASSWORD"],
        },
        timeout=30,
        allow_redirects=False,
    )
    if response.status_code not in {200, 201}:
        raise RuntimeError(f"Airflow authentication failed ({response.status_code})")
    token = response.json()["access_token"]
    response = session.request(
        method,
        base + "/api/v2" + path,
        headers={"Authorization": f"Bearer {token}"},
        timeout=30,
        allow_redirects=False,
        **kwargs,
    )
    if not 200 <= response.status_code < 300:
        raise RuntimeError(f"Airflow API failed ({response.status_code})")
    return response.json()


def dispatch(record: dict) -> dict:
    """Queue an existing local run record in its configured repository DAG."""
    options = record["options"]
    validate_options(options)
    now = datetime.now(UTC).isoformat()
    return api(
        "POST",
        f"/dags/{quote(dag_id(record['repo_key']), safe='')}/dagRuns",
        json={
            "dag_run_id": record["run_id"],
            "logical_date": now,
            "conf": {"run_id": record["run_id"], **options},
        },
    )


def validate_options(options: dict) -> None:
    """Reject arbitrary command/config/path fields in manual DAG requests."""
    if not isinstance(options, dict) or set(options) - OPTIONS:
        raise ValueError("Unsupported scan options")
    scanners = options.get("scanners")
    if scanners is not None and (
        not isinstance(scanners, list)
        or not all(isinstance(s, str) and s in SCANNERS for s in scanners)
    ):
        raise ValueError("Invalid scanner list")
    for key in OPTIONS - {"scanners"}:
        if key in options and not isinstance(options[key], bool):
            raise ValueError(f"{key} must be boolean")


def execute(repo_key: str, conf: dict | None = None) -> None:
    """Run from the DAG in the separate locked scanner environment."""
    conf = dict(conf or {})
    run_id = conf.pop("run_id", None)
    validate_options(conf)
    command = [
        "/workspace/.venv/bin/python",
        "-m",
        "scripts.airflow_orchestrator",
        repo_key,
    ]
    if run_id is not None:
        if not isinstance(run_id, str) or not re.fullmatch(
            r"[A-Za-z0-9_-]{1,200}", run_id
        ):
            raise ValueError("Invalid run ID")
        command.extend(["--run-id", run_id])
    subprocess.run(
        command,
        input=json.dumps(conf),
        text=True,
        check=True,
        timeout=int(os.getenv("ARQ_JOB_TIMEOUT", "7200")),
    )


def main() -> None:
    """Scanner-environment entrypoint; the DAG fails when the scan fails."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo")
    parser.add_argument("--run-id")
    args = parser.parse_args()
    options = json.load(sys.stdin)
    validate_options(options)
    config = get_config(reload=True)
    repo = config.get_repository(args.repo)
    if repo is None or not repo.enabled:
        raise ValueError("Repository is absent or disabled")
    if args.run_id:
        record = scan_runs.get_run(args.run_id)
        if (
            record is None
            or record["repo_key"] != repo.key
            or record.get("executor") != "airflow"
        ):
            raise ValueError("Run is not an Airflow run for this repository")
        if record["options"] != options:
            raise ValueError("Run options do not match the queued record")
    else:
        record = scan_runs.create_run(
            repo, options, trigger="airflow", executor="airflow"
        )
    result = scan_runs.execute_run(record["run_id"])
    if result["status"] not in {"succeeded", "cancelled"}:
        raise RuntimeError(f"Scan {record['run_id']} ended with {result['status']}")


if __name__ == "__main__":
    main()
