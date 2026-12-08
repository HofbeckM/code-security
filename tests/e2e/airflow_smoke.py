"""Exercise FAB auth, API dispatch and a real Gitleaks task via LocalExecutor."""

import os
import time

import requests
from dotenv import load_dotenv

from scripts import scan_runs
from scripts.airflow_orchestrator import api, dag_id, dispatch
from scripts.config_manager import get_config

load_dotenv(".env.airflow-smoke")
os.environ["AIRFLOW_API_URL"] = "http://127.0.0.1:18080"
assert requests.get(
    os.environ["AIRFLOW_API_URL"] + "/api/v2/dags", timeout=10
).status_code in {401, 403}
for _ in range(90):
    dags = api("GET", "/dags")["dags"]
    if any(d["dag_id"] == dag_id("smoke") for d in dags):
        break
    time.sleep(2)
else:
    raise RuntimeError("Airflow did not discover the configured DAG")
repo = get_config().get_repository("smoke")
record = scan_runs.create_run(
    repo,
    {
        "scanners": ["gitleaks"],
        "skip_clone": True,
        "skip_sonarqube": True,
        "import_only": False,
    },
    trigger="smoke",
    executor="airflow",
)
dispatch(record)
for _ in range(120):
    result = api("GET", f"/dags/{dag_id('smoke')}/dagRuns/{record['run_id']}")
    if result["state"] in {"success", "failed"}:
        assert result["state"] == "success", result["state"]
        assert scan_runs.get_run(record["run_id"])["status"] == "succeeded"
        print(
            "Airflow FAB auth, DAG dispatch, real Gitleaks scan "
            "and run history passed"
        )
        break
    time.sleep(2)
else:
    raise RuntimeError("Airflow scan did not finish")
