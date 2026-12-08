"""One Airflow DAG per enabled repository, using the central UTC schedule."""

from datetime import datetime, timedelta, timezone

import os

import yaml
from airflow.sdk import DAG
from airflow.providers.standard.operators.python import PythonOperator

from scripts.airflow_orchestrator import dag_id, execute

with open(
    os.getenv("CODEANALYTICS_CONFIG", "/workspace/config/repositories.yaml"),
    encoding="utf-8",
) as handle:
    config = yaml.safe_load(handle) or {}
schedules = config.get("schedule") or {}
default_schedule = schedules.get("default", "0 2 * * *")
custom = schedules.get("custom_schedules") or {}


def run_repository(repo_key, **context):
    """No templated shell: validate conf and execute the existing scan workflow."""
    execute(repo_key, context["dag_run"].conf)


for key, repo in (config.get("repositories") or {}).items():
    if not repo.get("enabled", True):
        continue
    with DAG(
        dag_id=dag_id(key),
        description=f"CodeAnalytics: {key}",
        schedule=repo.get("schedule") or custom.get(key, default_schedule),
        start_date=datetime(2026, 1, 1, tzinfo=timezone.utc),
        catchup=False,
        is_paused_upon_creation=False,
        max_active_runs=1,
        tags=["codeanalytics"],
    ) as dag:
        PythonOperator(
            task_id="scan",
            python_callable=run_repository,
            op_kwargs={"repo_key": key},
            retries=0,
            execution_timeout=timedelta(hours=2),
        )
    globals()[dag.dag_id] = dag
