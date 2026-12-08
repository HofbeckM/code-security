"""Initialize an opt-in Airflow database and one operator, without password argv."""

import os
import subprocess

from airflow.providers.fab.auth_manager.cli_commands.utils import (
    get_application_builder,
)

subprocess.run(["airflow", "db", "migrate"], check=True)
with get_application_builder() as builder:
    username = os.environ["AIRFLOW_API_USER"]
    if not builder.sm.find_user(username=username):
        role = builder.sm.find_role("Admin")
        if role is None or not builder.sm.add_user(
            username,
            "CodeAnalytics",
            "Operator",
            "operator@localhost.invalid",
            role,
            os.environ["AIRFLOW_API_PASSWORD"],
        ):
            raise RuntimeError("Airflow operator creation failed")
