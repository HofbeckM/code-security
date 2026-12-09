"""A throwaway DefectDojo instance for the end-to-end tests.

Starts ``docker-compose.defectdojo.yml`` under its own compose project name,
creates a reader account, and removes its own containers and volumes
afterwards (never anything else). All credentials are generated for the
run and exist only in memory and in the environment of the compose
processes; they are not logged.
"""

import os
import secrets
import subprocess
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import requests

COMPOSE_FILE = Path(__file__).with_name("docker-compose.defectdojo.yml")
PROJECT = "codeanalytics-e2e-dd"
READY_TIMEOUT = 300
READER = "e2e-reader"
PRODUCT_TYPE = "CodeAnalytics"


def compose(env: dict[str, str], *args: str, check: bool = True):
    """Runs ``docker compose`` for the test project (errors carry its output)."""
    try:
        return subprocess.run(
            ["docker", "compose", "-p", PROJECT, "-f", str(COMPOSE_FILE), *args],
            env={**os.environ, **env},
            capture_output=True,
            text=True,
            check=check,
            timeout=900,
        )
    except subprocess.CalledProcessError as error:
        raise RuntimeError(
            f"docker compose {' '.join(args)} failed ({error.returncode}): "
            f"{(error.stderr or '').strip()}"
        ) from error


def _generated_environment() -> dict[str, str]:
    return {
        "E2E_DD_DB_PASSWORD": secrets.token_hex(16),
        "E2E_DD_SECRET_KEY": secrets.token_hex(32),
        "E2E_DD_AES_KEY": secrets.token_hex(16),  # 32 characters
        "E2E_DD_ADMIN_PASSWORD": secrets.token_hex(16),
    }


class DefectDojoApi:
    """Small client for the checks of the tests (not the code under test)."""

    def __init__(self, base_url: str, token: str):
        self.base = f"{base_url}/api/v2"
        self.token = token

    def request(self, method: str, path: str, **kwargs) -> requests.Response:
        response = requests.request(
            method,
            f"{self.base}{path}",
            headers={"Authorization": f"Token {self.token}"},
            timeout=60,
            **kwargs,
        )
        response.raise_for_status()
        return response

    def findings(self, product: str) -> list[dict]:
        """All findings of a product (full records), ordered by id."""
        products = self.request(
            "GET", "/products/", params={"limit": 500, "name": product}
        ).json()["results"]
        product_id = next(
            (item["id"] for item in products if item["name"] == product), None
        )
        if product_id is None:
            return []
        found = self.request(
            "GET",
            "/findings/",
            params={"limit": 500, "product": product_id},
        ).json()["results"]
        return sorted(found, key=lambda finding: finding["id"])

    def by_key(self, product: str) -> dict[str, dict]:
        """Findings of a product by ``unique_id_from_tool``."""
        return {f["unique_id_from_tool"]: f for f in self.findings(product)}

    def patch(self, finding_id: int, payload: dict) -> dict:
        return self.request("PATCH", f"/findings/{finding_id}/", json=payload).json()

    def accept_risk(self, finding_id: int) -> None:
        """Marks a finding as risk-accepted the way an analyst does."""
        self.patch(finding_id, {"active": False, "risk_accepted": True})


class DefectDojoInstance(SimpleNamespace):
    """URL and credentials of the running instance."""

    url: str
    admin_key: str
    reader_key: str

    def __repr__(self) -> str:  # keeps the keys out of assertion output
        return f"DefectDojoInstance(url={self.url})"

    @property
    def admin(self) -> DefectDojoApi:
        return DefectDojoApi(self.url, self.admin_key)


def _token(url: str, username: str, password: str) -> str:
    response = requests.post(
        f"{url}/api/v2/api-token-auth/",
        json={"username": username, "password": password},
        timeout=30,
    )
    response.raise_for_status()
    return response.json()["token"]


def _wait_until_ready(url: str) -> None:
    deadline = time.monotonic() + READY_TIMEOUT
    while time.monotonic() < deadline:
        try:
            if requests.get(f"{url}/api/v2/oa3/schema/", timeout=10).ok:
                return
        except requests.RequestException:
            pass
        time.sleep(3)
    raise TimeoutError("DefectDojo did not become ready")


def _create_reader(url: str, admin_key: str, password: str) -> str:
    """Reader account that can see the products of the test product type."""
    admin = DefectDojoApi(url, admin_key)
    user = admin.request(
        "POST",
        "/users/",
        json={
            "username": READER,
            "password": password,
            "email": "reader@example.invalid",
            "is_active": True,
            "is_superuser": False,
        },
    ).json()
    # The product type exists before the first sync, so the reader sees every
    # product created below it.
    admin.request(
        "POST",
        "/product_types/",
        json={"name": PRODUCT_TYPE, "authorized_users": [user["id"]]},
    )
    return _token(url, READER, password)


@contextmanager
def defectdojo_instance() -> Iterator[DefectDojoInstance]:
    """Starts the instance, yields it, removes containers and volumes."""
    env = _generated_environment()
    reader_password = "Rd1-" + secrets.token_hex(16)  # passes the password rules
    # A run that was aborted leaves containers and volumes of this project
    # behind (with other generated passwords); start from nothing.
    compose(env, "down", "--volumes", "--remove-orphans", check=False)
    try:
        compose(env, "up", "-d", "--wait", "--wait-timeout", str(READY_TIMEOUT))
        host = compose(env, "port", "nginx", "8080").stdout.strip()
        url = f"http://{host}"
        _wait_until_ready(url)
        admin_key = _token(url, "admin", env["E2E_DD_ADMIN_PASSWORD"])
        yield DefectDojoInstance(
            url=url,
            admin_key=admin_key,
            reader_key=_create_reader(url, admin_key, reader_password),
        )
    finally:
        compose(env, "down", "--volumes", "--remove-orphans", check=False)
