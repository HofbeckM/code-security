"""
Read-only DefectDojo access for pull request runs.

A pull request run must never change the ticket store. It only needs to know
which findings are risk-accepted so that the quality gate does not count
them. DEFECTDOJO_READ_API_KEY should use a least-privileged product account.
This client refuses every non-GET request, but cannot restrict the token's
server-side rights. Prefer accepted-key artifacts for untrusted PR jobs.
"""

import os

from scripts.config_manager import DefectDojoSettings

from .base import TrackerError
from .defectdojo import DefectDojoClient, DefectDojoTracker
from .engine import plan_sync

READ_KEY_ENV = "DEFECTDOJO_READ_API_KEY"


class ReadOnlyDefectDojoClient(DefectDojoClient):
    """DefectDojo client that only issues GET requests."""

    def request(self, method: str, path: str, **kwargs):
        if method.upper() != "GET":
            raise TrackerError(f"Read-only client refuses {method} {path}")
        return super().request(method, path, **kwargs)


class ReadOnlyDefectDojoTracker(DefectDojoTracker):
    """Reads the risk-accepted findings of a product, writes nothing."""

    def __init__(self, product: str, settings: DefectDojoSettings, branch: str = ""):
        super().__init__(product, settings, branch)
        self._client = ReadOnlyDefectDojoClient(
            os.getenv("DEFECTDOJO_URL", ""), os.getenv(READ_KEY_ENV, "")
        )

    def sync(self, findings: list[dict], complete_tools: set[str]) -> dict:
        raise TrackerError("Read-only tracker cannot sync")

    def read_accepted_keys(
        self, findings: list[dict], complete_tools: set[str]
    ) -> set[str]:
        """Dedup keys of the current findings that are risk-accepted."""
        tickets = [self._ticket(raw) for raw in self._findings()]
        return plan_sync(
            findings, tickets, complete_tools, self._policy()
        ).accepted_keys
