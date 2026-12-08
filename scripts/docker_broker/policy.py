"""Closed operation schemas and central, caller-independent resource limits."""

import re
from dataclasses import dataclass, fields
from pathlib import Path
from urllib.parse import urlsplit

import yaml

NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
REPORT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,155}\.json\Z")
IMAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,511}\Z")
PROJECT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
SCANNERS = {
    "trivy",
    "osv",
    "gitleaks",
    "dependency_check",
    "zap",
    "sonarqube",
    "unused_deps",
}
OPERATIONS = {
    "health": set(),
    "status": set(),
    "available": {"scanner"},
    "trivy_fs": {"repo_name", "report_name", "severity"},
    "trivy_image": {"repo_name", "image", "index", "severity", "timeout"},
    "cleanup_trivy_images": {"repo_name"},
    "osv": {"repo_name"},
    "dependency_check": {"repo_name", "report_name", "timeout"},
    "gitleaks": {"repo_name", "report_name"},
    "zap_prepare": {"repo_name"},
    "zap_scan": {"repo_name", "url", "scan_type", "report_name", "timeout"},
    "sonarqube": {"repo_name", "project_key", "host_url", "token", "timeout"},
}


def integer_between(value, low, high):
    """Booleans are not integer resource limits or indexes."""
    return (
        isinstance(value, int) and not isinstance(value, bool) and low <= value <= high
    )


def valid_url(value):
    """Only HTTP destinations without userinfo or control characters."""
    if (
        not isinstance(value, str)
        or len(value) > 2048
        or any(ord(c) < 32 for c in value)
    ):
        return False
    try:
        parsed = urlsplit(value)
        return (
            parsed.scheme in {"http", "https"}
            and bool(parsed.hostname)
            and parsed.username is None
            and parsed.password is None
        )
    except ValueError:
        return False


@dataclass(frozen=True)
class Policy:
    """Only the broker reads this file; callers cannot override these limits."""

    max_concurrent: int = 3
    max_timeout: int = 3600
    max_snapshot_bytes: int = 134217728
    max_snapshot_files: int = 50000
    max_image_bytes: int = 2147483648
    sonar_memory: str = "2g"
    sonar_cpus: str = "2"
    sonar_pids: int = 256
    local_image_prefixes: tuple[str, ...] = ("codeanalytics/",)

    @classmethod
    def load(cls, path: Path):
        """Reject policy typos, zero/unlimited resources and wildcard namespaces."""
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or set(data) - {f.name for f in fields(cls)}:
            raise ValueError("Invalid broker policy fields")
        for field in (
            "max_concurrent",
            "max_timeout",
            "max_snapshot_bytes",
            "max_snapshot_files",
            "max_image_bytes",
            "sonar_pids",
        ):
            if not integer_between(
                data.get(field, getattr(cls(), field)), 1, 2**63 - 1
            ):
                raise ValueError(f"Invalid broker limit: {field}")
        for field in ("sonar_memory", "sonar_cpus"):
            value = str(data.get(field, getattr(cls(), field)))
            pattern = (
                r"[0-9]+(?:\.[0-9]+)?[kmg]?"
                if field == "sonar_memory"
                else r"[0-9]+(?:\.[0-9]+)?"
            )
            if not re.fullmatch(pattern, value) or float(value.rstrip("kmg")) <= 0:
                raise ValueError(f"Invalid broker limit: {field}")
            data[field] = value
        prefixes = data.get("local_image_prefixes", ["codeanalytics/"])
        if not isinstance(prefixes, list) or not all(
            isinstance(p, str) and IMAGE.fullmatch(p) and p.endswith("/")
            for p in prefixes
        ):
            raise ValueError(
                "Local image prefixes must be explicit namespaces ending in /"
            )
        data["local_image_prefixes"] = tuple(prefixes)
        return cls(**data)

    def validate(self, request):
        """No argv, mounts, container IDs, environment or API passthrough."""
        if not isinstance(request, dict) or set(request) - {
            "operation",
            "params",
            "frozen",
        }:
            raise ValueError("Invalid request fields")
        operation, params = request.get("operation"), request.get("params")
        if not isinstance(operation, str) or operation not in OPERATIONS:
            raise ValueError("Unknown broker operation")
        if not isinstance(params, dict) or set(params) != OPERATIONS[operation]:
            raise ValueError("Invalid operation parameters")
        frozen = request.get("frozen")
        if frozen is not None and not isinstance(frozen, bool):
            raise ValueError("Invalid database policy")
        for field, pattern in {
            "repo_name": NAME,
            "report_name": REPORT,
            "image": IMAGE,
            "project_key": PROJECT,
        }.items():
            if field in params and (
                not isinstance(params[field], str)
                or not pattern.fullmatch(params[field])
            ):
                raise ValueError(f"Invalid {field}")
        if "scanner" in params and (
            not isinstance(params["scanner"], str) or params["scanner"] not in SCANNERS
        ):
            raise ValueError("Unknown scanner")
        if "timeout" in params and not integer_between(
            params["timeout"], 1, self.max_timeout
        ):
            raise ValueError("Invalid timeout")
        if "index" in params and not integer_between(params["index"], 0, 10000):
            raise ValueError("Invalid image index")
        self._scan_options(params)
        return operation, params, frozen

    @staticmethod
    def _scan_options(params):
        if "severity" in params and (
            not isinstance(params["severity"], str)
            or not params["severity"]
            or set(params["severity"].split(","))
            - {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
        ):
            raise ValueError("Invalid severity")
        for field in ("url", "host_url"):
            if field in params and not valid_url(params[field]):
                raise ValueError("Invalid scan URL")
        if "scan_type" in params and params["scan_type"] not in (
            "baseline",
            "full",
            "api",
        ):
            raise ValueError("Invalid ZAP scan type")
        if "token" in params and (
            not isinstance(params["token"], str)
            or not 1 <= len(params["token"]) <= 4096
            or any(c in params["token"] for c in "\r\n\0")
        ):
            raise ValueError("Invalid Sonar token")
