"""Executors that run the scanner programs (docker containers or native)."""

import os

from scripts.executors.base import (
    TRIVY_IMAGE_SUBDIR,
    Executor,
    ExecutorUnsupportedError,
)
from scripts.executors.broker import BrokerExecutor
from scripts.executors.docker import DockerExecutor
from scripts.executors.native import NativeExecutor

DEFAULT_EXECUTOR = "docker"

_EXECUTORS: dict[str, type[Executor]] = {
    "docker": DockerExecutor,
    "native": NativeExecutor,
    "broker": BrokerExecutor,
}

__all__ = [
    "DEFAULT_EXECUTOR",
    "TRIVY_IMAGE_SUBDIR",
    "Executor",
    "ExecutorUnsupportedError",
    "get_executor",
]


def get_executor() -> Executor:
    """Executor selected by SCAN_EXECUTOR (``docker`` by default)."""
    name = os.getenv("SCAN_EXECUTOR", "").strip().lower() or DEFAULT_EXECUTOR
    try:
        return _EXECUTORS[name]()
    except KeyError:
        raise ValueError(
            f"Unknown SCAN_EXECUTOR '{name}' (valid: {', '.join(sorted(_EXECUTORS))})"
        ) from None
