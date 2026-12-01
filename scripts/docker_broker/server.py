"""Bounded private Unix broker; never a TCP or Docker API proxy."""

import logging
import os
import socketserver
import stat
import threading
from pathlib import Path

from scripts.docker_broker.backend import Backend
from scripts.docker_broker.client import (
    MAX_REQUEST,
    MAX_RESPONSE,
    BrokerError,
    receive,
    send,
)
from scripts.docker_broker.policy import Policy

LOG = logging.getLogger("docker-broker")


class Handler(socketserver.BaseRequestHandler):
    """One operation per connection; never log request bodies or tokens."""

    def handle(self):
        self.request.settimeout(10)
        try:
            message = receive(self.request, MAX_REQUEST)
            if message.get("operation") == "health":
                result = self.server.backend_factory().dispatch(message)
            else:
                if not self.server.operation_slots.acquire(timeout=10):
                    raise BrokerError("Docker broker is busy")
                try:
                    result = self.server.backend_factory().dispatch(message)
                finally:
                    self.server.operation_slots.release()
            send(self.request, result, MAX_RESPONSE)
        except (ValueError, BrokerError) as exc:
            send(self.request, {"error": str(exc)}, MAX_RESPONSE)
        except OSError:
            LOG.warning("Broker operation failed (I/O); request contents omitted")
            try:
                send(self.request, {"error": "Broker I/O failure"}, MAX_RESPONSE)
            except OSError:
                pass
        except Exception:  # pylint: disable=broad-exception-caught
            LOG.error("Broker operation failed; request contents omitted")
            send(self.request, {"error": "Broker operation failed"}, MAX_RESPONSE)


class Server(socketserver.ThreadingUnixStreamServer):
    """Bound operations and readers, reserving capacity for health probes."""

    daemon_threads = True

    def __init__(self, path, backend_factory, max_concurrent):
        self.backend_factory = backend_factory
        self.slots = threading.BoundedSemaphore(max_concurrent + 4)
        self.operation_slots = threading.BoundedSemaphore(max_concurrent)
        super().__init__(path, Handler)

    def verify_request(self, request, client_address):
        return self.slots.acquire(blocking=False)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


def main():
    """Run immutable broker code with read-only operator policy."""
    if os.getuid() == 0:
        raise ValueError("Docker broker must run as an unprivileged user")
    logging.basicConfig(level=logging.INFO)
    policy = Policy.load(
        Path(os.getenv("DOCKER_BROKER_POLICY", "/workspace/config/docker-broker.yaml"))
    )
    project = os.environ["DOCKER_BROKER_PROJECT"]
    path = Path(os.getenv("DOCKER_BROKER_SOCKET", "/run/docker-broker/broker.sock"))
    path.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
    if path.exists() or path.is_symlink():
        info = path.lstat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid():
            raise ValueError("Refusing to replace an unexpected broker socket path")
        path.unlink()
    backend = Backend(policy, project)
    backend.work.mkdir(mode=0o700, parents=True, exist_ok=True)
    backend.images.mkdir(mode=0o755, parents=True, exist_ok=True)
    with Server(
        str(path), lambda: Backend(policy, project), policy.max_concurrent
    ) as server:
        path.chmod(0o660)
        LOG.info("Docker broker listening on its private Unix socket")
        server.serve_forever()


if __name__ == "__main__":
    main()
