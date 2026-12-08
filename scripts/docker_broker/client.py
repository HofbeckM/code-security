"""Bounded JSON over a private Unix socket; no Docker API forwarding."""

import json
import os
import socket
import struct

MAX_REQUEST = 65536
MAX_RESPONSE = 67108864


class BrokerError(RuntimeError):
    """Rejected request, unavailable broker or invalid response."""


def receive(sock, limit):
    """Read one length-prefixed object without unbounded allocation."""

    def exact(size):
        value = bytearray()
        while len(value) < size:
            part = sock.recv(min(size - len(value), 65536))
            if not part:
                raise BrokerError("Incomplete broker message")
            value.extend(part)
        return value

    size = struct.unpack("!I", exact(4))[0]
    if not 0 < size <= limit:
        raise BrokerError("Broker message exceeds size limit")
    result = json.loads(exact(size))
    if not isinstance(result, dict):
        raise BrokerError("Broker message must be an object")
    return result


def send(sock, value, limit):
    """Send one bounded message; credentials are never logged."""
    body = json.dumps(value).encode("utf-8")
    if len(body) > limit:
        raise BrokerError("Broker message exceeds size limit")
    sock.sendall(struct.pack("!I", len(body)) + body)


def request(operation, *, frozen=None, **params):
    """Request a finite operation; failure never falls back to local Docker."""
    path = os.getenv("DOCKER_BROKER_SOCKET", "/run/docker-broker/broker.sock")
    try:
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(max(15, params.get("timeout", 600) + 45))
            sock.connect(path)
            send(
                sock,
                {"operation": operation, "params": params, "frozen": frozen},
                MAX_REQUEST,
            )
            result = receive(sock, MAX_RESPONSE)
    except (OSError, ValueError) as exc:
        raise BrokerError("Docker broker unavailable or invalid response") from exc
    if "error" in result:
        raise BrokerError(str(result["error"]))
    return result
