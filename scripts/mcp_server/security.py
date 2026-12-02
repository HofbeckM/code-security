"""
ASGI security layer in front of the MCP endpoint.

Order per request:
  1. Determine the client IP (X-Real-IP only from trusted proxies)
  2. Lockout after repeated failed logins (429)
  3. Verify the bearer token (401)
  4. Limit the body size (413) and read JSON-RPC
  5. Check the role against the called tools (403)
  6. Audit entry (who, from where, which tool with which arguments, status)
"""

import ipaddress
import json
import logging
import socket
import time
from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass, field

from .auth import Identity, TokenStore

audit_log = logging.getLogger("mcp-audit")

MAX_FAILURES = 10
FAILURE_WINDOW = 600
LOCKOUT_SECONDS = 900
_ARG_MAX = 300
_RESOLVE_TTL = 60


def _header(scope: dict, name: bytes) -> str:
    for key, value in scope.get("headers") or []:
        if key.lower() == name:
            return value.decode("latin-1")
    return ""


def _short(value) -> object:
    text = json.dumps(value, ensure_ascii=False, default=str)
    return value if len(text) <= _ARG_MAX else text[:_ARG_MAX] + "..."


_NOT_GUESSING = (
    "revoked:",
    "expired:",
    "missing-header",
    "empty",
    "unexpanded-variable",
)
# Hint for the client - Claude Code/VS Code sometimes display it on 401.
_HINTS = {
    "revoked": "Token revoked - configure a new personal token",
    "expired": "Token expired - configure a new personal token",
    "missing-header": "Header 'Authorization: Bearer <Token>' is missing",
    "unexpanded-variable": "Token variable not expanded in the client",
}


_WWW_AUTHENTICATE = b'Bearer realm="codeanalytics-mcp", error="invalid_token"'


@dataclass(frozen=True)
class _Rejection:
    """Rejected request: status, response, extra audit fields, headers."""

    status: int
    body: dict
    audit: dict = field(default_factory=dict)
    headers: list = field(default_factory=list)


class TrustedProxies:
    """Trusted proxies: CIDRs or hostnames (resolved periodically)."""

    def __init__(self, entries: Iterable[str]):
        self.networks = []
        self.hostnames = []
        for entry in (e.strip() for e in entries):
            if not entry:
                continue
            try:
                self.networks.append(ipaddress.ip_network(entry, strict=False))
            except ValueError:
                self.hostnames.append(entry)
        self._resolved: set[str] = set()
        self._resolved_at = 0.0

    def _resolve(self) -> set[str]:
        if self.hostnames and time.monotonic() - self._resolved_at > _RESOLVE_TTL:
            resolved: set[str] = set()
            for host in self.hostnames:
                try:
                    resolved.update(socket.gethostbyname_ex(host)[2])
                except OSError:
                    continue
            self._resolved, self._resolved_at = resolved, time.monotonic()
        return self._resolved

    def __contains__(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self.networks) or ip in self._resolve()


class SecurityMiddleware:
    """Authentication, authorization and audit for the MCP HTTP endpoint."""

    def __init__(
        self,
        app,
        store: TokenStore,
        tool_roles: dict[str, str],
        trusted_proxies: TrustedProxies,
        max_body: int = 1024 * 1024,
        public_paths: tuple[str, ...] = ("/healthz",),
    ):
        self.app = app
        self.store = store
        self.tool_roles = tool_roles
        self.trusted = trusted_proxies
        self.max_body = max_body
        self.public_paths = public_paths
        self._failures: dict[str, deque] = {}
        self._blocked: dict[str, float] = {}

    # --- Helpers ----------------------------------------------------------

    def client_ip(self, scope: dict) -> str:
        peer = (scope.get("client") or ("unknown", 0))[0]
        if peer in self.trusted:
            forwarded = _header(scope, b"x-real-ip").strip()
            try:
                return str(ipaddress.ip_address(forwarded))
            except ValueError:
                return peer
        return peer

    def _is_blocked(self, ip: str) -> bool:
        until = self._blocked.get(ip)
        if until and until > time.monotonic():
            return True
        self._blocked.pop(ip, None)
        return False

    def _record_failure(self, ip: str) -> None:
        now = time.monotonic()
        failures = self._failures.setdefault(ip, deque())
        failures.append(now)
        while failures and failures[0] < now - FAILURE_WINDOW:
            failures.popleft()
        if len(failures) >= MAX_FAILURES:
            self._blocked[ip] = now + LOCKOUT_SECONDS
            failures.clear()
            audit_log.warning(json.dumps({"event": "lockout", "ip": ip}))
        # Limit memory in case many different addresses fail.
        if len(self._failures) > 10000:
            self._failures.clear()

    @staticmethod
    async def _respond(send, status: int, body: dict, extra: list | None = None):
        payload = json.dumps(body).encode()
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(payload)).encode()),
            (b"cache-control", b"no-store"),
            *(extra or []),
        ]
        await send(
            {"type": "http.response.start", "status": status, "headers": headers}
        )
        await send({"type": "http.response.body", "body": payload})

    async def _read_body(self, receive) -> bytes | None:
        chunks, size = [], 0
        while True:
            message = await receive()
            if message["type"] != "http.request":
                break
            chunk = message.get("body", b"")
            size += len(chunk)
            if size > self.max_body:
                return None
            chunks.append(chunk)
            if not message.get("more_body"):
                break
        return b"".join(chunks)

    @staticmethod
    def _rpc_calls(body: bytes) -> list[dict]:
        try:
            parsed = json.loads(body or b"null")
        # JSONDecodeError and UnicodeDecodeError are both ValueErrors.
        except ValueError:
            return []
        messages = parsed if isinstance(parsed, list) else [parsed]
        return [m for m in messages if isinstance(m, dict)]

    def _authorize_calls(
        self, body: bytes, identity: Identity, record: dict
    ) -> tuple[int, dict] | None:
        """
        Checks every tools/call against the tool's minimum role and adds the
        calls to the audit record. Returns (status, response) on rejection.
        """
        calls = []
        for message in self._rpc_calls(body):
            entry: dict = {"rpc": message.get("method")}
            if entry["rpc"] == "tools/call":
                params = message.get("params")
                if not isinstance(params, dict):
                    record["calls"] = [entry]
                    return 400, {
                        "jsonrpc": "2.0",
                        "id": message.get("id"),
                        "error": {
                            "code": -32602,
                            "message": "Tool parameters must be an object",
                        },
                    }
                tool = str(params.get("name"))
                args = params.get("arguments") or {}
                entry["tool"] = tool
                entry["args"] = (
                    {k: _short(v) for k, v in args.items()}
                    if isinstance(args, dict)
                    else _short(args)
                )
                required = self.tool_roles.get(tool, "admin")
                if not identity.allows(required):
                    record |= {"calls": [entry], "required": required}
                    return 403, {
                        "jsonrpc": "2.0",
                        "id": message.get("id"),
                        "error": {
                            "code": -32003,
                            "message": f"Tool '{tool}' requires role '{required}' "
                            f"(token role: {identity.role})",
                        },
                    }
            calls.append(entry)
        if calls:
            record["calls"] = calls
        return None

    def _audit(self, record: dict) -> None:
        audit_log.info(json.dumps(record, ensure_ascii=False, default=str))

    # --- ASGI -------------------------------------------------------------

    def _authenticate(
        self, scope: dict, ip: str
    ) -> tuple[Identity | None, _Rejection | None]:
        scheme, _, presented = _header(scope, b"authorization").partition(" ")
        if scheme.lower() == "bearer":
            identity = self.store.verify(presented)
            if identity:
                return identity, None
        if not scheme:
            reason = "missing-header"
        elif scheme.lower() != "bearer":
            reason = f"scheme:{scheme[:20]}"
        else:
            reason = self.store.failure_reason(presented)
        # Revoked/expired tokens can never be valid - not a guessing attempt.
        # A forgotten client with an old token must not lock out the whole IP
        # (and with it working clients next to it). The same applies to
        # requests without any token (e.g. OAuth discovery by Claude Code).
        if not reason.startswith(_NOT_GUESSING):
            self._record_failure(ip)
        return None, _Rejection(
            401,
            {
                "error": "unauthorized",
                "error_description": _HINTS.get(reason.split(":")[0], "Invalid token"),
            },
            {"event": "auth_failed", "reason": reason},
            # No resource_metadata reference: the server deliberately offers no
            # OAuth, clients should use the bearer token directly.
            [(b"www-authenticate", _WWW_AUTHENTICATE)],
        )

    async def _read_post(
        self, scope: dict, receive, identity: Identity, record: dict
    ) -> tuple[bytes, _Rejection | None]:
        """Reads the body (with size limit) and checks the tool roles."""
        too_large = _Rejection(413, {"error": "request too large"})
        declared = _header(scope, b"content-length")
        if declared.isdigit() and int(declared) > self.max_body:
            return b"", too_large
        body = await self._read_body(receive)
        if body is None:
            return b"", too_large
        denied = self._authorize_calls(body, identity, record)
        if denied:
            return body, _Rejection(*denied)
        return body, None

    async def _reject(self, send, record: dict, rejection: _Rejection) -> None:
        self._audit(record | {"status": rejection.status} | rejection.audit)
        await self._respond(send, rejection.status, rejection.body, rejection.headers)

    async def _forward(self, scope, receive, send, body: bytes, record: dict):
        """Passes the (already read) request on to the MCP app."""
        started = record.pop("_started")
        pending = [{"type": "http.request", "body": body, "more_body": False}]

        async def replay():
            return pending.pop() if pending else await receive()

        logged = False

        async def send_wrapper(message):
            nonlocal logged
            # Log only calls with content, not every notification.
            if (
                message["type"] == "http.response.start"
                and not logged
                and (record.get("calls") or message["status"] >= 400)
            ):
                logged = True
                elapsed = round((time.monotonic() - started) * 1000)
                self._audit(record | {"status": message["status"], "ms": elapsed})
            await send(message)

        is_post = scope.get("method") == "POST"
        await self.app(scope, replay if is_post else receive, send_wrapper)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("path") in self.public_paths:
            await self.app(scope, receive, send)
            return

        ip = self.client_ip(scope)
        record = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "ip": ip,
            "method": scope.get("method"),
            "path": scope.get("path"),
        }
        if self._is_blocked(ip):
            await self._reject(
                send,
                record,
                _Rejection(
                    429, {"error": "too many failed logins"}, {"event": "blocked"}
                ),
            )
            return

        identity, rejection = self._authenticate(scope, ip)
        if identity is None:
            await self._reject(send, record, rejection)
            return
        record |= {
            "user": identity.name,
            "token": identity.token_id,
            "role": identity.role,
        }

        body = b""
        if scope.get("method") == "POST":
            body, rejection = await self._read_post(scope, receive, identity, record)
            if rejection:
                await self._reject(send, record, rejection)
                return
        await self._forward(
            scope, receive, send, body, record | {"_started": time.monotonic()}
        )
