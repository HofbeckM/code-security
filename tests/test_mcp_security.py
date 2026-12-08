"""Tests for the token store and security middleware of the MCP server."""

import asyncio
import json
import os

import pytest

from scripts.mcp_server import auth, security


@pytest.fixture(name="store")
def fixture_store(tmp_path):
    return auth.TokenStore(tmp_path / "tokens.json")


def test_tokens_are_hashed_expire_and_can_be_revoked(store):
    token = auth.create_token("alice", "triage", 30, store.path)

    assert token not in store.path.read_text(encoding="utf-8")
    assert os.stat(store.path).st_mode & 0o777 == 0o600
    assert store.verify(token) == auth.Identity(token.split("_")[1], "alice", "triage")
    assert store.verify(token[:-1] + ("A" if token[-1] != "A" else "B")) is None

    auth.revoke_token("alice", store.path)
    assert store.verify(token) is None

    expired = auth.create_token("bob", "read", 30, store.path)
    data = json.loads(store.path.read_text(encoding="utf-8"))
    data["tokens"][-1]["expires"] = "2020-01-01T00:00:00+00:00"
    store.path.write_text(json.dumps(data), encoding="utf-8")
    os.utime(store.path, (0, 0))
    assert store.verify(expired) is None


def test_role_hierarchy():
    triage = auth.Identity("x", "t", "triage")
    assert triage.allows("read") and triage.allows("triage")
    assert not triage.allows("admin")


class _App:
    def __init__(self):
        self.calls = []

    async def __call__(self, scope, receive, send):
        body = (await receive()).get("body", b"")
        self.calls.append(body)
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})


def _request(middleware, token=None, body=None, peer="10.0.0.5", headers=()):
    raw_headers = [(k.encode(), v.encode()) for k, v in headers]
    if token:
        raw_headers.append((b"authorization", f"Bearer {token}".encode()))
    payload = json.dumps(body).encode() if body is not None else b""
    raw_headers.append((b"content-length", str(len(payload)).encode()))
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/mcp",
        "headers": raw_headers,
        "client": (peer, 1234),
    }
    sent = []

    async def receive():
        return {"type": "http.request", "body": payload, "more_body": False}

    async def send(message):
        sent.append(message)

    asyncio.run(middleware(scope, receive, send))
    return sent[0]["status"]


def _call(tool):
    return {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool}}


@pytest.fixture(name="middleware")
def fixture_middleware(store):
    return security.SecurityMiddleware(
        _App(),
        store,
        {"list_findings": "read", "set_finding_status": "triage"},
        security.TrustedProxies(["10.0.0.128/25"]),
        max_body=1024,
    )


def test_roles_are_enforced_per_tool(middleware, store):
    reader = auth.create_token("reader", "read", 1, store.path)

    assert _request(middleware, reader, _call("list_findings")) == 200
    assert _request(middleware, reader, _call("set_finding_status")) == 403
    # Unknown tools require the highest role.
    assert _request(middleware, reader, _call("new_tool")) == 403
    assert middleware.app.calls == [json.dumps(_call("list_findings")).encode()]


@pytest.mark.parametrize("params", [None, "bad", ["name", "list_findings"], 7, True])
def test_malformed_tool_parameters_are_client_errors(middleware, store, params):
    token = auth.create_token("reader", "read", 1, store.path)
    assert (
        _request(middleware, token, _call("list_findings") | {"params": params}) == 400
    )
    assert not middleware.app.calls


def test_missing_token_body_limit_and_lockout(middleware, store):
    admin = auth.create_token("admin", "admin", 1, store.path)

    assert _request(middleware, None, _call("list_findings")) == 401
    assert _request(middleware, admin, {"x": "y" * 2000}) == 413
    for _ in range(security.MAX_FAILURES):
        assert _request(middleware, "wrong", _call("list_findings")) == 401
    # After MAX_FAILURES failed attempts the IP is locked out - even for valid tokens.
    assert _request(middleware, admin, _call("list_findings")) == 429
    assert _request(middleware, admin, _call("list_findings"), peer="10.0.0.6") == 200


def test_revoked_token_does_not_lock_out_ip(middleware, store):
    old = auth.create_token("bob", "read", 1, store.path)
    auth.revoke_token("bob", store.path)
    new = auth.create_token("bob", "read", 1, store.path)

    # A forgotten client with a revoked token is not a guessing attempt.
    for _ in range(security.MAX_FAILURES + 2):
        assert _request(middleware, old, _call("list_findings")) == 401
    assert _request(middleware, new, _call("list_findings")) == 200
    assert store.failure_reason(old).startswith("revoked:")
    # A wrong secret for a valid ID still counts.
    token_id = new.split("_")[1]
    assert store.failure_reason(f"csmcp_{token_id}_{'x' * 43}") == (
        f"wrong-secret:{token_id}"
    )


def test_requests_without_token_do_not_lock_out_ip(middleware, store):
    valid = auth.create_token("carol", "read", 1, store.path)

    # Clients try without a token (OAuth discovery) - not a guessing attempt.
    for _ in range(security.MAX_FAILURES + 2):
        assert _request(middleware, None, _call("list_findings")) == 401
    assert _request(middleware, valid, _call("list_findings")) == 200


def test_forwarded_ip_only_from_trusted_proxy(middleware):
    spoofed = {
        "type": "http",
        "client": ("10.0.0.5", 1),
        "headers": [(b"x-real-ip", b"1.2.3.4")],
    }
    proxied = {
        "type": "http",
        "client": ("10.0.0.130", 1),
        "headers": [(b"x-real-ip", b"1.2.3.4")],
    }

    assert middleware.client_ip(spoofed) == "10.0.0.5"
    assert middleware.client_ip(proxied) == "1.2.3.4"


def test_get_on_mcp_endpoint_is_405_but_healthcheck_passes():
    from scripts.mcp_server.server import (  # pylint: disable=import-outside-toplevel
        NoServerStream,
    )

    app = NoServerStream(_App())

    def status(path):
        sent = []

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            sent.append(message)

        scope = {"type": "http", "method": "GET", "path": path, "headers": []}
        asyncio.run(app(scope, receive, send))
        return sent[0]["status"]

    assert status("/mcp") == 405
    assert status("/healthz") == 200
