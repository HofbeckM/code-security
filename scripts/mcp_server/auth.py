"""
Personal access tokens for the MCP server.

Tokens are stored as SHA-256 hashes (data/mcp_tokens.json); the CLI exports
plaintext to a private file, never stdout. Every token has an owner, a role, an optional
expiry date and can be revoked immediately - the server reloads the file
whenever it changes.

Roles (ascending):
  read    read-only tools
  triage  additionally ticket status/comments, start/cancel scans
  admin   everything, incl. repository configuration and worker restart

CLI (inside the container):
  python -m scripts.mcp_server.auth create --name alice --role triage --days 90
  python -m scripts.mcp_server.auth list
  python -m scripts.mcp_server.auth revoke <id|name>
"""

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import tempfile
import threading
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from scripts.config_manager import PROJECT_ROOT
from utils.private_files import open_private

ROLES = ("read", "triage", "admin")
TOKEN_PREFIX = "csmcp"
_TOKEN_RE = re.compile(rf"^{TOKEN_PREFIX}_([0-9a-f]{{8}})_([A-Za-z0-9_-]{{32,}})$")
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$")
# Minimum length of the optional bootstrap token from MCP_AUTH_TOKEN.
MIN_ENV_TOKEN_LENGTH = 32


@dataclass(frozen=True)
class Identity:
    token_id: str
    name: str
    role: str

    def allows(self, required_role: str) -> bool:
        return ROLES.index(self.role) >= ROLES.index(required_role)


def tokens_path() -> Path:
    return Path(
        os.getenv("MCP_TOKENS_FILE", str(PROJECT_ROOT / "data" / "mcp_tokens.json"))
    )


def _hash(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


def _now() -> datetime:
    return datetime.now(UTC)


def usable(token: dict) -> bool:
    """Not revoked and not expired."""
    if token.get("revoked"):
        return False
    expires = token.get("expires")
    return not expires or datetime.fromisoformat(expires) > _now()


class TokenStore:
    """Reloads the token file on change and verifies tokens in constant time."""

    def __init__(self, path: Path | None = None, env_token: str | None = None):
        self.path = path or tokens_path()
        self._env_token = (env_token or "").strip()
        self._lock = threading.Lock()
        self._version: tuple | None = None
        self._tokens: dict[str, dict] = {}

    def _load(self) -> dict[str, dict]:
        with self._lock:
            try:
                stat = self.path.stat()
            except FileNotFoundError:
                self._tokens, self._version = {}, None
                return self._tokens
            # The inode changes on every write (os.replace) - more reliable than the
            # mtime alone, whose resolution can swallow quick revocations.
            version = (stat.st_ino, stat.st_mtime_ns, stat.st_size)
            if version != self._version:
                data = json.loads(self.path.read_text(encoding="utf-8") or "{}")
                self._tokens = {t["id"]: t for t in data.get("tokens", [])}
                self._version = version
            return self._tokens

    def has_credentials(self) -> bool:
        return bool(self._env_token) or any(usable(t) for t in self._load().values())

    # One early return per failure class keeps the reasons easy to audit.
    def failure_reason(  # pylint: disable=too-many-return-statements
        self, presented: str
    ) -> str:
        """
        Reason for a failed check, for the audit log - without the secret.
        The token ID is not a secret (it is also shown by 'auth list').
        """
        presented = (presented or "").strip()
        if not presented:
            return "empty"
        if presented.startswith("$"):
            return "unexpanded-variable"
        match = _TOKEN_RE.match(presented)
        if not match:
            if presented.startswith(TOKEN_PREFIX):
                return f"malformed(len={len(presented)})"
            return f"not-a-personal-token(len={len(presented)})"
        token = self._load().get(match.group(1))
        if not token:
            return f"unknown-id:{match.group(1)}"
        if token.get("revoked"):
            return f"revoked:{match.group(1)}"
        if not usable(token):
            return f"expired:{match.group(1)}"
        return f"wrong-secret:{match.group(1)}"

    def verify(self, presented: str) -> Identity | None:
        presented = (presented or "").strip()
        if not presented:
            return None
        match = _TOKEN_RE.match(presented)
        if match:
            token = self._load().get(match.group(1))
            if (
                token
                and usable(token)
                and hmac.compare_digest(token["sha256"], _hash(match.group(2)))
            ):
                return Identity(token["id"], token["name"], token["role"])
            return None
        if self._env_token and hmac.compare_digest(
            _hash(presented), _hash(self._env_token)
        ):
            return Identity("env", "bootstrap-admin", "admin")
        return None


# ==========================================================================
# Management (CLI)
# ==========================================================================


def _read_all(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return json.loads(path.read_text(encoding="utf-8") or "{}").get("tokens", [])


def _write_all(path: Path, tokens: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # Readable only by the server user - even hashes must not fall into other hands.
    fd, filename = tempfile.mkstemp(prefix=".mcp-tokens-", dir=path.parent)
    tmp = Path(filename)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump({"tokens": tokens}, handle, indent=2)
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def _validate_owner(name: str, role: str) -> None:
    if not _NAME_RE.fullmatch(name or ""):
        raise ValueError("Invalid name (A-Z, 0-9, . _ @ -, max. 64 characters)")
    if role not in ROLES:
        raise ValueError(f"Role must be one of {ROLES}")


def create_token(name: str, role: str, days: int, path: Path | None = None) -> str:
    _validate_owner(name, role)
    path = path or tokens_path()
    tokens = _read_all(path)
    token_id = secrets.token_hex(4)
    while any(t["id"] == token_id for t in tokens):
        token_id = secrets.token_hex(4)
    secret = secrets.token_urlsafe(32)
    tokens.append(
        {
            "id": token_id,
            "name": name,
            "role": role,
            "sha256": _hash(secret),
            "created": _now().isoformat(timespec="seconds"),
            "expires": (
                (_now() + timedelta(days=days)).isoformat(timespec="seconds")
                if days > 0
                else None
            ),
            "revoked": False,
        }
    )
    _write_all(path, tokens)
    return f"{TOKEN_PREFIX}_{token_id}_{secret}"


def revoke_token(ident: str, path: Path | None = None) -> list[str]:
    path = path or tokens_path()
    tokens = _read_all(path)
    hits = [t for t in tokens if ident in (t["id"], t["name"]) and not t["revoked"]]
    for token in hits:
        token["revoked"] = True
        token["revoked_at"] = _now().isoformat(timespec="seconds")
    if hits:
        _write_all(path, tokens)
    return [t["id"] for t in hits]


def export_token(name: str, role: str, days: int, output: Path | None = None) -> None:
    """Refuse existing exports; publish the credential only in an owner-only file."""
    _validate_owner(name, role)
    destination = output or tokens_path().parent / "token-exports" / f"{name}.txt"
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = open_private(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    token = ""
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            token = create_token(name, role, days)
            handle.write(token + "\n")
    except (OSError, ValueError):
        if token:
            revoke_token(token.split("_")[1])
        destination.unlink(missing_ok=True)
        raise


def _cli() -> None:
    parser = argparse.ArgumentParser(description="Manage MCP access tokens")
    sub = parser.add_subparsers(dest="cmd", required=True)
    create = sub.add_parser("create", help="Create a new personal token")
    create.add_argument("--name", required=True, help="Owner, e.g. firstname.lastname")
    create.add_argument("--role", choices=ROLES, default="read")
    create.add_argument("--output", type=Path, help="New private credential file")
    create.add_argument(
        "--days", type=int, default=90, help="Validity in days, 0 = unlimited"
    )
    sub.add_parser("list", help="List tokens (without secrets)")
    revoke = sub.add_parser("revoke", help="Revoke a token by ID or name")
    revoke.add_argument("ident")
    args = parser.parse_args()

    if args.cmd == "create":
        export_token(args.name, args.role, args.days, args.output)
        print("Token created in a private file; see docs/setup-security.md.")
    elif args.cmd == "list":
        for t in _read_all(tokens_path()):
            state = "revoked" if t["revoked"] else "active"
            if not t["revoked"] and t.get("expires") and not usable(t):
                state = "expired"
            print(
                f"{t['id']}  {t['name']:30s} {t['role']:7s} {state:10s} "
                f"created {t['created']}  valid until {t.get('expires') or '-'}"
            )
    else:
        revoked = revoke_token(args.ident)
        if not revoked:
            sys.exit(f"No active token '{args.ident}' found")
        print(f"Revoked: {', '.join(revoked)}")


if __name__ == "__main__":
    _cli()
