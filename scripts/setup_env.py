"""Create local credentials without defaults, command-line passwords or overwrites."""

import argparse
import base64
import os
import secrets
import subprocess
from pathlib import Path

from dotenv import dotenv_values

ROOT = Path(__file__).resolve().parents[1]
REQUIRED = (
    "POSTGRES_PASSWORD",
    "FARADAY_DB_PASSWORD",
    "FARADAY_PASSWORD",
    "REDIS_PASSWORD",
    "ZAP_API_KEY",
)


def validate(path: Path) -> None:
    """Reject absent and example credentials before a Make-managed startup."""
    values = dotenv_values(path)
    for key in REQUIRED:
        value = os.getenv(key, values.get(key)) or ""
        if len(value) < 20 or any(
            word in value.lower() for word in ("changeme", "placeholder")
        ):
            raise ValueError(
                f"{key} must contain a generated credential (20+ characters)"
            )


def write_new(path: Path, content: str) -> None:
    """Refuse existing paths, including symlinks."""
    fd = os.open(
        path,
        os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(content)


def create(path: Path, directory: Path) -> None:
    """Write env, nginx password hash and an owner-readable login file."""
    if path.exists() or directory.exists():
        raise ValueError(
            "Destination exists; preserve existing credentials or choose fresh paths"
        )
    directory.mkdir(mode=0o700, parents=True)
    password = secrets.token_hex(24)
    hashed = subprocess.run(
        ["openssl", "passwd", "-6", "-stdin"],
        input=password + "\n",
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    write_new(directory / "reports.htpasswd", f"reports:{hashed}\n")
    write_new(
        directory / "reports-login.txt", f"Username: reports\nPassword: {password}\n"
    )
    generated = {key: secrets.token_hex(24) for key in REQUIRED}
    for key in (
        "AIRFLOW_DB_PASSWORD",
        "AIRFLOW_JWT_SECRET",
        "AIRFLOW_SESSION_SECRET",
        "AIRFLOW_API_PASSWORD",
    ):
        generated[key] = secrets.token_hex(24)
    generated["AIRFLOW_FERNET_KEY"] = base64.urlsafe_b64encode(
        secrets.token_bytes(32)
    ).decode()
    generated["MCP_AUTH_TOKEN"] = secrets.token_hex(32)
    uid = getattr(os, "getuid", lambda: 1000)()
    gid = getattr(os, "getgid", lambda: 1000)()
    if uid != 0:
        for key in ("SCANNER_UID", "MCP_UID"):
            generated[key] = str(uid)
        for key in ("SCANNER_GID", "MCP_GID"):
            generated[key] = str(gid)
    generated["REPORTS_HTPASSWD_FILE"] = str((directory / "reports.htpasswd").resolve())
    lines = (ROOT / ".env.example").read_text(encoding="utf-8").splitlines()
    content = (
        "\n".join(
            (
                f"{line.split('=', 1)[0]}={generated[line.split('=', 1)[0]]}"
                if "=" in line and line.split("=", 1)[0] in generated
                else line
            )
            for line in lines
        )
        + "\n"
    )
    write_new(path, content)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path(".env.local"))
    parser.add_argument("--secrets-dir", type=Path, default=Path("secrets"))
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.check:
        validate(args.output)
    else:
        create(args.output, args.secrets_dir)
        print("Credential files created; see docs/setup-security.md for access.")


if __name__ == "__main__":
    main()
