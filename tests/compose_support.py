"""Reads service blocks of docker-compose.yml for static checks."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def compose_block(name: str, filename: str = "docker-compose.yml") -> str:
    """The indented text of one service of a compose file."""
    text = (ROOT / filename).read_text(encoding="utf-8")
    match = re.search(
        rf"^  {re.escape(name)}:\n(.*?)(?=^  \S|^\S)", text, re.MULTILINE | re.DOTALL
    )
    assert match, name
    return match.group(1)
