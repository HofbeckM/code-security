"""Insert the Redis credential hook into the pinned Faraday entrypoint."""

import sys
from pathlib import Path


def patch(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    replacements = {
        '    exec "$@"': '    exec /redis-auth-entrypoint.sh "$@"',
        "exec faraday-server --bind 0.0.0.0": (
            "exec /redis-auth-entrypoint.sh faraday-server --bind 0.0.0.0"
        ),
    }
    for before in replacements:
        if text.splitlines().count(before) != 1:
            raise ValueError(
                f"Unknown Faraday entrypoint: expected exactly one {before!r}"
            )
    for before, after in replacements.items():
        text = text.replace(before, after)
    path.write_text(text, encoding="utf-8")


if __name__ == "__main__":
    patch(Path(sys.argv[1]))
