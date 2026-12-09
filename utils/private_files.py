"""Owner-only POSIX files, including files reopened after log rotation."""

import os
import stat
from pathlib import Path


def open_private(path: str | Path, flags: int) -> int:
    """Reject symlinks/non-regular/hard-linked files and tighten existing modes."""
    fd = os.open(
        path,
        flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
        0o600,
    )
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("A private regular file with one link is required")
        if os.name == "posix":
            os.fchmod(fd, 0o600)
    except (OSError, ValueError):
        os.close(fd)
        raise
    return fd
