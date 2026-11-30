"""
Process hardening of a pipeline run (Linux).

Two jobs, both needed because the scan orchestration starts a build that runs
code of the scanned repository with the same user:

* ``make_undumpable``: ``PR_SET_DUMPABLE=0`` makes ``/proc/<pid>/environ`` and
  ``/proc/<pid>/mem`` of this process unreadable for other processes of the same
  user (they belong to root then). Removing a variable from ``os.environ`` does
  not help for that: the kernel keeps showing the original environment block.
* ``become_subreaper`` and ``end_descendants``: orphaned descendants (a build that
  detaches a process with ``setsid`` or a double fork) are re-parented to this
  process, so they can be found and ended after the build, before the next step.
"""

import ctypes
import logging
import os
import signal
import sys
import time
from pathlib import Path

logger = logging.getLogger("process-guard")

_PR_SET_DUMPABLE = 4
_PR_SET_CHILD_SUBREAPER = 36
_PROC = Path("/proc")

# Seconds between TERM and KILL, and the rounds spent hunting stragglers that
# keep forking while they are being ended.
TERM_GRACE = 2.0
_POLL = 0.05
_MAX_ROUNDS = 20


def _prctl(option: int, argument: int) -> bool:
    if not sys.platform.startswith("linux"):
        return False
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        return libc.prctl(option, argument, 0, 0, 0) == 0
    except (OSError, AttributeError):  # pragma: no cover - no libc
        return False


def make_undumpable() -> bool:
    """Hides ``/proc/<pid>/environ`` and ``mem`` of this process from its peers."""
    done = _prctl(_PR_SET_DUMPABLE, 0)
    if not done:
        logger.warning("could not set PR_SET_DUMPABLE=0; secrets stay readable")
    return done


def become_subreaper() -> bool:
    """Orphaned descendants are re-parented to this process (not to init)."""
    return _prctl(_PR_SET_CHILD_SUBREAPER, 1)


def _parents() -> dict[int, tuple[int, str]]:
    """pid -> (parent pid, state) of every process in /proc."""
    table: dict[int, tuple[int, str]] = {}
    for entry in _PROC.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            raw = (entry / "stat").read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue  # gone meanwhile
        # "pid (comm) state ppid ...": comm may contain spaces and brackets
        fields = raw.rpartition(")")[2].split()
        if len(fields) >= 2 and fields[1].isdigit():
            table[int(entry.name)] = (int(fields[1]), fields[0])
    return table


def descendants() -> list[int]:
    """Live (not zombie) descendants of this process, children and deeper."""
    table = _parents()
    found: set[int] = set()
    frontier = {os.getpid()}
    while frontier:
        frontier = {pid for pid, (ppid, _) in table.items() if ppid in frontier} - found
        found |= frontier
    return sorted(pid for pid in found if table[pid][1] != "Z")


def _signal_all(pids: list[int], sig: int) -> None:
    for pid in pids:
        try:
            os.kill(pid, sig)
        except (ProcessLookupError, PermissionError):
            pass


def _reap(pids: list[int]) -> None:
    """Collects ended children that were re-parented to this process."""
    for pid in pids:
        try:
            os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            pass


def _reap_zombie_children() -> None:
    me = os.getpid()
    _reap(
        [
            pid
            for pid, (ppid, state) in _parents().items()
            if ppid == me and state == "Z"
        ]
    )


def end_descendants(grace: float | None = None) -> list[int]:
    """
    Ends every descendant: TERM, then KILL after the grace period, repeated
    while new ones show up. Returns the pids that could not be ended (empty =
    none left, the next step may start).
    """
    grace = TERM_GRACE if grace is None else grace
    _reap_zombie_children()
    pending = descendants()
    if not pending:
        return []
    logger.warning("ending %d leftover process(es) of the build", len(pending))
    _signal_all(pending, signal.SIGTERM)
    deadline = time.monotonic() + grace
    while pending and time.monotonic() < deadline:
        _reap(pending)
        pending = descendants()
        time.sleep(_POLL)
    for _ in range(_MAX_ROUNDS):
        pending = descendants()
        if not pending:
            break
        _signal_all(pending, signal.SIGKILL)
        time.sleep(_POLL)
        _reap(pending)
    _reap_zombie_children()
    remaining = descendants()
    if remaining:
        logger.error("processes still alive after KILL: %s", remaining)
    return remaining
