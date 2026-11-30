"""
Sync engine for issue-style trackers (GitHub Issues, DefectDojo).

Compares the current findings with the existing tickets and plans the
changes; the trackers only execute the plan. Semantics (same as the Faraday
import):
  - new finding without ticket      -> create (if it passes the filters)
  - ticket whose finding is gone    -> close as fixed ("auto-closed"), but only
                                       if all its tools ran completely
  - auto-closed ticket reported again -> reopen
  - manually closed ticket reported again -> reopen and flag for re-checking
  - risk-accepted ticket            -> status never touched; only re-keyed
                                       when its identity key changed
  - finding with a changed title or incident key -> update the ticket
"""

import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import requests

from .base import ACTIVE, at_least, norm_severity, severity_rank

logger = logging.getLogger("tracker-sync")


@dataclass
class Ticket:
    """Tracker-independent view of an existing ticket."""

    id: Any
    dedup_key: str
    status: str  # open, re-opened, closed, risk-accepted
    auto_closed: bool
    title: str
    tools: set[str]
    raw: Any = None


@dataclass
class SyncPolicy:
    """Filters and switches of a tracker (from config/repositories.yaml)."""

    min_severity: str = ""
    tools: list[str] = field(default_factory=list)
    max_new: int = 0  # 0 = unlimited
    close_fixed: bool = True
    reopen: bool = True


@dataclass
class SyncPlan:
    create: list[dict] = field(default_factory=list)
    close: list[Ticket] = field(default_factory=list)
    # (ticket, recheck): recheck = closed manually but still reported
    reopen: list[tuple[Ticket, bool]] = field(default_factory=list)
    # (ticket, finding): title or dedup key changed
    update: list[tuple[Ticket, dict]] = field(default_factory=list)
    unchanged: int = 0
    filtered: int = 0
    deferred: int = 0
    accepted_keys: set[str] = field(default_factory=set)


def _passes(finding: dict, policy: SyncPolicy) -> bool:
    if policy.tools and not set(finding.get("_tool", "").split("+")) & set(
        policy.tools
    ):
        return False
    return at_least(finding.get("severity"), policy.min_severity)


def _match(finding: dict, by_key: dict[str, Ticket]) -> Ticket | None:
    """Ticket of a finding - by its key or one of its alias keys."""
    for key in [finding.get("_dedup_key", ""), *(finding.get("_alias_keys") or [])]:
        if key and key in by_key:
            return by_key[key]
    return None


def _index(tickets: list[Ticket]) -> dict[str, Ticket]:
    """dedup key -> ticket; with duplicates the active/newest one wins."""
    by_key: dict[str, Ticket] = {}
    for ticket in tickets:
        if not ticket.dedup_key:
            continue
        current = by_key.get(ticket.dedup_key)
        if current is None or (
            current.status not in ACTIVE and ticket.status in ACTIVE
        ):
            by_key[ticket.dedup_key] = ticket
    return by_key


def same_title(a: str | None, b: str | None) -> bool:
    """
    Title equality as trackers store it: DefectDojo e.g. converts titles to
    title case and both GitHub and DefectDojo truncate long titles.
    """

    def norm(value: str | None) -> str:
        return " ".join(str(value or "").split()).casefold()[:250]

    return norm(a) == norm(b)


def _plan_existing(
    plan: SyncPlan, ticket: Ticket, finding: dict, policy: SyncPolicy
) -> None:
    key = finding.get("_dedup_key", "")
    if ticket.status == "risk-accepted":
        plan.accepted_keys.add(key)
        # Migrated key: store it on the ticket, otherwise the next scan with
        # a moved line would not find the acceptance any more.
        if ticket.dedup_key != key:
            plan.update.append((ticket, finding))
        return
    changed = ticket.dedup_key != key or not same_title(
        ticket.title, finding.get("name")
    )
    if ticket.status == "closed" and policy.reopen:
        plan.reopen.append((ticket, not ticket.auto_closed))
    elif not changed:
        plan.unchanged += 1
    if changed:
        plan.update.append((ticket, finding))


def plan_sync(
    findings: list[dict],
    tickets: list[Ticket],
    complete_tools: set[str],
    policy: SyncPolicy,
) -> SyncPlan:
    """Plans all changes for one tracker."""
    plan = SyncPlan()
    by_key = _index(tickets)
    seen: set[Any] = set()
    candidates: list[dict] = []
    for finding in findings:
        ticket = _match(finding, by_key)
        if ticket is not None:
            seen.add(ticket.id)
            _plan_existing(plan, ticket, finding, policy)
        elif _passes(finding, policy):
            candidates.append(finding)
        else:
            plan.filtered += 1

    candidates.sort(key=lambda f: severity_rank(f.get("severity")))
    limit = policy.max_new if policy.max_new > 0 else len(candidates)
    plan.create = candidates[:limit]
    plan.deferred = len(candidates) - len(plan.create)

    if policy.close_fixed:
        plan.close = [
            t
            for t in by_key.values()
            if t.id not in seen and t.status in ACTIVE
            # Tickets without a known tool (created manually) and tickets of
            # tools that did not run completely stay untouched.
            and t.tools and t.tools <= complete_tools
        ]
    return plan


def new_stats() -> dict:
    return {
        "created": 0,
        "unchanged": 0,
        "updated": 0,
        "closed": 0,
        "reopened": 0,
        "rechecked": 0,
        "filtered": 0,
        "deferred": 0,
        "errors": 0,
    }


@dataclass
class PlanActions:
    """Tracker operations used to execute a plan."""

    create: Callable[[dict], None]
    update: Callable[[Ticket, dict], None]
    reopen: Callable[[Ticket, bool], None]
    close: Callable[[Ticket], None]


def execute_plan(plan: SyncPlan, actions: PlanActions, tracker: str) -> dict:
    """Runs all planned changes; HTTP errors are counted, not raised."""
    stats = new_stats()
    stats.update(
        unchanged=plan.unchanged, filtered=plan.filtered, deferred=plan.deferred
    )
    steps = (
        [(actions.create, (f,), "created") for f in plan.create]
        + [(actions.update, (t, f), "updated") for t, f in plan.update]
        + [(actions.reopen, (t, r), "reopened") for t, r in plan.reopen]
        + [(actions.close, (t,), "closed") for t in plan.close]
    )
    for action, args, label in steps:
        try:
            action(*args)
        except requests.HTTPError as exc:
            logger.error("%s: %s failed: %s", tracker, label, exc)
            stats["errors"] += 1
            continue
        stats[label] += 1
        if label == "created":
            sev = norm_severity(args[0].get("severity"))
            by_sev = stats.setdefault("created_by_severity", {})
            by_sev[sev] = by_sev.get(sev, 0) + 1
    stats["rechecked"] = sum(1 for _, recheck in plan.reopen if recheck)
    if plan.deferred:
        logger.info(
            "%s: %d new findings deferred to the next run", tracker, plan.deferred
        )
    return stats
