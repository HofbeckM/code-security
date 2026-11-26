"""
Ticket trackers: where the findings of a scan end up.

Configured in config/repositories.yaml - globally under trackers.default and
per repository via "trackers". Several trackers can be combined (e.g.
Faraday for the security team and GitHub Issues for the developers); the
first one is the tracker the MCP server works with.
"""

import copy
import logging
from pathlib import Path

from scripts.config_manager import ConfigManager, RepositoryConfig
from scripts.findings import parse_reports
from scripts.git_providers import github_slug, provider_of

from .base import ACTIVE, Tracker, TrackerError, norm_severity

logger = logging.getLogger("trackers")

__all__ = [
    "ACTIVE",
    "Tracker",
    "TrackerError",
    "make_tracker",
    "primary_tracker",
    "sync_repository",
]


def github_repository(repo: RepositoryConfig, config: ConfigManager) -> str:
    """Target repository of the GitHub Issues tracker."""
    if repo.github_repository:
        return repo.github_repository
    provider = provider_of(repo, config.global_config.default_provider)
    slug = github_slug(repo.url) if provider == "github" else None
    if not slug:
        raise TrackerError(
            f"Repository '{repo.key}' uses the GitHub Issues tracker but is not "
            "hosted on GitHub - set github_repository: owner/name"
        )
    return slug


def make_tracker(name: str, repo: RepositoryConfig, config: ConfigManager) -> Tracker:
    """Tracker instance for a repository (imports keep optional parts lazy)."""
    # pylint: disable=import-outside-toplevel
    if name == "faraday":
        from .faraday import FaradayTracker

        return FaradayTracker(repo.faraday_workspace or repo.name)
    if name == "github":
        from .github_issues import GitHubIssuesTracker

        return GitHubIssuesTracker(
            github_repository(repo, config), config.trackers.github
        )
    if name == "defectdojo":
        from .defectdojo import DefectDojoTracker

        return DefectDojoTracker(
            repo.defectdojo_product or repo.name, config.trackers.defectdojo
        )
    raise TrackerError(f"Unknown tracker '{name}'")


def primary_tracker(repo: RepositoryConfig, config: ConfigManager) -> Tracker:
    """The tracker the MCP server reads and changes tickets in."""
    names = config.trackers_for(repo)
    if not names:
        raise TrackerError(f"No ticket tracker configured for '{repo.key}'")
    return make_tracker(names[0], repo, config)


def _severity_counts(findings: list[dict], accepted: set[str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for finding in findings:
        if finding.get("_dedup_key") in accepted:
            continue
        sev = norm_severity(finding.get("severity"))
        counts[sev] = counts.get(sev, 0) + 1
    return counts


def sync_repository(
    repo: RepositoryConfig, config: ConfigManager, report_dir: Path
) -> dict:
    """
    Parses the latest reports and synchronizes them to all trackers.

    Returns ok, per-tracker statistics, parsed counts per tool and the
    severity counts of the current findings (without accepted risks of the
    primary tracker) for the quality gate.
    """
    findings, tool_counts, complete_tools = parse_reports(report_dir)
    names = config.trackers_for(repo)
    result: dict = {
        "ok": True,
        "trackers": {},
        "tool_counts_parsed": tool_counts,
        "complete_tools": sorted(complete_tools),
        "tracker_keys": [],
        "severity_counts": {},
    }
    accepted: set[str] = set()
    for index, name in enumerate(names):
        try:
            tracker = make_tracker(name, repo, config)
            result["tracker_keys"].append(tracker.cache_key)
            logger.info("Sync %d findings -> %s", len(findings), tracker.location)
            stats = tracker.sync(copy.deepcopy(findings), complete_tools)
            if index == 0:
                accepted = tracker.accepted_keys
        # One broken tracker must not prevent the others
        # pylint: disable-next=broad-exception-caught
        except Exception as exc:
            logger.exception("Tracker %s failed", name)
            stats = {"errors": 1, "error": f"{type(exc).__name__}: {exc}"}
        result["trackers"][name] = stats
        if stats.get("errors"):
            result["ok"] = False
    result["severity_counts"] = _severity_counts(findings, accepted)
    return result
