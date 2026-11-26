#!/usr/bin/env python3
"""
Scan CLI - the single entry point for all security scans.

Used directly, by the ARQ worker (cron/queue) and by the MCP server. Reads
config/repositories.yaml and runs per repository:
  - git clone/pull (Azure DevOps, GitHub, GitLab or any Git server)
  - Trivy, OSV, OWASP Dependency-Check, Gitleaks, unused deps, SonarQube
    and ZAP (DAST against the configured deployments)
  - sync of all findings to the configured ticket trackers (Faraday,
    GitHub Issues, DefectDojo) with deduplication, auto-close and reopen
  - quality gate and webhook notifications

Usage:
  python scripts/scan.py --project my-app                  # All scans for my-app
  python scripts/scan.py --project my-app --scanner trivy  # Only Trivy for my-app
  python scripts/scan.py --all                             # Scan all projects
  python scripts/scan.py --project my-app --import-only    # Tracker sync only
  python scripts/scan.py --project my-app --skip-clone     # Without re-cloning
  python scripts/scan.py --project my-app --fail-on-gate   # Exit 2 if the gate fails
"""

# The project imports deliberately follow the sys.path bootstrap below so that
# the script can also be run directly (not only as a module).
# pylint: disable=wrong-import-position

import argparse
import os
import re
import shutil
import sys
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

sys.path.insert(0, str(Path(__file__).parent.parent))

from scripts import git_providers, quality_gate
from scripts.config_manager import SCANNERS, ConfigManager, RepositoryConfig, get_config
from scripts.process_utils import ensure_shared_dir, run_cmd
from scripts.scanners import (
    REPORTS_DIR,
    REPOS_DIR,
    SCANNER_MAP,
    export_sonarqube_issues,
    run_sonarqube_scan,
)
from scripts.trackers.base import SYNC_LABELS
from utils.helpers import send_notification, setup_logging

logger = setup_logging("scan-cli")


# Git operations write to repos/. If the scan runs in a container, that is
# a bind mount on the host filesystem - a checkout of a large repository
# exceeded the previous 120s because of this.
GIT_TIMEOUT = int(os.getenv("GIT_TIMEOUT", "900"))


# ==========================================================================
# Git Clone / Pull
# ==========================================================================


def clone_or_pull(repo: RepositoryConfig, default_provider: str = "generic") -> bool:
    """Clones or updates the repository."""
    repo_path = REPOS_DIR / repo.name
    provider = git_providers.provider_of(repo, default_provider)
    git_url, auth = git_providers.repo_auth_args(repo, default_provider)
    if len(auth) == 2 and not git_providers.is_ssh(git_url):
        logger.warning(
            "%s is not set - cloning %s without credentials (public repositories "
            "only)",
            git_providers.token_env_name(repo, provider),
            repo.name,
        )

    if repo_path.exists() and (repo_path / ".git").exists():
        # Fetch + hard reset instead of "pull": if the branch changes in the
        # configuration, "pull origin <branch>" would merge the new branch into
        # the checked-out old one instead of switching.
        logger.info("Git fetch: %s (branch %s)", repo.name, repo.branch)
        auth_args = ["-C", str(repo_path), *auth]
        ok, _ = run_cmd(
            ["git", *auth_args, "fetch", "--depth", "1", "origin", repo.branch],
            f"git-fetch-{repo.name}",
            timeout=GIT_TIMEOUT,
        )
        if not ok:
            return False

        # repos/ is pure scratch space of the pipeline: the working tree must
        # match the remote branch exactly, otherwise we scan stale states.
        # "-f" is needed because an aborted previous run can leave staged
        # deletions and the same files untracked - a normal checkout then
        # fails with "untracked working tree files would be overwritten".
        ok, _ = run_cmd(
            ["git", *auth_args, "checkout", "-f", "-B", repo.branch, "FETCH_HEAD"],
            f"git-checkout-{repo.name}",
            timeout=GIT_TIMEOUT,
        )
        if not ok:
            return False

        # Remove untracked leftovers from earlier runs (without -x, so that
        # .gitignore entries such as local .env files are kept).
        ok, _ = run_cmd(
            ["git", *auth_args, "clean", "-fd"],
            f"git-clean-{repo.name}",
            timeout=GIT_TIMEOUT,
        )
        return ok

    # Clone
    logger.info("Git clone: %s (branch %s)", repo.name, repo.branch)
    if repo_path.exists():
        shutil.rmtree(repo_path)
    ok, _ = run_cmd(
        [
            "git",
            *auth,
            "clone",
            "--branch",
            repo.branch,
            "--depth",
            "1",
            git_url,
            str(repo_path),
        ],
        f"git-clone-{repo.name}",
        timeout=GIT_TIMEOUT,
    )
    return ok


# ==========================================================================
# Ticket trackers, quality gate, notifications
# ==========================================================================


def sync_trackers(
    repo: RepositoryConfig,
    config: ConfigManager,
    report_dir: Path,
    stats_out: dict | None = None,
) -> dict:
    """
    Synchronizes all reports of a project to its ticket trackers.

    stats_out: filled with the statistics of the first (primary) tracker.
    """
    # Imported here: the tracker modules import scan helpers indirectly
    # pylint: disable-next=import-outside-toplevel
    from scripts.trackers import sync_repository

    result = sync_repository(repo, config, report_dir)
    names = list(result["trackers"])
    if stats_out is not None and names:
        stats_out.update(result["trackers"][names[0]])
        stats_out["tool_counts_parsed"] = result["tool_counts_parsed"]
    _print_sync(repo, result)
    return result


def _print_sync(repo: RepositoryConfig, result: dict) -> None:
    print(f"\n{'=' * 60}")
    print(f"TICKET SYNC - {repo.name}")
    print(f"{'=' * 60}")
    print("\nParsed from reports:")
    total = 0
    for tool, count in result["tool_counts_parsed"].items():
        print(f"  {tool:15s}: {count:5d}")
        total += count
    print(f"  {'TOTAL':15s}: {total:5d}")
    for name, stats in result["trackers"].items():
        print(f"\n{name}:")
        if stats.get("error"):
            print(f"  ERROR: {stats['error']}")
            continue
        for label in SYNC_LABELS:
            if label in stats:
                print(f"  {label:10s}: {stats[label]}")


def _evaluate_gate(repo: RepositoryConfig, config: ConfigManager, sync: dict) -> dict:
    result = quality_gate.evaluate(
        config.get_quality_gate(repo.quality_gate), sync["severity_counts"]
    )
    logger.info("%s (%s)", quality_gate.summary(result), repo.name)
    return result


def _notify(repo: RepositoryConfig, config: ConfigManager, results: dict) -> None:
    """Webhook notifications according to config.notifications."""
    notif = config.notifications
    gate = results.get("quality_gate") or {}
    messages = []
    failed = [k for k, ok in results["scans"].items() if not ok]
    if notif.on_failure and (failed or results.get("import") is False):
        messages.append(
            f"Scan of {repo.name} had failures: "
            f"{', '.join(failed) or 'ticket sync'}"
        )
    if notif.on_gate_failure and gate and not gate["passed"]:
        messages.append(f"{repo.name}: {quality_gate.summary(gate)}")
    new_critical = int(results.get("new_critical") or 0)
    if notif.on_critical and new_critical:
        messages.append(f"{repo.name}: {new_critical} new critical finding(s)")
    if notif.on_success and not messages:
        messages.append(f"Scan of {repo.name} finished successfully")
    for message in messages:
        send_notification(
            message, notification_type=os.getenv("NOTIFY_WEBHOOK_TYPE", "teams")
        )


# ==========================================================================
# Cleanup of redundant report files
# ==========================================================================

# Timestamped Report Pattern: scanner-YYYYMMDD-HHMMSS.json
_TIMESTAMPED_RE = re.compile(r"^[a-z_]+-\d{8}-\d{6}\.json$")


def cleanup_redundant_reports(report_dir: Path) -> list[str]:
    """
    Deletes redundant report files.

    Keeps only the timestamped reports (e.g. trivy-20260219-075040.json)
    and deletes everything else such as trivy-scan.json, gitleaks-converted.json, etc.
    """
    deleted: list[str] = []

    for scanner_sub in report_dir.iterdir():
        if not scanner_sub.is_dir():
            continue
        for json_file in scanner_sub.glob("*.json"):
            if not _TIMESTAMPED_RE.match(json_file.name):
                logger.info("Deleting redundant file: %s", json_file)
                try:
                    json_file.unlink()
                    deleted.append(str(json_file))
                except OSError as exc:
                    logger.warning("Could not delete %s: %s", json_file, exc)

    if deleted:
        logger.info("%d redundant files deleted", len(deleted))
    return deleted


# ==========================================================================
# Orchestration
# ==========================================================================


def _run_container_scans(
    repo: RepositoryConfig,
    report_dir: Path,
    active_scanners: list[str],
) -> dict[str, bool]:
    """Runs all container scanners (except SonarQube)."""
    results: dict[str, bool] = {}
    for scanner_name in active_scanners:
        if scanner_name == "sonarqube":
            continue  # SonarQube separately
        scan_fn = SCANNER_MAP.get(scanner_name)
        if not scan_fn:
            logger.warning("Unknown scanner: %s", scanner_name)
            continue

        logger.info("=== %s Scan: %s ===", scanner_name.upper(), repo.name)
        report = scan_fn(repo, report_dir)
        results[scanner_name] = report is not None
    return results


def _run_sonarqube_step(
    repo: RepositoryConfig,
    report_dir: Path,
    skip_sonarqube: bool,
) -> dict[str, bool]:
    """Runs the SonarQube scan and/or export."""
    if skip_sonarqube:
        # Export only, without a new scan
        logger.info("=== SonarQube Export (existing): %s ===", repo.name)
        export_sonarqube_issues(repo, report_dir)
        return {}

    logger.info("=== SonarQube Scan: %s ===", repo.name)
    sq_ok = run_sonarqube_scan(repo)
    if sq_ok:
        logger.info("=== SonarQube Export: %s ===", repo.name)
        export_sonarqube_issues(repo, report_dir)
    return {"sonarqube_scan": sq_ok}


def _active_scanners(
    repo: RepositoryConfig, config: ConfigManager, scanners: list[str] | None
) -> list[str]:
    """Requested scanners (or the repo defaults) limited to the installation."""
    if not scanners:
        return config.scanners_for(repo)
    installed = config.global_config.scanners
    skipped = [s for s in scanners if s not in installed]
    if skipped:
        logger.warning("Scanners not enabled in global.scanners - skipped: %s", skipped)
    return [s for s in scanners if s in installed]


def _new_critical(stats: dict) -> int:
    """Newly created critical tickets of the primary tracker."""
    return int((stats.get("created_by_severity") or {}).get("critical") or 0)


def scan_project(
    repo: RepositoryConfig,
    scanners: list[str] | None = None,
    skip_clone: bool = False,
    skip_sonarqube: bool = False,
    import_only: bool = False,
    config: ConfigManager | None = None,
) -> dict:
    """
    Runs the complete scan workflow for a project.

    1. Git clone/pull
    2. Container scans (Trivy, OSV, Dependency-Check, Gitleaks, unused deps, ZAP)
    3. SonarQube analysis + export
    4. Ticket tracker sync, quality gate, notifications

    Returns:
        Dict with scan results ("import" = ticket sync succeeded)
    """
    config = config or get_config()
    results: dict = {
        "project": repo.name,
        "scans": {},
        "import": None,
        "import_stats": {},
        "trackers": {},
        "tracker_keys": [],
        "quality_gate": None,
    }
    report_dir = REPORTS_DIR / repo.name

    ensure_shared_dir(REPOS_DIR)
    ensure_shared_dir(REPORTS_DIR)

    active_scanners = _active_scanners(repo, config, scanners)

    if not import_only:
        # 1. Git Clone / Pull
        if skip_clone:
            logger.info("=== Skip Clone: %s ===", repo.name)
        else:
            logger.info("=== Git Clone/Pull: %s ===", repo.name)
            clone_ok = clone_or_pull(repo, config.global_config.default_provider)
            results["scans"]["git"] = clone_ok
            if not clone_ok:
                logger.error("Git failed - aborting")
                return results

        # 2. Container scans
        results["scans"].update(_run_container_scans(repo, report_dir, active_scanners))

        # 3. SonarQube
        if "sonarqube" in active_scanners:
            results["scans"].update(
                _run_sonarqube_step(repo, report_dir, skip_sonarqube)
            )

        # 4. Cleanup of redundant report files
        logger.info("=== Cleanup of redundant reports: %s ===", repo.name)
        cleanup_redundant_reports(report_dir)
    else:
        logger.info("=== Import-only mode for %s ===", repo.name)

    # 5. Ticket trackers
    logger.info("=== Ticket sync: %s ===", repo.name)
    sync = sync_trackers(repo, config, report_dir, stats_out=results["import_stats"])
    results["import"] = sync["ok"]
    results["trackers"] = sync["trackers"]
    results["tracker_keys"] = sync["tracker_keys"]
    results["quality_gate"] = _evaluate_gate(repo, config, sync)
    results["new_critical"] = _new_critical(results["import_stats"])
    _notify(repo, config, results)
    return results


def find_repo_config(config: ConfigManager, name: str) -> RepositoryConfig | None:
    """Looks up the repo config by key or name (case-insensitive)."""
    # Directly by key
    repo = config.get_repository(name.lower())
    if repo:
        return repo

    # Search by name
    for repo in config.repositories.values():
        if repo.name.lower() == name.lower():
            return repo

    return None


# ==========================================================================
# CLI
# ==========================================================================


def _build_parser() -> argparse.ArgumentParser:
    """Builds the argument parser of the scan CLI."""
    parser = argparse.ArgumentParser(
        description="CodeAnalytics - Unified Security Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --project my-app                   All scans for my-app
  %(prog)s --project my-app --scanner trivy   Trivy scan only
  %(prog)s --project my-app --import-only     Ticket tracker sync only
  %(prog)s --project my-app --skip-clone      Without git clone/pull
  %(prog)s --all                              Scan all projects
  %(prog)s --list                             Show configured projects
        """,
    )

    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--project",
        "-p",
        type=str,
        help="Project name (e.g. my-app)",
    )
    group.add_argument(
        "--all",
        "-a",
        action="store_true",
        help="Scan all enabled projects",
    )
    group.add_argument(
        "--list",
        "-l",
        action="store_true",
        help="List configured projects",
    )

    parser.add_argument(
        "--scanner",
        "-s",
        type=str,
        nargs="+",
        choices=list(SCANNERS),
        help="Run only specific scanners",
    )
    parser.add_argument(
        "--skip-clone",
        action="store_true",
        help="Skip git clone/pull",
    )
    parser.add_argument(
        "--skip-sonarqube",
        action="store_true",
        help="Do not start a new SonarQube scan (export still runs)",
    )
    parser.add_argument(
        "--import-only",
        action="store_true",
        help="Only sync the existing reports to the ticket trackers",
    )
    parser.add_argument(
        "--fail-on-gate",
        action="store_true",
        help="Exit with code 2 if the quality gate fails",
    )
    parser.add_argument(
        "--config",
        "-c",
        type=str,
        default=None,
        help="Path to repositories.yaml",
    )

    return parser


def _list_projects(config: ConfigManager) -> None:
    """Prints all configured projects as a table."""
    print("\nConfigured projects:")
    print(
        f"{'':2s}{'Key':12s} {'Name':20s} {'Branch':10s} "
        f"{'Scans':30s} {'Enabled':8s}"
    )
    print("-" * 85)
    for repo in config.repositories.values():
        scans = ", ".join(repo.scan_types) if repo.scan_types else "-"
        enabled = "YES" if repo.enabled else "NO"
        print(
            f"  {repo.key:12s} {repo.name:20s} "
            f"{repo.branch:10s} {scans:30s} {enabled:8s}"
        )


def _scan_single_project(config: ConfigManager, args: argparse.Namespace) -> int:
    """Scans a single project and returns the exit code."""
    repo = find_repo_config(config, args.project)
    if not repo:
        logger.error(
            "Project '%s' not found in config/repositories.yaml!",
            args.project,
        )
        return 1

    print(f"\n{'=' * 60}")
    print(f"SCAN: {repo.name} (branch: {repo.branch})")
    scanners = args.scanner or config.scanners_for(repo)
    mode = " (sync of existing reports only)" if args.import_only else ""
    print(f"Scanners: {', '.join(scanners)}{mode}")
    print(f"{'=' * 60}\n")

    results = scan_project(
        repo,
        scanners=args.scanner,
        skip_clone=args.skip_clone,
        skip_sonarqube=args.skip_sonarqube,
        import_only=args.import_only,
        config=config,
    )

    _print_summary([results])
    return _exit_code([results], args.fail_on_gate)


def _scan_all_projects(config: ConfigManager, args: argparse.Namespace) -> int:
    """Scans all enabled projects and returns the exit code."""
    repos = config.enabled_repositories
    if not repos:
        logger.error("No enabled repositories found!")
        return 1

    print(f"\n{'=' * 60}")
    print(f"SCAN ALL PROJECTS: {len(repos)} repositories")
    print(f"{'=' * 60}\n")

    all_results = []
    for repo in repos:
        logger.info(">>> Starting scan for %s <<<", repo.name)
        all_results.append(
            scan_project(
                repo,
                scanners=args.scanner,
                skip_clone=args.skip_clone,
                skip_sonarqube=args.skip_sonarqube,
                import_only=args.import_only,
                config=config,
            )
        )

    _print_summary(all_results)
    return _exit_code(all_results, args.fail_on_gate)


def _exit_code(results: list[dict], fail_on_gate: bool) -> int:
    """1 = scan/sync failed, 2 = quality gate failed (with --fail-on-gate)."""
    if not all(r.get("import") for r in results):
        return 1
    if fail_on_gate and any(
        r.get("quality_gate") and not r["quality_gate"]["passed"] for r in results
    ):
        return 2
    return 0


def main():
    """CLI entry point of the scan orchestration."""
    args = _build_parser().parse_args()

    # Load config
    config_path = Path(args.config) if args.config else None
    config = ConfigManager(config_path)

    if args.list:
        _list_projects(config)
        return

    if args.project:
        sys.exit(_scan_single_project(config, args))

    sys.exit(_scan_all_projects(config, args))


def _print_summary(results: list[dict]) -> None:
    """Prints a summary of all scan results."""
    print(f"\n{'=' * 60}")
    print("SUMMARY")
    print(f"{'=' * 60}")

    for r in results:
        project = r.get("project", "?")
        scans = r.get("scans", {})
        imp = r.get("import")

        print(f"\n  {project}:")
        for name, ok in scans.items():
            icon = "OK" if ok else "FAIL"
            print(f"    {name:20s} [{icon}]")
        if imp is not None:
            icon = "OK" if imp else "FAIL"
            print(f"    {'ticket-sync':20s} [{icon}]")
        if r.get("quality_gate"):
            print(f"    {quality_gate.summary(r['quality_gate'])}")

    print()


if __name__ == "__main__":
    main()
