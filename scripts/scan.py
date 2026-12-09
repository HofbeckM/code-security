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
  python scripts/scan.py --ci --source . --project my-app     # Pipeline, main branch
  python scripts/scan.py --ci-pr --source . --project my-app  # Pipeline, pull request
"""

# The project imports deliberately follow the sys.path bootstrap below so that
# the script can also be run directly (not only as a module).
# pylint: disable=wrong-import-position

# The scan CLI keeps the whole orchestration in one module (it grew past 1000
# lines with the baseline gate; splitting the CI part off is a refactoring of
# its own).
# pylint: disable=too-many-lines

import argparse
import contextlib
import dataclasses
import os
import re
import shutil
import sys
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

sys.path.insert(0, str(Path(__file__).parent.parent))

from scripts import (
    accepted_keys,
    baseline_gate,
    build_profile,
    ci_branch,
    ci_workspace,
    dependency_coverage,
    git_providers,
    process_guard,
    quality_gate,
    secret_inputs,
    sonar_analysis,
)
from scripts.baseline_gate import BaselineRequest
from scripts.config_manager import (
    SCANNERS,
    ConfigManager,
    QualityGateConfig,
    RepositoryConfig,
    get_config,
    load_project_file,
    valid_project_name,
)
from scripts.process_utils import ensure_shared_dir, run_cmd
from scripts.sarif import export_sarif
from scripts.scanners import (
    COVERAGE_WARNINGS,
    REPORTS_DIR,
    REPOS_DIR,
    SCANNER_MAP,
    SKIPPED_SCANNERS,
    export_own_sonarqube_issues,
    export_sonarqube_issues,
    image_scan_policy,
    run_sonarqube_scan,
)
from scripts.trackers import gate_severity_counts, read_accepted_keys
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
    failed = [k for k, ok in results["scans"].items() if ok is False]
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
    if not report_dir.is_dir():
        return deleted  # no scanner ran, nothing to clean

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
    key_suffix: str = "",
) -> dict[str, bool]:
    """
    Runs the SonarQube scan and/or export.

    A key with a suffix (pull request head and base) is shared with other
    runs: the export then reads only the analysis this run uploaded and fails
    the step if it cannot show that. Without a scan of its own there is no such
    analysis, so ``skip_sonarqube`` exports nothing for those keys.
    """
    if skip_sonarqube:
        if key_suffix:
            logger.warning(
                "SonarQube export skipped: no analysis of this run for the "
                "shared project key of a pull request"
            )
            return {}
        # Export only, without a new scan
        logger.info("=== SonarQube Export (existing): %s ===", repo.name)
        export_sonarqube_issues(repo, report_dir, key_suffix)
        return {}

    logger.info("=== SonarQube Scan: %s ===", repo.name)
    try:
        sq_ok = run_sonarqube_scan(repo, key_suffix)
        if sq_ok:
            logger.info("=== SonarQube Export: %s ===", repo.name)
            if key_suffix:
                sq_ok = export_own_sonarqube_issues(repo, report_dir, key_suffix)
            else:
                export_sonarqube_issues(repo, report_dir, key_suffix)
    finally:
        sonar_analysis.remove_work_dir(REPOS_DIR / repo.name)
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


def _requested_but_disabled(
    config: ConfigManager, scanners: list[str] | None
) -> list[str]:
    """Scanners named on the command line that this installation has not enabled."""
    installed = config.global_config.scanners
    return [s for s in scanners or [] if s not in installed]


def _new_critical(stats: dict) -> int:
    """Newly created critical tickets of the primary tracker."""
    return int((stats.get("created_by_severity") or {}).get("critical") or 0)


def _run_scan_steps(
    repo: RepositoryConfig,
    report_dir: Path,
    active_scanners: list[str],
    skip_sonarqube: bool,
    sonar_key_suffix: str = "",
) -> dict[str, bool]:
    """Container scans, SonarQube and cleanup of redundant reports."""
    scans = _run_container_scans(repo, report_dir, active_scanners)
    if "sonarqube" in active_scanners:
        scans.update(
            _run_sonarqube_step(repo, report_dir, skip_sonarqube, sonar_key_suffix)
        )
    logger.info("=== Cleanup of redundant reports: %s ===", repo.name)
    cleanup_redundant_reports(report_dir)
    return scans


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

        results["scans"].update(
            _run_scan_steps(repo, report_dir, active_scanners, skip_sonarqube)
        )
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


# ==========================================================================
# CI modes (--ci, --ci-pr)
# ==========================================================================

CI_MAIN = "ci"
CI_PR = "ci-pr"
SARIF_FILE = "merged.sarif"
# Pull requests upload to their own SonarQube project; with a baseline the
# merge base goes to <key>-pr-base and its reports to reports/<name>-pr-base.
SONAR_PR_KEY_SUFFIX = "-pr-head"


def _ci_accepted_keys(
    repo: RepositoryConfig,
    config: ConfigManager,
    report_dir: Path,
    mode: str,
    stats_out: dict,
    accepted_file_keys: set[str] | None = None,
) -> tuple[set[str], dict | None]:
    """
    Accepted risks for the gate and the sync result (main runs only).

    Main run: the trackers are synchronized, the accepted keys come from the
    primary tracker and are written to accepted-keys.json for pull request
    runs. Pull request run: nothing is written, the keys come from that file
    (accepted_file_keys) or, without it, are read with the read-only
    credentials.
    """
    if mode == CI_PR:
        if accepted_file_keys is not None:
            return accepted_file_keys, None
        return read_accepted_keys(repo, config, report_dir), None
    sync = sync_trackers(repo, config, report_dir, stats_out=stats_out)
    keys = set(sync["accepted_keys"])
    if sync["ok"]:  # after a failed sync the set may be incomplete
        accepted_keys.write(report_dir / accepted_keys.FILE_NAME, repo.name, keys)
    return keys, sync


def _stage_source(repo: RepositoryConfig, source: Path, mode: str) -> bool:
    """
    Makes the checkout visible as repos/<name> (see ci_workspace.stage_source).

    Scanners always get a copy, never a link: Trivy scans nothing through a
    link as its root, and containers cannot follow one at all. A pull request
    copy also leaves out the scanner configuration of the repository.
    """
    try:
        return ci_workspace.stage_source(
            REPOS_DIR,
            repo.name,
            source,
            sanitize=mode == CI_PR,
        )
    except OSError:
        logger.exception("The checkout could not be made available to the scanners")
        return False


def _scan_and_collect(
    repo: RepositoryConfig,
    config: ConfigManager,
    report_dir: Path,
    scanners: list[str] | None,
    skip_sonarqube: bool,
    sonar_suffix: str,
    frozen: bool | None = None,
) -> dict[str, bool | None]:
    """
    Runs the scan steps; True = ran, False = failed, None = nothing to scan.

    Only the reports of steps that ran stay. frozen: None leaves the scanner
    databases alone, otherwise the database policy of the CI modes applies
    (True: no update and no download, False: a local copy that is refreshed).
    """
    SKIPPED_SCANNERS.clear()
    COVERAGE_WARNINGS.clear()
    policy = (
        contextlib.nullcontext()
        if frozen is None
        else baseline_gate.scanner_databases(frozen)
    )
    with policy:
        scans: dict[str, bool | None] = dict(
            _run_scan_steps(
                repo,
                report_dir,
                _active_scanners(repo, config, scanners),
                skip_sonarqube,
                sonar_suffix,
            )
        )
    for name in SKIPPED_SCANNERS:
        if scans.get(name) is False:
            scans[name] = None
    # A scanner that was asked for but is not enabled is a failed scan, not a
    # smaller scan: the gate must not turn green on the remaining ones.
    for name in _requested_but_disabled(config, scanners):
        logger.error("Scanner %s was requested but is not enabled", name)
        scans[name] = False
    if frozen:
        _explain_frozen_failures(scans)
    if not ci_workspace.discard_unsuccessful(report_dir, scans):
        scans["workspace"] = False
    return scans


_DATABASE_SCANNERS = ("trivy", "osv", "dependency_check")


def _explain_frozen_failures(scans: dict[str, bool | None]) -> None:
    """Names the usual cause of a failed scan when databases are frozen."""
    failed = [name for name, ok in scans.items() if ok is False]
    needing_database = [name for name in failed if name in _DATABASE_SCANNERS]
    if needing_database:
        logger.error(
            "Failed with frozen databases (%s): pull request runs never download "
            "or update a database, so a missing local database ends the scan "
            "unless the log above names another cause. Prime the database cache "
            "with a main run (--ci) first.",
            ", ".join(needing_database),
        )
    others = [name for name in failed if name not in _DATABASE_SCANNERS]
    if others:
        logger.error(
            "Failed (%s): the cause is named in the log above.", ", ".join(others)
        )


def _run_ci_scans(
    repo: RepositoryConfig,
    config: ConfigManager,
    mode: str,
    source: Path,
    report_dir: Path,
    scanners: list[str] | None,
    skip_sonarqube: bool,
) -> dict[str, bool | None]:
    """
    Scans in a clean report directory.

    Returns the outcome per step: True = ran, False = failed, None = nothing to
    scan. Only the reports of steps that ran count afterwards.
    """
    if not ci_workspace.reset_reports(report_dir):
        return {"workspace": False}
    if not _stage_source(repo, source, mode):
        return {"source": False}
    return _scan_and_collect(
        repo,
        config,
        report_dir,
        scanners,
        skip_sonarqube,
        SONAR_PR_KEY_SUFFIX if mode == CI_PR else "",
        # Pull requests never touch the network for databases, with or without
        # a baseline; a main run keeps the shared database cache fresh.
        frozen=mode == CI_PR,
    )


def _image_scan_setting(mode: str, requested: bool | None) -> bool | None:
    """Image scans of a CI run: pull requests only on request, main by environment."""
    if requested is not None:
        return requested
    return False if mode == CI_PR else None


def scan_ci(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    repo: RepositoryConfig,
    config: ConfigManager,
    mode: str,
    source: Path,
    gate: QualityGateConfig,
    scanners: list[str] | None = None,
    skip_sonarqube: bool = False,
    baseline: BaselineRequest | None = None,
    accepted_file_keys: set[str] | None = None,
    image_scans: bool | None = None,
) -> dict:
    """
    Scan workflow for a pipeline: a checkout instead of a clone.

    The quality gate is computed from the reports and the accepted risks, not
    from the result of the tracker sync. Mode "ci" (main branch) also syncs
    the trackers; mode "ci-pr" (pull request) never writes to a tracker: its
    environment loses the write credentials before anything runs, SonarQube
    gets its own project key and the scanner configuration of the repository
    is ignored. Both write merged.sarif next to the reports.

    A run only evaluates its own reports (the report directory is emptied
    first, runs of one project are serialized), and only scanners that ran
    successfully count as complete - so a failed scanner never closes tickets.

    baseline (pull requests only) selects the new-only gate: the merge base is
    scanned as well and only findings that the head adds make the gate fail
    (see scripts/baseline_gate.py). Without a baseline the gate counts the
    severities of all findings.

    accepted_file_keys (pull requests only) are the accepted risks read from an
    accepted-keys.json of the main run; no ticket store is read then.

    Pull requests use the scanner databases as they are (never an update, never
    a download, offline OSV) with or without a baseline; a missing database
    fails the scan. A main run keeps the shared database cache fresh.

    image_scans: None = pull requests do not scan images (no registry access),
    a main run follows TRIVY_IMAGE_SCAN; True/False decides for both.
    """
    results: dict = {
        "project": repo.name,
        "mode": mode,
        "scans": {},
        "import": None,
        "import_stats": {},
        "trackers": {},
        "tracker_keys": [],
        "quality_gate": None,
        "warnings": dependency_coverage.find_gaps(source),
    }
    for warning in results["warnings"]:
        logger.warning("Dependency coverage - %s", warning)
    if mode == CI_PR:
        ci_workspace.scrub_write_credentials()
    base_run = None
    if baseline is not None:
        base_run = baseline_gate.resolve_run(baseline, source)
        if base_run is None:
            results["scans"] = {"baseline": False}
            return results
    report_dir = REPORTS_DIR / repo.name
    ensure_shared_dir(REPORTS_DIR)

    try:
        with (
            ci_workspace.project_lock(REPORTS_DIR, repo.name),
            ci_workspace.staged_for_run(REPOS_DIR, repo.name),
            image_scan_policy(_image_scan_setting(mode, image_scans)),
        ):
            results["scans"] = _run_ci_scans(
                repo,
                config,
                mode,
                source,
                report_dir,
                scanners,
                skip_sonarqube,
            )
            results["warnings"] += COVERAGE_WARNINGS  # those of the head scan
            if "workspace" in results["scans"] or "source" in results["scans"]:
                return results  # no clean, complete set of reports to evaluate
            if base_run is not None and base_run.merge_base:
                baseline_gate.scan_merge_base(
                    base_run,
                    repo.name,
                    (REPOS_DIR, REPORTS_DIR),
                    lambda folder: _scan_and_collect(
                        repo,
                        config,
                        folder,
                        scanners,
                        skip_sonarqube,
                        baseline_gate.BASELINE_SUFFIX,
                        frozen=True,
                    ),
                )
                if base_run.missing_reason and not baseline.allow_missing:
                    logger.error("No baseline: %s", base_run.missing_reason)
                    results["scans"]["baseline"] = False
                    return results
            return _evaluate_ci(
                repo,
                config,
                mode,
                gate,
                report_dir,
                results,
                base_run,
                accepted_file_keys,
            )
    except ci_workspace.CiLockError as exc:
        logger.error("%s", exc)
        results["scans"] = {"lock": False}
        return results


def _evaluate_ci(
    repo: RepositoryConfig,
    config: ConfigManager,
    mode: str,
    gate: QualityGateConfig,
    report_dir: Path,
    results: dict,
    base_run: baseline_gate.BaselineRun | None = None,
    accepted_file_keys: set[str] | None = None,
) -> dict:
    """Gate, SARIF and (main runs only) tracker sync of the fresh reports."""
    try:
        accepted, sync = _ci_accepted_keys(
            repo, config, report_dir, mode, results["import_stats"], accepted_file_keys
        )
        if base_run is None:
            counts = gate_severity_counts(report_dir, accepted)
            results["quality_gate"] = quality_gate.evaluate(gate, counts)
        else:
            results["quality_gate"], results["baseline"] = baseline_gate.evaluate(
                report_dir, results["scans"], accepted, base_run
            )
        logger.info("%s (%s)", quality_gate.summary(results["quality_gate"]), repo.name)
        results["sarif"] = str(report_dir / SARIF_FILE)
        export_sarif(report_dir, report_dir / SARIF_FILE)
    # A parse or export error must end as exit code 1, not as a traceback
    # pylint: disable-next=broad-exception-caught
    except Exception:
        logger.exception("Evaluation of the reports failed")
        results["import"] = False
        return results

    results["import"] = sync["ok"] if sync else True
    if sync:
        results["trackers"] = sync["trackers"]
        results["tracker_keys"] = sync["tracker_keys"]
        results["new_critical"] = _new_critical(results["import_stats"])
        _notify(repo, config, results)
    return results


def _ci_exit_code(results: dict) -> int:
    """1 = scan, parse or sync failed, 2 = quality gate failed, else 0."""
    # None = nothing to scan (not a failure, but not a complete result either)
    failed = any(ok is False for ok in results["scans"].values())
    if failed or not results.get("import"):
        return 1
    return _exit_code([results], fail_on_gate=True)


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
  %(prog)s --ci --source . -p my-app          Pipeline run on a checkout (main)
  %(prog)s --ci-pr --source . -p my-app       Pipeline run for a pull request
        """,
    )

    # Not required here: the CI modes may take the project from the project
    # file; main() reports a missing selection like argparse does.
    group = parser.add_mutually_exclusive_group()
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
        action="extend",
        choices=list(SCANNERS),
        help="Run only specific scanners (may be given more than once)",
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
    _add_ci_arguments(parser)

    return parser


def _add_ci_arguments(parser: argparse.ArgumentParser) -> None:
    """Options of the pipeline modes; gate limits are never read from a file."""
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--ci",
        action="store_true",
        help="Pipeline run on a checkout (main branch): scan, sync, SARIF, gate",
    )
    mode.add_argument(
        "--ci-pr",
        action="store_true",
        help="Pipeline run for a pull request: scan, SARIF, gate; never writes "
        "to a tracker",
    )
    parser.add_argument(
        "--source",
        type=Path,
        default=None,
        help="Checkout to scan with --ci/--ci-pr (no clone)",
    )
    parser.add_argument(
        "--branch",
        default=None,
        help="Branch the run stands on (--ci only; default: BUILD_SOURCEBRANCH or "
        "GITHUB_REF, else the checkout). --ci refuses to run unless this is the "
        "branch of the project's configuration",
    )
    parser.add_argument(
        "--quality-gate",
        default=None,
        help="Name of the quality gate of the central configuration (CI modes)",
    )
    parser.add_argument(
        "--secrets-file",
        type=Path,
        default=None,
        help="File with NAME=value lines (mode 0600) for SONAR_TOKEN and the other "
        "secrets; read and deleted at start (CI modes). <NAME>_FILE variables "
        "work the same. Plain environment variables stay readable for the build",
    )
    parser.add_argument(
        "--image-scans",
        action="store_const",
        const=True,
        default=None,
        help="Also scan the container images referenced in the source tree "
        "(registry access). --ci-pr leaves them out unless this is given; "
        "--ci follows TRIVY_IMAGE_SCAN (CI modes)",
    )
    parser.add_argument(
        "--accepted-keys-file",
        type=Path,
        default=None,
        help="accepted-keys.json written by a main run (--ci-pr only): the "
        "accepted risks come from this file and no ticket store is read",
    )
    parser.add_argument(
        "--build-profile",
        choices=build_profile.KINDS,
        default=None,
        help="Kind of the build profile (CI modes), needs --build-command; "
        "overrides the profile of the central configuration and of "
        ".codeanalytics.yml",
    )
    parser.add_argument(
        "--build-command",
        default=None,
        help="Build command of the profile; split like a shell would, but run "
        "without a shell (CI modes)",
    )
    parser.add_argument(
        "--build-dir",
        default=None,
        help="Working directory of the build, relative to the checkout (CI modes)",
    )
    baseline_gate.add_arguments(parser)
    for severity in ("critical", "high", "medium", "low"):
        parser.add_argument(
            f"--max-{severity}",
            type=int,
            default=None,
            help=f"Maximum open {severity} findings, overrides the gate (CI modes)",
        )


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


def _ci_only_options(args: argparse.Namespace) -> list[str]:
    """Names of the options that only make sense in a CI mode and were given."""
    names = [
        "source",
        "branch",
        "secrets_file",
        "accepted_keys_file",
        "image_scans",
        "build_profile",
        "build_command",
        "build_dir",
        "quality_gate",
        "baseline_ref",
        "gate_policy",
        "allow_missing_baseline",
    ] + [f"max_{severity}" for severity in ("critical", "high", "medium", "low")]
    return [f"--{n.replace('_', '-')}" for n in names if getattr(args, n) is not None]


def _ci_gate(
    config: ConfigManager, repo: RepositoryConfig, args
) -> QualityGateConfig | None:
    """
    Gate of a CI run: central configuration plus command line limits.

    None if --quality-gate names a gate that does not exist: silently falling
    back to the default gate could hide a typo in the pipeline definition.
    """
    name = args.quality_gate or repo.quality_gate
    if args.quality_gate and args.quality_gate not in (
        *config.quality_gates,
        "default",
    ):
        logger.error(
            "Unknown quality gate '%s' (central configuration has: %s)",
            args.quality_gate,
            ", ".join(sorted(config.quality_gates)) or "none",
        )
        return None
    gate = config.get_quality_gate(name)
    limits = {
        f"{severity}_max": getattr(args, f"max_{severity}")
        for severity in ("critical", "high", "medium", "low")
        if getattr(args, f"max_{severity}") is not None
    }
    if limits:
        gate = dataclasses.replace(gate, name=f"{gate.name}+cli", **limits)
    return gate


def _select_build_profile(
    args: argparse.Namespace, repo: RepositoryConfig, project_file
) -> tuple[bool, build_profile.BuildProfile | None]:
    """
    Build profile of a CI run: command line, then central configuration, then
    the project file of the checkout. (False, None) if the profile is broken
    (fail closed); (True, None) = plain scanner run.
    """
    try:
        if project_file.errors:
            raise build_profile.BuildProfileError("; ".join(project_file.errors))
        if args.build_profile or args.build_command:
            return True, build_profile.make_profile(
                args.build_profile, args.build_command, args.build_dir
            )
        if args.build_dir:
            raise build_profile.BuildProfileError("--build-dir needs --build-command")
    except build_profile.BuildProfileError as exc:
        logger.error("Build profile: %s", exc)
        return False, None
    return True, repo.build_profile or project_file.build_profile


def _ci_options_usable(args: argparse.Namespace) -> bool:
    """Checks the combination of options of a CI run, logs what is wrong."""
    source = args.source
    if args.all or args.list or source is None or not source.is_dir():
        logger.error("--ci/--ci-pr need --source <checkout> and no --all/--list")
        return False
    if args.import_only:
        logger.error(
            "--import-only is not available in CI modes: a run only evaluates "
            "its own reports"
        )
        return False
    return True


def _load_accepted_keys_file(
    args: argparse.Namespace, project: str
) -> tuple[bool, set[str] | None]:
    """Accepted risks of --accepted-keys-file: (usable, keys or None if not given)."""
    if args.accepted_keys_file is None:
        return True, None
    if not args.ci_pr:
        logger.error("--accepted-keys-file is only for --ci-pr (a main run writes it)")
        return False, None
    try:
        return True, accepted_keys.load(args.accepted_keys_file, project)
    except accepted_keys.AcceptedKeysError as exc:
        logger.error("Accepted risks: %s", exc)
        return False, None


def _scan_ci_project(config: ConfigManager, args: argparse.Namespace) -> int:
    """Pipeline run (--ci / --ci-pr) of a checkout; returns the exit code."""
    source = args.source
    if not _ci_options_usable(args):
        return 1
    project_file = load_project_file(source)
    for warning in project_file.warnings:
        logger.warning(warning)
    # The project identity (gate, tracker product, SonarQube key) comes from
    # the pipeline, never from the scanned repository.
    name = args.project
    if not name or not valid_project_name(name):
        logger.error("Project name missing or invalid - use --project")
        return 1
    if project_file.project and project_file.project != name:
        logger.warning(
            "'project: %s' in the project file is ignored - the project is %s",
            project_file.project,
            name,
        )
    configured = find_repo_config(config, name)
    repo = configured or RepositoryConfig(key=name.lower(), name=name)
    on_branch = ci_branch.verify_default_branch(
        args, repo, config, configured is not None
    )
    gate = _ci_gate(config, repo, args) if on_branch else None
    if gate is None:
        return 1
    valid, profile = _select_build_profile(args, repo, project_file)
    if not valid:
        return 1
    # The profile never touches the gate: it only changes how SonarQube is run.
    repo = dataclasses.replace(
        repo,
        build_profile=profile,
        branch=ci_branch.expected_branch(repo, config, configured is not None),
    )
    mode = CI_PR if args.ci_pr else CI_MAIN
    keys_usable, accepted_file_keys = _load_accepted_keys_file(args, name)
    baseline = baseline_gate.request_from_options(
        args.gate_policy, args.baseline_ref, args.allow_missing_baseline, args.ci_pr
    )
    if baseline is False or not keys_usable:
        return 1
    results = scan_ci(
        repo,
        config,
        mode,
        source,
        gate,
        scanners=args.scanner,
        skip_sonarqube=args.skip_sonarqube,
        baseline=baseline,
        accepted_file_keys=accepted_file_keys,
        image_scans=args.image_scans,
    )
    results["build_profile"] = profile.kind if profile else ""
    _print_summary([results])
    return _ci_exit_code(results)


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


def harden_process(args: argparse.Namespace) -> None:
    """
    First step of a pipeline run: hide this process from the build and take the
    secrets from files (see scripts/secret_inputs.py).
    """
    process_guard.make_undumpable()
    process_guard.become_subreaper()
    plain = secret_inputs.plain_variables()
    try:
        secret_inputs.load(args.secrets_file)
    except secret_inputs.SecretInputError:
        logger.error(
            "Private credential input rejected; check file type, permissions and format"
        )
        sys.exit(1)
    if plain:
        logger.warning(
            "Credentials in the scan step environment can be read by a build from "
            "the process that started this one; hand them over as files instead "
            "(--secrets-file, <NAME>_FILE)"
        )


def main():
    """CLI entry point of the scan orchestration."""
    parser = _build_parser()
    args = parser.parse_args()
    ci_mode = args.ci or args.ci_pr
    if not (ci_mode or args.project or args.all or args.list):
        parser.error("one of the arguments --project/-p --all/-a --list/-l is required")

    if not ci_mode and _ci_only_options(args):
        parser.error(f"{', '.join(_ci_only_options(args))} need --ci or --ci-pr")

    if ci_mode:
        harden_process(args)

    # Load config
    config_path = Path(args.config) if args.config else None
    config = ConfigManager(config_path)

    if args.list:
        _list_projects(config)
        return

    if ci_mode:
        sys.exit(_scan_ci_project(config, args))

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
            icon = "SKIP" if ok is None else "OK" if ok else "FAIL"
            print(f"    {name:20s} [{icon}]")
        if imp is not None:
            icon = "OK" if imp else "FAIL"
            print(f"    {'ticket-sync':20s} [{icon}]")
        if r.get("quality_gate"):
            print(f"    {quality_gate.summary(r['quality_gate'])}")
        for warning in r.get("warnings", []):
            print(f"    WARNING: {warning}")

    print()


if __name__ == "__main__":
    main()
