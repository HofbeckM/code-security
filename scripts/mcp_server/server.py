"""
CodeAnalytics MCP server.

Exposes repository management, scan runs, scanner reports and the tickets of
the configured tracker (Faraday, GitHub Issues or DefectDojo) as MCP tools.
Start (container default: Streamable HTTP on :8765):

  python -m scripts.mcp_server                      # HTTP, token from MCP_AUTH_TOKEN
  python -m scripts.mcp_server --transport stdio    # e.g. via "docker exec -i"
"""

# pylint: disable=too-many-arguments,too-many-positional-arguments

import argparse
import functools
import logging
import os
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Annotated, Any, Literal

import requests
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp_types import ToolAnnotations
from pydantic import Field
from starlette.requests import Request
from starlette.responses import JSONResponse

from scripts.config_manager import PROJECT_ROOT, ConfigManager, RepositoryConfig
from scripts.trackers import Tracker, primary_tracker
from utils.private_files import open_private

from . import __version__, reports, repos, runs, tickets
from .auth import MIN_ENV_TOKEN_LENGTH, TokenStore
from .common import load_config, parse_when, resolve_repo
from .config_store import ConfigEditError
from .security import SecurityMiddleware, TrustedProxies, audit_log

INSTRUCTIONS = """\
CodeAnalytics: security scans (Trivy, OSV, OWASP Dependency-Check, Gitleaks,
SonarQube, Unused-Deps, ZAP) for Git repositories (Azure DevOps, GitHub,
GitLab, any Git server); findings end up as tickets in the configured
tracker (Faraday, GitHub Issues or DefectDojo).

Terms:
- repo: key or name from config/repositories.yaml (list_repositories).
  Each entry scans exactly one branch. Further branches of the same repo
  get their own entry via add_branch (own ticket store).
- tracker: where the tickets of a repo live (get_repository -> trackers);
  the tools below work with the first one. Ticket IDs are tracker IDs
  (Faraday vuln ID, GitHub issue number, DefectDojo finding ID).
- run: one scan pass (start_scan). Runs asynchronously in the ARQ worker,
  typically 5-25 min. Status via get_scan_run / list_scan_runs.
- Report: raw output of one scanner per run (list_reports,
  get_report_findings, compare_reports = new/fixed between two runs).
- Finding/Ticket status: open, re-opened, closed, risk-accepted.
  "active" = open + re-opened.
- CVE tickets: Trivy, OSV and Dependency-Check report the same vulnerability
  independently. There is exactly one ticket per incident (CVE/advisory +
  lockfile + package + version); all reporting tools appear as a prefix in
  the name ("[Trivy][OSV] CVE-...") and in tools. list_findings(group_by="cve")
  shows all locations per CVE. Legacy tickets replaced by the merge are
  closed with merged_duplicate=true (not a fix!).
- Findings of some tools may be hidden on this server (excluded_tools in
  get_security_overview).

Automation on sync: findings that are no longer reported are closed
(auto_closed=true, = fixed). Manually closed findings that are still reported
are reopened (needs_recheck=true). Therefore mark deliberately accepted risks
and false positives with status=risk-accepted and a justification - those
are left untouched.

Getting started: get_security_overview -> get_finding_changes(since="7d") ->
list_findings / get_finding -> set_finding_status + add_finding_comment.
Time specs: "7d", "24h", "today", "2026-11-01" or ISO timestamp (UTC).
"""

mcp = MCPServer(name="codeanalytics", instructions=INSTRUCTIONS, version=__version__)

# Expected errors (input, Faraday, Git, config) are passed to the client as
# plain text. Everything else stays a crash: the SDK then only reports "Error
# executing tool" and logs the traceback.
_EXPECTED_ERRORS = (
    ValueError,
    LookupError,
    RuntimeError,
    ConfigEditError,
    OSError,
    requests.RequestException,
)


# Minimum role per tool (see auth.ROLES); the SecurityMiddleware checks it before
# every tools/call. Read-only tools need "read", all others need "admin" unless
# specified explicitly.
TOOL_ROLES: dict[str, str] = {}


def mcp_tool(annotations: ToolAnnotations, role: str | None = None):
    def decorator(fn):
        TOOL_ROLES[fn.__name__] = role or (
            "read" if annotations.read_only_hint else "admin"
        )

        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            try:
                return fn(*args, **kwargs)
            except _EXPECTED_ERRORS as exc:
                raise ToolError(str(exc) or type(exc).__name__) from exc

        return mcp.tool(annotations=annotations)(wrapper)

    return decorator


READ = ToolAnnotations(read_only_hint=True, open_world_hint=False)
WRITE = ToolAnnotations(
    read_only_hint=False, destructive_hint=False, open_world_hint=False
)
DESTRUCTIVE = ToolAnnotations(
    read_only_hint=False, destructive_hint=True, open_world_hint=False
)

Repo = Annotated[
    str, Field(description="Repository key or name (see list_repositories)")
]
OptRepo = Annotated[
    str | None, Field(description="Repository key or name; empty = all")
]
When = Annotated[
    str | None,
    Field(
        description="Point in time: '7d', '24h', '30m', 'today', '2026-11-01' or ISO "
        "(UTC)"
    ),
]
Tool = Literal[
    "trivy", "osv", "dependency_check", "gitleaks", "sonarqube", "unused_deps", "zap"
]
TrackerName = Literal["faraday", "github", "defectdojo"]
Provider = Literal["azure_devops", "github", "gitlab", "generic"]


def _tracker(target: RepositoryConfig, config: ConfigManager | None = None) -> Tracker:
    return primary_tracker(target, config or load_config())


Severity = Literal["critical", "high", "medium", "low", "info", "unclassified"]
Status = Literal["active", "all", "open", "re-opened", "closed", "risk-accepted"]
RunStatus = Literal["queued", "running", "succeeded", "partial", "failed", "cancelled"]


# ==========================================================================
# Repositories
# ==========================================================================


@mcp_tool(READ)
def list_repositories(enabled_only: bool = False) -> dict[str, Any]:
    """
    All configured repositories incl. branch, scanners, schedule and last run.
    """
    return {"repositories": repos.list_repositories(enabled_only)}


@mcp_tool(READ)
def get_repository(repo: Repo) -> dict[str, Any]:
    """
    Details of a repository: configuration, checked-out commit, newest reports per
    tool, recent runs.
    """
    config = load_config()
    return repos.repo_details(resolve_repo(repo, config), config)


@mcp_tool(ToolAnnotations(read_only_hint=True, open_world_hint=True))
def list_remote_branches(
    repo: Annotated[str | None, Field(description="Configured repository")] = None,
    url: Annotated[
        str | None,
        Field(description="Alternatively: URL of a repo not (yet) configured"),
    ] = None,
    provider: Annotated[
        Provider | None, Field(description="For url: provider if not detectable")
    ] = None,
) -> dict[str, Any]:
    """
    Branches in the remote repository (git ls-remote) incl. default branch, marking
    which ones are already scanned.
    """
    return repos.list_branches(repo, url, provider)


Trackers = Annotated[
    list[TrackerName] | None,
    Field(description="Ticket trackers (default: the global default)"),
]
GitHubRepo = Annotated[
    str | None,
    Field(description="GitHub Issues target 'owner/name' (default: the repo itself)"),
]


@mcp_tool(WRITE)
def add_repository(
    name: Annotated[
        str,
        Field(
            description="Display name = clone/report directory and SonarQube project "
            "(A-Z, 0-9, . _ -)"
        ),
    ],
    url: Annotated[
        str,
        Field(
            description="Clone URL: https://github.com/owner/repo, GitLab URL, Azure "
            "DevOps https://server/Collection/Project(/_git/Repo) or any Git URL"
        ),
    ],
    branch: Annotated[str, Field(description="Branch to scan")] = "main",
    key: Annotated[
        str | None,
        Field(description="Config key (a-z0-9_); default derived from name"),
    ] = None,
    enabled: Annotated[
        bool,
        Field(
            description="Include in the cron schedule and in start_scan(all_enabled)"
        ),
    ] = True,
    scan_types: Annotated[
        list[Tool] | None, Field(description="Scanners; default: all installed")
    ] = None,
    provider: Annotated[
        Provider | None,
        Field(description="Git provider; default: detected from the URL"),
    ] = None,
    token_env: Annotated[
        str | None,
        Field(description="Env variable with the clone token (default per provider)"),
    ] = None,
    trackers: Trackers = None,
    github_repository: GitHubRepo = None,
    defectdojo_product: Annotated[
        str | None, Field(description="DefectDojo product (default: name)")
    ] = None,
    faraday_workspace: Annotated[str | None, Field(description="Default: name")] = None,
    schedule: Annotated[
        str | None,
        Field(description="Own cron (UTC, 5 fields), otherwise the global default"),
    ] = None,
    quality_gate: Annotated[
        str | None, Field(description="e.g. 'default' or 'strict'")
    ] = None,
    verify_remote: Annotated[
        bool, Field(description="Check the branch via git ls-remote first")
    ] = True,
) -> dict[str, Any]:
    """
    Adds a repository (with branch) to config/repositories.yaml. Comments in the file
    are preserved.
    """
    opts = repos.RepoOptions(
        key=key,
        enabled=enabled,
        scan_types=scan_types,
        faraday_workspace=faraday_workspace,
        schedule=schedule,
        quality_gate=quality_gate,
        provider=provider,
        token_env=token_env,
        trackers=trackers,
        github_repository=github_repository,
        defectdojo_product=defectdojo_product,
    )
    return repos.add_repository(name, url, branch, opts, verify_remote)


@mcp_tool(WRITE)
def add_branch(
    repo: Repo,
    branch: Annotated[str, Field(description="Another branch of the same remote repo")],
    enabled: bool = True,
    name: Annotated[
        str | None, Field(description="Default: <repo-name>-<branch>")
    ] = None,
    key: Annotated[
        str | None, Field(description="Default: <repo-key>__<branch>")
    ] = None,
    scan_types: Annotated[
        list[Tool] | None, Field(description="Default: same as base repo")
    ] = None,
    schedule: Annotated[str | None, Field(description="Own cron (UTC)")] = None,
    verify_remote: bool = True,
) -> dict[str, Any]:
    """
    Additionally scans another branch of an existing repo (own entry + own ticket
    store).
    """
    return repos.add_branch(
        repo, branch, enabled, name, key, scan_types, schedule, verify_remote
    )


@mcp_tool(WRITE)
def update_repository(
    repo: Repo,
    branch: Annotated[
        str | None, Field(description="New branch (replaces the current one!)")
    ] = None,
    enabled: bool | None = None,
    scan_types: Annotated[
        list[Tool] | None, Field(description="New scanner list")
    ] = None,
    url: str | None = None,
    provider: Provider | None = None,
    token_env: Annotated[str | None, Field(description="'' removes it")] = None,
    trackers: Trackers = None,
    github_repository: GitHubRepo = None,
    defectdojo_product: str | None = None,
    schedule: Annotated[
        str | None, Field(description="Cron (UTC); '' removes the own schedule")
    ] = None,
    quality_gate: Annotated[
        str | None, Field(description="'' removes the assignment")
    ] = None,
    faraday_workspace: str | None = None,
    verify_remote: bool = True,
) -> dict[str, Any]:
    """Changes fields of a repository (only the given fields are changed)."""
    changes = repos.RepoChanges(
        branch=branch,
        enabled=enabled,
        scan_types=scan_types,
        url=url,
        schedule=schedule,
        quality_gate=quality_gate,
        faraday_workspace=faraday_workspace,
        provider=provider,
        token_env=token_env,
        trackers=trackers,
        github_repository=github_repository,
        defectdojo_product=defectdojo_product,
    )
    return repos.update_repository(repo, changes, verify_remote)


@mcp_tool(DESTRUCTIVE)
def remove_repository(
    repo: Repo,
    delete_clone: Annotated[bool, Field(description="Delete repos/<name>")] = False,
    delete_reports: Annotated[
        bool, Field(description="Delete reports/<name> (all scanner reports)")
    ] = False,
    tracker_action: Annotated[
        Literal["keep", "deactivate", "delete"],
        Field(
            description="Tickets: keep them, or deactivate/delete the Faraday "
            "workspace (GitHub Issues and DefectDojo always keep them)"
        ),
    ] = "keep",
) -> dict[str, Any]:
    """
    Removes a repository or branch entry from the configuration, optionally including
    data.
    """
    return repos.remove_repository(repo, delete_clone, delete_reports, tracker_action)


# ==========================================================================
# Scan runs
# ==========================================================================


@mcp_tool(WRITE, role="triage")
def start_scan(
    repo: Annotated[str | None, Field(description="Scan one repository")] = None,
    all_enabled: Annotated[
        bool, Field(description="Scan all enabled repositories")
    ] = False,
    scanners: Annotated[
        list[Tool] | None,
        Field(description="Only these scanners (default: the repo's scan_types)"),
    ] = None,
    skip_clone: Annotated[
        bool, Field(description="Scan the existing clone without git fetch")
    ] = False,
    skip_sonarqube: Annotated[
        bool, Field(description="No new SonarQube scan, export only")
    ] = False,
    import_only: Annotated[
        bool, Field(description="Only sync existing reports to the ticket trackers")
    ] = False,
    force: Annotated[
        bool,
        Field(description="Start even if a run is already active for the repo"),
    ] = False,
) -> dict[str, Any]:
    """
    Starts a scan run (clone/fetch, scanners, SonarQube, ticket sync) for one repo
    or all enabled ones. Runs asynchronously.
    """
    return runs.start_scan(
        repo, all_enabled, scanners, skip_clone, skip_sonarqube, import_only, force
    )


@mcp_tool(READ)
def list_scan_runs(
    repo: OptRepo = None,
    status: Annotated[
        list[RunStatus] | None, Field(description="Only runs with this status")
    ] = None,
    since: When = None,
    until: When = None,
    limit: int = 20,
) -> dict[str, Any]:
    """
    Scan history (newest first) with result per scanner and import counters
    (new/closed/reopened).
    """
    return runs.list_runs(repo, status, parse_when(since), parse_when(until), limit)


@mcp_tool(READ)
def get_scan_run(
    run_id: str,
    log_tail: Annotated[int, Field(description="Last log lines (0 = none)")] = 30,
) -> dict[str, Any]:
    """Status and result of a run incl. import statistics, commit and log tail."""
    return runs.get_run(run_id, log_tail)


@mcp_tool(READ)
def get_scan_log(
    run_id: str,
    tail: int = 200,
    contains: Annotated[
        str | None, Field(description="Only lines containing this text")
    ] = None,
    level: Annotated[
        Literal["INFO", "WARNING", "ERROR"] | None,
        Field(description="Only this log level"),
    ] = None,
) -> dict[str, Any]:
    """Log of a run (e.g. the cause of a scanner failure)."""
    return runs.get_log(run_id, tail, contains, level)


@mcp_tool(WRITE, role="triage")
def cancel_scan(run_id: str) -> dict[str, Any]:
    """
    Cancels a queued (or orphaned) run. Scans that are already running cannot be
    cancelled.
    """
    return runs.cancel(run_id)


@mcp_tool(READ)
def get_system_status() -> dict[str, Any]:
    """
    State of the ARQ worker, queue, scanner containers and cron schedules (incl.
    whether a worker restart is needed).
    """
    return runs.system_status()


@mcp_tool(DESTRUCTIVE)
def restart_worker(
    force: Annotated[
        bool, Field(description="Even with running scans (cancels them)")
    ] = False,
) -> dict[str, Any]:
    """
    Restarts the ARQ worker so that changed cron schedules/enabled repos get
    registered.
    """
    return runs.restart_worker(force)


# ==========================================================================
# Scanner reports
# ==========================================================================


@mcp_tool(READ)
def list_reports(
    repo: Repo,
    tools: Annotated[list[Tool] | None, Field(description="Only these tools")] = None,
    since: When = None,
    until: When = None,
    limit: int = 50,
) -> dict[str, Any]:
    """Available scanner reports (one file per tool and run), newest first."""
    target = resolve_repo(repo)
    return {
        "repository": target.key,
        "reports": reports.list_reports(
            target, tools, parse_when(since), parse_when(until), limit
        ),
    }


@mcp_tool(READ)
def get_report_findings(
    repo: Repo,
    tool: Tool,
    report: Annotated[
        str, Field(description="'latest', 'previous' or file name from list_reports")
    ] = "latest",
    severity: list[Severity] | None = None,
    search: Annotated[
        str | None, Field(description="Full text in name/description/file")
    ] = None,
    file: Annotated[str | None, Field(description="Substring of the file path")] = None,
    external_id: Annotated[
        str | None, Field(description="e.g. CVE-2026-1234 or rule ID")
    ] = None,
    include_description: bool = False,
    with_ticket_status: Annotated[
        bool, Field(description="Add ticket ID/status per finding")
    ] = True,
    limit: int = 50,
    offset: int = 0,
) -> dict[str, Any]:
    """
    Output of a single scanner (one report) - filtered, sorted by severity, with the
    associated ticket.
    """
    target = resolve_repo(repo)
    status = (
        reports.link_ticket_status(
            target, tickets.status_by_dedup_key(_tracker(target))
        )
        if with_ticket_status
        else None
    )
    return reports.report_findings(
        target,
        tool,
        report,
        severity,
        search,
        file,
        external_id,
        include_description,
        status,
        limit,
        offset,
    )


@mcp_tool(READ)
def compare_reports(
    repo: Repo,
    tool: Tool,
    base: Annotated[str, Field(description="'previous' or file name")] = "previous",
    target: Annotated[str, Field(description="'latest' or file name")] = "latest",
    since: Annotated[
        str | None,
        Field(
            description="Instead of base: newest report before this time ('7d', date)"
        ),
    ] = None,
    severity: list[Severity] | None = None,
    with_ticket_status: bool = True,
    limit: int = 100,
) -> dict[str, Any]:
    """
    What did a scanner newly find or no longer report (fixed) between two runs?
    """
    repo_cfg = resolve_repo(repo)
    status = (
        reports.link_ticket_status(
            repo_cfg, tickets.status_by_dedup_key(_tracker(repo_cfg))
        )
        if with_ticket_status
        else None
    )
    return reports.diff_reports(
        repo_cfg, tool, base, target, parse_when(since), severity, status, limit
    )


# ==========================================================================
# Tickets (primary tracker of the repository)
# ==========================================================================


@mcp_tool(READ)
def get_security_overview(repo: OptRepo = None, since: When = "7d") -> dict[str, Any]:
    """
    Situation per repository: active findings by severity/tool, new/closed/reopened
    since 'since', quality gate, last run.
    """
    config = load_config()
    targets = (
        [resolve_repo(repo, config)] if repo else list(config.repositories.values())
    )
    window = parse_when(since) or parse_when("7d")
    result = []
    for target in targets:
        item = {
            "repo": target.key,
            "name": target.name,
            "branch": target.branch,
            "enabled": target.enabled,
        }
        try:
            item.update(
                tickets.overview(_tracker(target, config), target, config, window)
            )
        # An unreachable tracker must not prevent the overview
        # pylint: disable-next=broad-exception-caught
        except Exception as exc:
            item["error"] = f"{type(exc).__name__}: {exc}"
        item["last_run"] = repos.run_brief(runs.scan_runs.last_run(target.key))
        result.append(item)
    return {"repositories": result}


# Flat parameters are much more reliable for language models to fill in than a
# nested filter object - the number of parameters is intentional here.
@mcp_tool(READ)
def list_findings(
    repo: Repo,  # NOSONAR - flat tool parameters, see comment above
    status: Annotated[
        list[Status] | None, Field(description="Default: active (= open + re-opened)")
    ] = None,
    severity: list[Severity] | None = None,
    tool: Annotated[
        list[Tool | Literal["manual"]] | None,
        Field(description="Scanner that reported the finding"),
    ] = None,
    search: Annotated[
        str | None, Field(description="Substring in name/file/external ID")
    ] = None,
    file: Annotated[str | None, Field(description="Substring of the file path")] = None,
    external_id: Annotated[
        str | None, Field(description="e.g. CVE ID or rule ID (exact)")
    ] = None,
    ids: Annotated[list[int] | None, Field(description="Only these ticket IDs")] = None,
    created_since: When = None,
    created_until: When = None,
    updated_since: When = None,
    updated_until: When = None,
    needs_recheck: Annotated[
        bool | None,
        Field(description="Only manually closed but still reported ones"),
    ] = None,
    sort: Literal["severity", "created", "updated", "name", "file", "id"] = "severity",
    descending: bool = False,
    limit: int = 50,
    offset: int = 0,
    cve: Annotated[
        str | None,
        Field(description="Only tickets for this CVE or advisory ID (e.g. GHSA-...)"),
    ] = None,
    group_by: Annotated[
        Literal["none", "cve"],
        Field(
            description="'cve': one entry per CVE with all locations (only "
            "Trivy/OSV/Dependency-Check; limit/offset then apply to the groups)"
        ),
    ] = "none",
) -> dict[str, Any]:
    """
    Filter a repository's tickets (status, severity, tool, CVE, date, text, file)
    incl. facet counts; optionally grouped by CVE.
    """
    target = resolve_repo(repo)
    finding_filter = tickets.FindingFilter(
        statuses=status,
        severities=severity,
        tools=tool,
        search=search,
        file=file,
        external_id=external_id,
        ids=ids,
        cve=cve,
        created_since=parse_when(created_since),
        created_until=parse_when(created_until),
        updated_since=parse_when(updated_since),
        updated_until=parse_when(updated_until),
        needs_recheck=needs_recheck,
    )
    return tickets.query(
        _tracker(target),
        finding_filter,
        sort,
        descending,
        limit,
        offset,
        group_by,
    ) | {"repository": target.key}


@mcp_tool(READ)
def get_finding(repo: Repo, finding_id: int) -> dict[str, Any]:
    """Full details of a ticket incl. description, references and comments."""
    return tickets.get_finding(_tracker(resolve_repo(repo)), finding_id)


@mcp_tool(READ)
def get_finding_changes(
    repo: Repo, since: When = "7d", until: When = None, limit: int = 50
) -> dict[str, Any]:
    """
    What is new, fixed (auto-closed), manually closed, reopened or risk-accepted
    since 'since'? Plus runs in the time window.
    """
    target = resolve_repo(repo)
    return tickets.changes(
        _tracker(target),
        target.key,
        parse_when(since) or parse_when("7d"),
        parse_when(until),
        limit,
    )


@mcp_tool(WRITE, role="triage")
def set_finding_status(
    repo: Repo,
    finding_ids: list[int],
    status: Literal["open", "re-opened", "closed", "risk-accepted"],
    resolution: Annotated[
        str | None,
        Field(
            description="Justification (Faraday: field resolution, GitHub/"
            "DefectDojo: comment), e.g. 'False Positive: test data'"
        ),
    ] = None,
    comment: Annotated[
        str | None, Field(description="Additionally store as a comment on the ticket")
    ] = None,
) -> dict[str, Any]:
    """
    Sets the status of one or more tickets (close, reopen, accept risk).
    """
    target = resolve_repo(repo)
    still = None
    if status == "closed":
        still, _members = reports.ticket_keys(target)
    return tickets.set_status(
        _tracker(target), finding_ids, status, resolution, comment, still
    )


@mcp_tool(WRITE, role="triage")
def update_finding(
    repo: Repo,
    finding_id: int,
    severity: Severity | None = None,
    confirmed: bool | None = None,
    resolution: str | None = None,
    easeofresolution: (
        Literal["trivial", "simple", "moderate", "difficult", "infeasible"] | None
    ) = None,
) -> dict[str, Any]:
    """
    Changes severity, confirmation (confirmed), resolution or effort of a ticket
    (GitHub Issues: severity and resolution; DefectDojo: severity, confirmed,
    resolution).
    """
    return tickets.update_fields(
        _tracker(resolve_repo(repo)),
        finding_id,
        {
            "severity": severity,
            "confirmed": confirmed,
            "resolution": resolution,
            "easeofresolution": easeofresolution,
        },
    )


@mcp_tool(WRITE, role="triage")
def add_finding_comment(repo: Repo, finding_id: int, text: str) -> dict[str, Any]:
    """
    Adds a comment to a ticket (e.g. analysis, fix commit, question).
    """
    return tickets.add_comment(_tracker(resolve_repo(repo)), finding_id, text)


# ==========================================================================
# Prompt
# ==========================================================================


@mcp.prompt()
def security_review(repo: str, since: str = "7d") -> str:
    """Guide for triaging the changes of a repository."""
    return (
        f"Perform a security triage for the repository '{repo}' "
        f"(time window: {since}).\n"
        f"1. get_security_overview(repo='{repo}', since='{since}') for the "
        "overall situation and quality gate.\n"
        f"2. get_finding_changes(repo='{repo}', since='{since}'): summarize "
        "new, fixed and "
        "reopened findings.\n"
        "3. Check new critical/high findings individually with get_finding; for "
        "dependencies "
        "name the fix version, for code findings the file/line and a suggested fix.\n"
        f"4. list_findings(repo='{repo}', needs_recheck=true): assess manually "
        "closed but "
        "still reported findings.\n"
        "5. List suggested status changes (closed / risk-accepted with a "
        "justification) "
        "and apply them with set_finding_status only after confirmation.\n"
    )


# ==========================================================================
# HTTP / startup
# ==========================================================================


@mcp.custom_route("/healthz", methods=["GET"])
async def healthz(_request: Request) -> JSONResponse:
    return JSONResponse({"status": "ok"})


def _transport_security() -> TransportSecuritySettings | None:
    hosts = [
        h.strip() for h in os.getenv("MCP_ALLOWED_HOSTS", "").split(",") if h.strip()
    ]
    if not hosts:
        return None
    origins = [
        o.strip() for o in os.getenv("MCP_ALLOWED_ORIGINS", "").split(",") if o.strip()
    ]
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=hosts,
        allowed_origins=origins,
    )


MAX_BODY = 1024 * 1024


class NoServerStream:
    """
    GET /mcp -> 405: in stateless mode there is no server push. Without this the
    SDK would open an SSE stream over which nothing ever arrives, and clients
    would keep it (incl. the proxy connection) open indefinitely. The MCP
    specification explicitly provides for 405 in this case.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if (
            scope["type"] == "http"
            and scope.get("method") == "GET"
            and scope.get("path") == "/mcp"
        ):
            response = JSONResponse(
                {"error": "method not allowed"},
                status_code=405,
                headers={"Allow": "POST"},
            )
            await response(scope, receive, send)
            return
        await self.app(scope, receive, send)


class PrivateRotatingFileHandler(RotatingFileHandler):
    """Create every audit file privately, including files created by rollover."""

    def _open(self):
        fd = open_private(self.baseFilename, os.O_WRONLY | os.O_CREAT | os.O_APPEND)
        return os.fdopen(fd, "a", encoding="utf-8", errors=self.errors)


def _setup_audit_log() -> None:
    """JSON lines to data/mcp_audit.log (rotating) and to stdout."""
    path = Path(
        os.getenv("MCP_AUDIT_LOG", str(PROJECT_ROOT / "data" / "mcp_audit.log"))
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    handler = PrivateRotatingFileHandler(
        path, maxBytes=10 * 1024 * 1024, backupCount=10, encoding="utf-8"
    )
    # Tighten backups created by older releases as well as future rotations.
    for number in range(1, handler.backupCount + 1):
        backup = Path(f"{path}.{number}")
        if backup.exists():
            os.close(open_private(backup, os.O_RDONLY))
    handler.setFormatter(logging.Formatter("%(message)s"))
    audit_log.addHandler(handler)
    audit_log.addHandler(logging.StreamHandler(sys.stdout))
    audit_log.setLevel(logging.INFO)
    audit_log.propagate = False


def _all_trackers() -> list[Tracker]:
    """Primary trackers of all repositories (for prewarming the cache)."""
    config = load_config()
    result: dict[str, Tracker] = {}
    for repo_cfg in config.repositories.values():
        try:
            tracker = primary_tracker(repo_cfg, config)
        # A misconfigured tracker only affects its repository
        # pylint: disable-next=broad-exception-caught
        except Exception as exc:
            logging.getLogger("mcp").warning("Tracker of %s: %s", repo_cfg.key, exc)
            continue
        result.setdefault(tracker.cache_key, tracker)
    return list(result.values())


def main() -> None:
    parser = argparse.ArgumentParser(description="CodeAnalytics MCP server")
    parser.add_argument(
        "--transport",
        choices=["http", "stdio"],
        default=os.getenv("MCP_TRANSPORT", "http"),
    )
    parser.add_argument("--host", default=os.getenv("MCP_HOST", "0.0.0.0"))
    parser.add_argument(
        "--port", type=int, default=int(os.getenv("MCP_PORT_INTERNAL", "8765"))
    )
    args = parser.parse_args()

    # Every tool request reads the configuration fresh - its INFO messages
    # would otherwise flood the log.
    logging.getLogger("config-manager").setLevel(logging.WARNING)

    tickets.warm(_all_trackers)

    if args.transport == "stdio":
        mcp.run("stdio")
        return

    # pylint: disable-next=import-outside-toplevel
    import uvicorn

    env_token = os.getenv("MCP_AUTH_TOKEN", "").strip()
    if env_token and len(env_token) < MIN_ENV_TOKEN_LENGTH:
        sys.exit(f"MCP_AUTH_TOKEN must be at least {MIN_ENV_TOKEN_LENGTH} characters")
    store = TokenStore(env_token=env_token)
    if not store.has_credentials():
        sys.exit(
            "No access token configured: create personal tokens with "
            "'python -m scripts.mcp_server.auth create ...' or set "
            "MCP_AUTH_TOKEN (>= 32 characters)."
        )
    _setup_audit_log()
    # Stateless with JSON responses: no session state that gets lost on restarts
    # or idle timeouts (404/409 for clients), no long-lived SSE streams through
    # the proxy. The server sends no notifications of its own, so nothing is
    # lost.
    app = mcp.streamable_http_app(
        host=args.host,
        transport_security=_transport_security(),
        max_request_body_size=MAX_BODY,
        stateless_http=True,
        json_response=True,
    )
    app = NoServerStream(app)
    app = SecurityMiddleware(
        app,
        store,
        TOOL_ROLES,
        TrustedProxies(os.getenv("MCP_TRUSTED_PROXIES", "").split(",")),
        max_body=MAX_BODY,
    )
    uvicorn.run(
        app,
        host=args.host,
        port=args.port,
        log_level=os.getenv("LOG_LEVEL", "info").lower(),
        # The SecurityMiddleware evaluates the client IP itself (only from
        # MCP_TRUSTED_PROXIES); uvicorn must not take over any headers.
        proxy_headers=False,
        server_header=False,
        date_header=False,
        limit_concurrency=int(os.getenv("MCP_MAX_CONCURRENCY", "64")),
        timeout_keep_alive=15,
    )


if __name__ == "__main__":
    main()
