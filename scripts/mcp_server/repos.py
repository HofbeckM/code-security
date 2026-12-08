"""Repository management: list, add, update, remove, branches."""

# The functions mirror the tool parameters of the MCP server 1:1.
# pylint: disable=too-many-arguments,too-many-positional-arguments

import os
import re
import subprocess
from dataclasses import dataclass
from typing import Any

from croniter import croniter

from scripts import git_providers, scan_runs
from scripts.config_manager import ConfigManager, RepositoryConfig
from scripts.process_utils import redact
from scripts.scan import REPOS_DIR

from . import config_store
from .common import (
    KEY_RE,
    NAME_RE,
    check_branch,
    check_github_repository,
    check_provider,
    check_scan_types,
    check_token_env,
    check_trackers,
    check_url,
    load_config,
    next_runs,
    resolve_repo,
    slug,
    utc_now,
)

_HEADS = "refs/heads/"
GIT_LS_REMOTE_TIMEOUT = int(os.getenv("MCP_GIT_TIMEOUT", "60"))
_CRON_FIELD_RE = re.compile(r"^[\d*/,-]+$")

WORKER_RESTART_HINT = (
    "Manual scans (start_scan) take effect immediately. The ARQ worker's cron "
    "schedule is only reloaded after a worker restart (restart_worker)."
)


# ==========================================================================
# Remote (git ls-remote)
# ==========================================================================


@dataclass(frozen=True)
class Remote:
    """A remote repository: URL, provider and the variable holding its token."""

    url: str
    provider: str = ""
    token_env: str = ""

    @classmethod
    def of(cls, repo: RepositoryConfig) -> "Remote":
        return cls(repo.url, repo.provider, repo.token_env)

    def resolved(self) -> tuple[str, str, list[str]]:
        """(provider, clone URL, git auth args)."""
        default = load_config().global_config.default_provider
        provider = git_providers.detect_provider(self.url, self.provider, default)
        git_url = git_providers.clone_url(check_url(self.url), provider)
        env = self.token_env or git_providers.TOKEN_ENV[provider]
        token = os.getenv(env, "").strip()
        return provider, git_url, git_providers.auth_args(provider, token, git_url)

    def clone_url(self) -> str:
        return self.resolved()[1]


def remote_branches(remote: Remote) -> dict:
    """Branches and default branch of a remote repo (git ls-remote)."""
    provider, git_url, auth = remote.resolved()
    try:
        result = subprocess.run(
            [
                "git",
                *auth,
                "ls-remote",
                "--symref",
                git_url,
                "HEAD",
                f"{_HEADS}*",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=GIT_LS_REMOTE_TIMEOUT,
            check=False,
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            f"git ls-remote timed out after {GIT_LS_REMOTE_TIMEOUT}s"
        ) from exc
    if result.returncode != 0:
        detail = redact((result.stderr or result.stdout).strip())[-500:]
        env = remote.token_env or git_providers.TOKEN_ENV[provider]
        raise RuntimeError(
            f"git ls-remote failed for {git_url} (provider {provider}, token "
            f"variable {env}): {detail}"
        )

    default = None
    branches: dict[str, str] = {}
    for line in result.stdout.splitlines():
        if line.startswith("ref: ") and line.endswith("\tHEAD"):
            default = line[5:].split("\t")[0].removeprefix(_HEADS)
            continue
        sha, _, ref = line.partition("\t")
        if ref.startswith(_HEADS):
            branches[ref.removeprefix(_HEADS)] = sha
    return {"git_url": git_url, "default_branch": default, "branches": branches}


def _verify_branch(remote: Remote, branch: str) -> str:
    info = remote_branches(remote)
    if branch not in info["branches"]:
        names = sorted(info["branches"])
        raise ValueError(
            f"Branch '{branch}' does not exist in the remote. Found ({len(names)}): "
            f"{', '.join(names[:50])}"
        )
    return info["branches"][branch]


# ==========================================================================
# Presentation
# ==========================================================================


def _raw_entry(key: str) -> dict:
    _text, data = config_store.load()
    return (data.get("repositories") or {}).get(key) or {}


def repo_summary(repo: RepositoryConfig, config: ConfigManager) -> dict:
    raw = _raw_entry(repo.key)
    schedule = config.get_schedule_for_repo(repo.key)
    return {
        "key": repo.key,
        "name": repo.name,
        "url": repo.url,
        "provider": git_providers.provider_of(
            repo, config.global_config.default_provider
        ),
        "token_env": repo.token_env or None,
        "branch": repo.branch,
        "enabled": repo.enabled,
        "branch_of": raw.get("branch_of"),
        "trackers": config.trackers_for(repo),
        "faraday_workspace": repo.faraday_workspace,
        "github_repository": repo.github_repository or None,
        "defectdojo_product": repo.defectdojo_product or None,
        "scan_types": config.scanners_for(repo),
        "quality_gate": repo.quality_gate,
        "schedule": schedule,
        "schedule_source": "repository" if repo.schedule else "default",
        "next_scheduled_run_utc": (
            (next_runs(schedule) or [None])[0] if repo.enabled else None
        ),
        "deployments": [
            {"name": d.name, "url": d.url, "enabled": d.enabled}
            for d in repo.deployments
        ],
    }


def run_brief(run: dict | None) -> dict | None:
    if not run:
        return None
    stats = run.get("import_stats") or {}
    return {
        "run_id": run["run_id"],
        "status": run["status"],
        "trigger": run.get("trigger"),
        "queued_at": run.get("queued_at"),
        "finished_at": run.get("finished_at"),
        "commit": (run.get("commit") or {}).get("sha"),
        "new": stats.get("created"),
        "closed": stats.get("closed"),
        "reopened": stats.get("reopened"),
        "merged_duplicates": stats.get("merged"),
        "quality_gate_passed": (run.get("quality_gate") or {}).get("passed"),
    }


def clone_state(repo: RepositoryConfig) -> dict:
    path = REPOS_DIR / repo.name
    commit = scan_runs.head_commit(path)
    return {"cloned": commit is not None, "path": f"repos/{repo.name}", "head": commit}


def repo_details(repo: RepositoryConfig, config: ConfigManager) -> dict:
    # pylint: disable-next=import-outside-toplevel
    from .reports import latest_reports

    details = repo_summary(repo, config)
    details["clone"] = clone_state(repo)
    details["latest_reports"] = latest_reports(repo)
    details["last_run"] = run_brief(scan_runs.last_run(repo.key))
    details["last_successful_run"] = run_brief(
        scan_runs.last_run(repo.key, ["succeeded", "partial"])
    )
    details["active_runs"] = [r["run_id"] for r in scan_runs.active_runs(repo.key)]
    return details


def list_repositories(enabled_only: bool = False) -> list[dict]:
    config = load_config()
    result = []
    for repo in config.repositories.values():
        if enabled_only and not repo.enabled:
            continue
        item = repo_summary(repo, config)
        item["last_run"] = run_brief(scan_runs.last_run(repo.key))
        result.append(item)
    return result


# ==========================================================================
# Validation
# ==========================================================================


def _check_schedule(expr: str) -> str:
    expr = " ".join(expr.split())
    fields = expr.split(" ")
    if len(fields) != 5 or not all(_CRON_FIELD_RE.match(f) for f in fields):
        raise ValueError(
            "Cron expression needs 5 numeric fields (minute hour day month "
            f"weekday), e.g. '0 3 * * 1-5' - got: {expr!r}"
        )
    if not croniter.is_valid(expr):
        raise ValueError(f"Invalid cron expression: {expr!r}")
    return expr


def _check_quality_gate(name: str) -> str:
    _text, data = config_store.load()
    gates = data.get("quality_gates") or {}
    if name not in gates:
        raise ValueError(f"Unknown quality gate '{name}' - available: {sorted(gates)}")
    return name


def _check_unique(config: ConfigManager, key: str, name: str, workspace: str) -> None:
    for other in config.repositories.values():
        if other.key == key:
            raise ValueError(f"Repository key '{key}' is already taken")
        if other.name.lower() == name.lower():
            raise ValueError(
                f"Name '{name}' is already taken ({other.key}) - the name determines "
                "the clone/report directory and the SonarQube project"
            )
        if (other.faraday_workspace or "").lower() == workspace.lower():
            raise ValueError(
                f"Faraday workspace '{workspace}' is already used by "
                f"'{other.key}' - "
                "a shared workspace would make the repos close each other's findings"
            )


# ==========================================================================
# Changes
# ==========================================================================


@dataclass
class RepoOptions:  # pylint: disable=too-many-instance-attributes
    """Optional settings of add_repository / add_branch (None = default)."""

    key: str | None = None
    enabled: bool = True
    scan_types: list[str] | None = None
    faraday_workspace: str | None = None
    schedule: str | None = None
    quality_gate: str | None = None
    provider: str | None = None
    token_env: str | None = None
    trackers: list[str] | None = None
    github_repository: str | None = None
    defectdojo_product: str | None = None
    branch_of: str | None = None


def _new_entry(name: str, url: str, branch: str, opts: RepoOptions) -> dict:
    workspace = (opts.faraday_workspace or name).strip()
    if not NAME_RE.match(workspace):
        raise ValueError(f"Invalid Faraday workspace name: {workspace!r}")
    product = (opts.defectdojo_product or "").strip() or None
    return {
        "name": name,
        "url": url,
        "provider": check_provider(opts.provider),
        "token_env": check_token_env(opts.token_env),
        "branch": branch,
        "enabled": bool(opts.enabled),
        "faraday_workspace": workspace,
        "github_repository": check_github_repository(opts.github_repository),
        "defectdojo_product": product,
        "quality_gate": (
            _check_quality_gate(opts.quality_gate) if opts.quality_gate else None
        ),
        "schedule": _check_schedule(opts.schedule) if opts.schedule else None,
        "branch_of": opts.branch_of,
        "scan_types": check_scan_types(opts.scan_types) or None,
        "trackers": check_trackers(opts.trackers) or None,
    }


def add_repository(
    name: str,
    url: str,
    branch: str = "main",
    opts: RepoOptions | None = None,
    verify_remote: bool = True,
) -> dict:
    opts = opts or RepoOptions()
    name = (name or "").strip()
    if not NAME_RE.match(name):
        raise ValueError(
            f"Invalid name {name!r}: allowed are letters, digits, "
            "'.', '_', '-' "
            "(max. 64 characters)"
        )
    key = (opts.key or slug(name, r"[^A-Za-z0-9]+", "_").lower()).strip()
    if not KEY_RE.match(key):
        raise ValueError(f"Invalid key {key!r}: allowed are a-z, 0-9 and '_'")
    url = check_url(url)
    branch = check_branch(branch)
    entry = _new_entry(name, url, branch, opts)

    config = load_config()
    _check_unique(config, key, name, entry["faraday_workspace"])
    remote = Remote(url, entry["provider"] or "", entry["token_env"] or "")
    clone = remote.clone_url()
    for other in config.repositories.values():
        if Remote.of(other).clone_url() == clone and other.branch == branch:
            raise ValueError(
                f"Repository/branch is already configured as '{other.key}'"
            )

    remote_sha = _verify_branch(remote, branch) if verify_remote else None
    origin = f"Branch '{branch}' of '{opts.branch_of}'" if opts.branch_of else name
    config_store.add_entry(
        key,
        entry,
        comment=f"{origin} (added via MCP server on {utc_now():%Y-%m-%d})",
    )

    config = load_config()
    result = repo_summary(config.get_repository(key), config)
    result["remote_head"] = remote_sha
    result["hint"] = WORKER_RESTART_HINT
    return result


def add_branch(
    repo: str,
    branch: str,
    enabled: bool = True,
    name: str | None = None,
    key: str | None = None,
    scan_types: list[str] | None = None,
    schedule: str | None = None,
    verify_remote: bool = True,
) -> dict:
    """
    Creates a separate entry for another branch of an existing repo.
    """
    base = resolve_repo(repo)
    branch = check_branch(branch)
    branch_slug = slug(branch)
    opts = RepoOptions(
        key=key or f"{base.key}__{slug(branch, r'[^A-Za-z0-9]+', '_').lower()}"[:64],
        enabled=enabled,
        scan_types=scan_types if scan_types is not None else base.scan_types or None,
        schedule=schedule,
        quality_gate=base.quality_gate if base.quality_gate != "default" else None,
        provider=base.provider or None,
        token_env=base.token_env or None,
        trackers=base.trackers or None,
        github_repository=base.github_repository or None,
        defectdojo_product=base.defectdojo_product or base.name,
        branch_of=base.key,
    )
    return add_repository(
        name or f"{base.name}-{branch_slug}"[:64],
        base.url,
        branch,
        opts,
        verify_remote,
    )


_BRANCH_CHANGED_HINT = (
    "Branch changed: the next scan checks out the new branch. Findings that only "
    "existed in the old branch are then closed automatically in the workspace. "
    "Use add_branch instead for parallel branches."
)
_WORKSPACE_CHANGED_HINT = (
    "New workspace: the next import creates all findings there from scratch, the "
    "old workspace remains unchanged in Faraday."
)


@dataclass
class RepoChanges:  # pylint: disable=too-many-instance-attributes
    """Changes of update_repository (None = unchanged, "" = remove)."""

    branch: str | None = None
    enabled: bool | None = None
    scan_types: list[str] | None = None
    url: str | None = None
    schedule: str | None = None
    quality_gate: str | None = None
    faraday_workspace: str | None = None
    provider: str | None = None
    token_env: str | None = None
    trackers: list[str] | None = None
    github_repository: str | None = None
    defectdojo_product: str | None = None


def _location_changes(
    target: RepositoryConfig, req: RepoChanges, verify_remote: bool
) -> tuple[dict[str, Any], list[str]]:
    """Validates repo URL/branch/provider (optionally against the remote)."""
    changes: dict[str, Any] = {}
    if req.url is not None:
        changes["url"] = check_url(req.url)
        if _raw_entry(target.key).get("azure_devops_url") is not None:
            changes["azure_devops_url"] = None  # replaced by "url"
    if req.branch is not None:
        changes["branch"] = check_branch(req.branch)
    if req.provider is not None:
        changes["provider"] = check_provider(req.provider)
    if req.token_env is not None:
        changes["token_env"] = check_token_env(req.token_env)
    if changes and verify_remote:
        remote = Remote(
            changes.get("url", target.url),
            changes.get("provider", target.provider) or "",
            changes.get("token_env", target.token_env) or "",
        )
        _verify_branch(remote, changes.get("branch", target.branch))
    moved = "branch" in changes and changes["branch"] != target.branch
    return changes, [_BRANCH_CHANGED_HINT] if moved else []


def _tracker_changes(req: RepoChanges) -> dict[str, Any]:
    changes: dict[str, Any] = {}
    if req.trackers is not None:
        changes["trackers"] = check_trackers(req.trackers) or None
    if req.github_repository is not None:
        changes["github_repository"] = check_github_repository(req.github_repository)
    if req.defectdojo_product is not None:
        changes["defectdojo_product"] = req.defectdojo_product.strip() or None
    return changes


def _setting_changes(
    enabled: bool | None,
    scan_types: list[str] | None,
    schedule: str | None,
    quality_gate: str | None,
) -> tuple[dict[str, Any], list[str]]:
    changes: dict[str, Any] = {}
    if enabled is not None:
        changes["enabled"] = bool(enabled)
    if scan_types is not None:
        changes["scan_types"] = check_scan_types(scan_types)
    if schedule is not None:
        changes["schedule"] = _check_schedule(schedule) if schedule.strip() else None
    if quality_gate is not None:
        changes["quality_gate"] = (
            _check_quality_gate(quality_gate) if quality_gate else None
        )
    # The scheduler reads enabled flag and schedule only at startup.
    restart = "enabled" in changes or "schedule" in changes
    return changes, [WORKER_RESTART_HINT] if restart else []


def _check_workspace(target: RepositoryConfig, faraday_workspace: str) -> str:
    workspace = faraday_workspace.strip()
    if not NAME_RE.match(workspace):
        raise ValueError(f"Invalid Faraday workspace name: {workspace!r}")
    for other in load_config().repositories.values():
        if (
            other.key != target.key
            and (other.faraday_workspace or "").lower() == workspace.lower()
        ):
            raise ValueError(
                f"Workspace '{workspace}' is already used by '{other.key}'"
            )
    return workspace


def update_repository(repo: str, req: RepoChanges, verify_remote: bool = True) -> dict:
    """None = unchanged. Optional text fields: "" removes the field."""
    target = resolve_repo(repo)
    changes, hints = _location_changes(target, req, verify_remote)
    settings, setting_hints = _setting_changes(
        req.enabled, req.scan_types, req.schedule, req.quality_gate
    )
    changes |= settings | _tracker_changes(req)
    hints += setting_hints
    if req.faraday_workspace is not None:
        changes["faraday_workspace"] = _check_workspace(target, req.faraday_workspace)
        hints.append(_WORKSPACE_CHANGED_HINT)
    if not changes:
        raise ValueError("No change specified")

    config_store.update_fields(target.key, changes)
    config = load_config()
    result = repo_summary(config.get_repository(target.key), config)
    result["changed"] = sorted(changes)
    result["hints"] = list(dict.fromkeys(hints))
    return result


def remove_repository(
    repo: str,
    delete_clone: bool = False,
    delete_reports: bool = False,
    tracker_action: str = "keep",
) -> dict:
    """Removes a repository from the configuration (optionally incl. data)."""
    # pylint: disable-next=import-outside-toplevel
    from scripts.trackers import make_tracker

    if tracker_action not in ("keep", "deactivate", "delete"):
        raise ValueError("tracker_action must be keep, deactivate or delete")
    target = resolve_repo(repo)
    config = load_config()
    if len(config.repositories) <= 1:
        raise ValueError(
            "The last repository cannot be removed - disable it instead "
            "(update_repository enabled=false)"
        )
    active = scan_runs.active_runs(target.key)
    if active:
        raise ValueError(
            f"A scan for '{target.key}' is running or queued "
            f"({active[0]['run_id']}) - "
            "wait for it or use cancel_scan"
        )

    config_store.remove_entry(target.key)
    result: dict[str, Any] = {"removed": target.key, "name": target.name}

    if delete_clone or delete_reports:
        # pylint: disable-next=import-outside-toplevel
        from .runs import enqueue_job

        # The MCP container may only read repos/ and reports/ - deletion is done
        # by the worker (which re-checks that the name is no longer configured).
        result["deletion_job"] = enqueue_job(
            "delete_repository_data",
            name=target.name,
            clone=delete_clone,
            reports=delete_reports,
        )
    if tracker_action != "keep":
        result["trackers"] = {
            name: make_tracker(name, target, config).remove(tracker_action)
            for name in config.trackers_for(target)
        }
    dependents = [
        r.key
        for r in load_config().repositories.values()
        if _raw_entry(r.key).get("branch_of") == target.key
    ]
    if dependents:
        result["note"] = (
            f"Branch entries {dependents} still reference "
            f"'{target.key}' via branch_of - "
            "they remain scannable on their own."
        )
    result["hint"] = WORKER_RESTART_HINT
    return result


def list_branches(
    repo: str | None = None, url: str | None = None, provider: str | None = None
) -> dict:
    """Remote branches, marking those that are already configured."""
    if not repo and not url:
        raise ValueError("Specify repo or url")
    remote = (
        Remote.of(resolve_repo(repo))
        if repo
        else Remote(url or "", check_provider(provider) or "")
    )
    info = remote_branches(remote)
    configured = {
        r.branch: r.key
        for r in load_config().repositories.values()
        if Remote.of(r).clone_url() == info["git_url"]
    }
    return {
        "git_url": info["git_url"],
        "default_branch": info["default_branch"],
        "branches": [
            {"name": b, "head": sha, "configured_as": configured.get(b)}
            for b, sha in sorted(info["branches"].items())
        ],
    }
