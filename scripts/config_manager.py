#!/usr/bin/env python3
"""
Configuration manager for CodeAnalytics.

Loads and manages the central configuration from config/repositories.yaml.
"""

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from scripts.build_profile import (
    BuildProfile,
    BuildProfileError,
    parse_build_profile,
)
from utils.helpers import setup_logging

logger = setup_logging("config-manager")
#
# Paths relative to the project directory
PROJECT_ROOT = Path(__file__).parent.parent
CONFIG_DIR = PROJECT_ROOT / "config"
DEFAULT_CONFIG_FILE = CONFIG_DIR / "repositories.yaml"


# ==========================================================================
# Project file of a scanned repository (CI modes)
# ==========================================================================

PROJECT_FILE_NAME = ".codeanalytics.yml"
# Keys read from the project file. Everything else is ignored with a warning;
# quality gate settings are never taken from the scanned repository because
# whoever changes the code under test must not be able to relax the gate.
PROJECT_FILE_KEYS = ("project", "build_profile")
_PROJECT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


def valid_project_name(name: str) -> bool:
    """Project names become directory names - no separators, no dots only."""
    return bool(_PROJECT_NAME.fullmatch(name)) and not set(name) <= {"."}


def _is_gate_key(key: str) -> bool:
    lowered = key.lower()
    return "gate" in lowered or lowered.startswith("max_") or lowered.endswith("_max")


@dataclass
class ProjectFile:
    """Content of .codeanalytics.yml: project name and build profile."""

    project: str = ""
    build_profile: BuildProfile | None = None
    warnings: list[str] = field(default_factory=list)
    # A broken build profile stops the run (fail closed), unlike other keys.
    errors: list[str] = field(default_factory=list)


def load_project_file(source: Path) -> ProjectFile:
    """
    Reads the optional project file of a scanned checkout.

    Only the project name and the build profile are used. A quality gate
    setting in this file is ignored and reported in ProjectFile.warnings.
    """
    path = source / PROJECT_FILE_NAME
    result = ProjectFile()
    if not path.is_file():
        return result
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        result.warnings.append(f"{PROJECT_FILE_NAME} unreadable, ignored: {exc}")
        return result
    if data is None:
        return result
    if not isinstance(data, dict):
        result.warnings.append(f"{PROJECT_FILE_NAME} is not a mapping, ignored")
        return result
    for key, value in data.items():
        key = str(key)
        if key == "build_profile":
            try:
                result.build_profile = parse_build_profile(value)
            except BuildProfileError as exc:
                result.errors.append(f"{PROJECT_FILE_NAME}: {exc}")
        elif key in PROJECT_FILE_KEYS:
            if isinstance(value, str):
                setattr(result, key, value.strip())
            else:
                result.warnings.append(f"{PROJECT_FILE_NAME}: '{key}' must be text")
        elif _is_gate_key(key):
            result.warnings.append(
                f"{PROJECT_FILE_NAME}: '{key}' ignored - quality gate settings "
                "come from the command line only"
            )
        else:
            result.warnings.append(f"{PROJECT_FILE_NAME}: unknown key '{key}' ignored")
    return result


def _parse_repo_build_profile(key: str, repo_data: dict) -> BuildProfile | None:
    """Build profile of a configured repository; a broken one is a config error."""
    raw = repo_data.get("build_profile")
    if raw is None:
        return None
    try:
        return parse_build_profile(raw)
    except BuildProfileError as exc:
        raise ValueError(f"repository '{key}': {exc}") from exc


@dataclass
class DeploymentConfig:
    """Configuration for a deployment/environment."""

    name: str
    url: str
    enabled: bool = True
    zap_scan_type: str = "baseline"  # baseline, full, api
    openapi_spec: str | None = None
    authentication: dict = field(default_factory=dict)


# All scanners CodeAnalytics can run (keys used in scan_types).
SCANNERS = (
    "trivy",
    "osv",
    "dependency_check",
    "gitleaks",
    "sonarqube",
    "unused_deps",
    "zap",
)
# Ticket trackers findings can be synchronized to.
TRACKERS = ("faraday", "github", "defectdojo")
# Git hosting providers (clone URL and authentication).
PROVIDERS = ("azure_devops", "github", "gitlab", "generic")


@dataclass
class RepositoryConfig:  # pylint: disable=too-many-instance-attributes
    """Configuration for a repository."""

    key: str
    name: str
    url: str = ""
    branch: str = "main"
    enabled: bool = True
    faraday_workspace: str = ""
    scan_types: list[str] = field(default_factory=list)
    deployments: list[DeploymentConfig] = field(default_factory=list)
    quality_gate: str = "default"
    schedule: str | None = None
    # "" = detected from the URL (see scripts/git_providers.py)
    provider: str = ""
    # Name of the environment variable holding the clone token
    # ("" = provider default, e.g. GITHUB_TOKEN)
    token_env: str = ""
    # Ticket trackers ([] = trackers.default from the global config)
    trackers: list[str] = field(default_factory=list)
    # GitHub Issues target "owner/name" ("" = the scanned GitHub repository)
    github_repository: str = ""
    # DefectDojo product name ("" = repository name)
    defectdojo_product: str = ""
    # Build command observed by compiled analysis (None = plain scanner run)
    build_profile: BuildProfile | None = None

    def __post_init__(self):
        if not self.faraday_workspace:
            self.faraday_workspace = self.name.lower().replace(" ", "-")

    @property
    def azure_devops_url(self) -> str:
        """Deprecated alias of url (older configurations)."""
        return self.url


@dataclass
class GlobalConfig:
    """Global configuration settings."""

    default_branch: str = "main"
    scan_interval_minutes: int = 60
    max_parallel_scans: int = 3
    clone_timeout_seconds: int = 300
    scan_timeout_seconds: int = 1800
    # Scanners available in this installation; scan_types of a repository are
    # intersected with it (e.g. a lite setup without SonarQube/ZAP).
    scanners: list[str] = field(default_factory=lambda: list(SCANNERS))
    # Provider for URLs that cannot be detected (e.g. self-hosted servers)
    default_provider: str = "generic"


@dataclass
class GitHubIssuesSettings:  # pylint: disable=too-many-instance-attributes
    """Settings of the GitHub Issues tracker (trackers.github)."""

    # Label that marks issues managed by CodeAnalytics (used for listing).
    managed_label: str = "codeanalytics"
    # Additional labels on every created issue.
    labels: list[str] = field(default_factory=lambda: ["security"])
    # Only findings with at least this severity get a NEW issue.
    min_severity: str = "high"
    # Tools whose findings get issues ([] = all tools).
    tools: list[str] = field(default_factory=list)
    # Upper limit of new issues per run (avoids flooding a repository).
    max_new_issues_per_run: int = 25
    # Close issues whose finding is no longer reported.
    close_fixed: bool = True
    # Reopen issues whose finding is reported again.
    reopen: bool = True
    # Refuse to create issues in public repositories (vulnerability disclosure).
    allow_public_repositories: bool = False
    # Pause between write requests (GitHub secondary rate limits).
    request_delay_seconds: float = 1.0


@dataclass
class DefectDojoSettings:
    """Settings of the DefectDojo tracker (trackers.defectdojo)."""

    product_type: str = "CodeAnalytics"
    engagement: str = "CodeAnalytics"
    test_title: str = "CodeAnalytics"
    min_severity: str = "info"
    tools: list[str] = field(default_factory=list)
    max_new_findings_per_run: int = 0  # 0 = unlimited
    close_fixed: bool = True
    reopen: bool = True


@dataclass
class TrackerConfig:
    """Global ticket tracker configuration (section "trackers")."""

    default: list[str] = field(default_factory=lambda: ["faraday"])
    github: GitHubIssuesSettings = field(default_factory=GitHubIssuesSettings)
    defectdojo: DefectDojoSettings = field(default_factory=DefectDojoSettings)


@dataclass
class QualityGateConfig:
    """Quality gate configuration."""

    name: str
    critical_max: int = 0
    high_max: int = 5
    medium_max: int = 20
    low_max: int = 100


@dataclass
class ScheduleConfig:
    """Scheduler configuration."""

    default_cron: str = "0 2 * * *"
    custom_schedules: dict[str, str] = field(default_factory=dict)


@dataclass
class NotificationConfig:
    """
    Webhook notifications (Teams/Slack, see utils.helpers.send_notification).
    The webhook itself comes from NOTIFY_WEBHOOK_TYPE / *_WEBHOOK_URL.
    """

    on_failure: bool = False  # scan or ticket sync failed
    on_gate_failure: bool = False  # quality gate failed
    on_critical: bool = False  # new critical findings
    on_success: bool = False


class ConfigManager:
    """Manages the central configuration."""

    def __init__(self, config_path: Path | None = None):
        """
        Initializes the config manager.

        Args:
            config_path: Path to the configuration file (optional)
        """
        self.config_path = config_path or DEFAULT_CONFIG_FILE
        self._raw_config: dict[str, Any] = {}
        self._repositories: dict[str, RepositoryConfig] = {}
        self._global: GlobalConfig = GlobalConfig()
        self._quality_gates: dict[str, QualityGateConfig] = {}
        self._schedule: ScheduleConfig = ScheduleConfig()
        self._notifications: NotificationConfig = NotificationConfig()
        self._trackers: TrackerConfig = TrackerConfig()

        self.reload()

    def reload(self) -> None:
        """Reloads the configuration."""
        raw = {}
        if not self.config_path.exists():
            logger.warning("Configuration file not found: %s", self.config_path)
        else:
            logger.info("Loading configuration from %s", self.config_path)
            with open(self.config_path, "r", encoding="utf-8") as f:
                raw = yaml.safe_load(f) or {}
        if not isinstance(raw, dict):
            raise TypeError("Repository configuration must be a mapping")
        self._raw_config = raw
        self._repositories = {}
        self._quality_gates = {}

        self._parse_global()
        self._parse_repositories()
        self._parse_quality_gates()
        self._parse_schedule()
        self._parse_notifications()
        self._parse_trackers()

        logger.info("Configuration loaded: %d repositories", len(self._repositories))

    def _parse_global(self) -> None:
        """Parses global settings."""
        global_config = self._raw_config.get("global", {})
        self._global = GlobalConfig(
            default_branch=global_config.get("default_branch", "main"),
            scan_interval_minutes=global_config.get("scan_interval_minutes", 60),
            max_parallel_scans=global_config.get("max_parallel_scans", 3),
            clone_timeout_seconds=global_config.get("clone_timeout_seconds", 300),
            scan_timeout_seconds=global_config.get("scan_timeout_seconds", 1800),
            scanners=list(global_config.get("scanners") or SCANNERS),
            default_provider=global_config.get("default_provider") or "generic",
        )

    def _parse_repositories(self) -> None:
        """Parses repository configurations."""
        repos_config = self._raw_config.get("repositories", {})

        for key, repo_data in repos_config.items():
            name = repo_data.get("name", key)
            if not isinstance(name, str) or not valid_project_name(name):
                raise ValueError(
                    f"Invalid repository name for {key!r}: {name!r}; use 1-64 "
                    "letters, digits, dots, underscores or hyphens, starting "
                    "with a letter or digit"
                )
            if any(
                r.name.casefold() == name.casefold()
                for r in self._repositories.values()
            ):
                raise ValueError(f"Duplicate repository directory name: {name!r}")
            # Parse deployments
            deployments = []
            for deploy_data in repo_data.get("deployments", []):
                deployments.append(
                    DeploymentConfig(
                        name=deploy_data.get("name", ""),
                        url=deploy_data.get("url", ""),
                        enabled=deploy_data.get("enabled", True),
                        zap_scan_type=deploy_data.get("zap_scan_type", "baseline"),
                        openapi_spec=deploy_data.get("openapi_spec"),
                        authentication=deploy_data.get("authentication", {}),
                    )
                )

            self._repositories[key] = RepositoryConfig(
                key=key,
                name=name,
                # azure_devops_url: older configurations
                url=repo_data.get("url") or repo_data.get("azure_devops_url", ""),
                branch=repo_data.get("branch", self._global.default_branch),
                enabled=repo_data.get("enabled", True),
                faraday_workspace=repo_data.get("faraday_workspace", ""),
                scan_types=repo_data.get("scan_types", []),
                deployments=deployments,
                quality_gate=repo_data.get("quality_gate", "default"),
                schedule=repo_data.get("schedule"),
                provider=repo_data.get("provider") or "",
                token_env=repo_data.get("token_env") or "",
                trackers=list(repo_data.get("trackers") or []),
                github_repository=repo_data.get("github_repository") or "",
                defectdojo_product=repo_data.get("defectdojo_product") or "",
                build_profile=_parse_repo_build_profile(key, repo_data),
            )

    def _parse_quality_gates(self) -> None:
        """Parses quality gate configurations."""
        qg_config = self._raw_config.get("quality_gates", {})

        for name, qg_data in qg_config.items():
            self._quality_gates[name] = QualityGateConfig(
                name=name,
                critical_max=qg_data.get("critical_max", 0),
                high_max=qg_data.get("high_max", 5),
                medium_max=qg_data.get("medium_max", 20),
                low_max=qg_data.get("low_max", 100),
            )

    def _parse_schedule(self) -> None:
        """Parses the schedule configuration."""
        schedule_config = self._raw_config.get("schedule", {}) or {}
        self._schedule = ScheduleConfig(
            default_cron=schedule_config.get("default") or "0 2 * * *",
            custom_schedules=schedule_config.get("custom_schedules") or {},
        )

    def _parse_notifications(self) -> None:
        """Parses the notification configuration."""
        notif_config = self._raw_config.get("notifications", {}) or {}

        def enabled(name: str) -> bool:
            value = notif_config.get(name, False)
            # Older format: on_failure: {email: true}
            return any(value.values()) if isinstance(value, dict) else bool(value)

        self._notifications = NotificationConfig(
            on_failure=enabled("on_failure"),
            on_gate_failure=enabled("on_gate_failure"),
            on_critical=enabled("on_critical"),
            on_success=enabled("on_success"),
        )

    def _parse_trackers(self) -> None:
        """Parses the ticket tracker configuration."""
        raw = self._raw_config.get("trackers", {}) or {}

        def settings(cls, data: dict):
            known = set(cls.__dataclass_fields__)  # pylint: disable=no-member
            unknown = set(data or {}) - known
            if unknown:
                logger.warning("Unknown tracker settings ignored: %s", sorted(unknown))
            return cls(**{k: v for k, v in (data or {}).items() if k in known})

        self._trackers = TrackerConfig(
            default=list(
                raw.get("default") if raw.get("default") is not None else ["faraday"]
            ),
            github=settings(GitHubIssuesSettings, raw.get("github")),
            defectdojo=settings(DefectDojoSettings, raw.get("defectdojo")),
        )

    @property
    def global_config(self) -> GlobalConfig:
        """Returns the global configuration."""
        return self._global

    @property
    def repositories(self) -> dict[str, RepositoryConfig]:
        """Returns all repository configurations."""
        return self._repositories

    @property
    def enabled_repositories(self) -> list[RepositoryConfig]:
        """Returns only enabled repositories."""
        return [r for r in self._repositories.values() if r.enabled]

    @property
    def schedule(self) -> ScheduleConfig:
        """Returns the schedule configuration."""
        return self._schedule

    @property
    def notifications(self) -> NotificationConfig:
        """Returns the notification configuration."""
        return self._notifications

    @property
    def quality_gates(self) -> dict[str, QualityGateConfig]:
        """Returns the configured quality gates by name."""
        return self._quality_gates

    @property
    def trackers(self) -> TrackerConfig:
        """Returns the ticket tracker configuration."""
        return self._trackers

    def trackers_for(self, repo_config: RepositoryConfig) -> list[str]:
        """Ticket trackers of a repository (repo setting or global default)."""
        names = repo_config.trackers or self._trackers.default
        return [n for n in dict.fromkeys(names) if n in TRACKERS]

    def scanners_for(self, repo_config: RepositoryConfig) -> list[str]:
        """scan_types of a repository limited to the installed scanners."""
        wanted = repo_config.scan_types or list(SCANNERS)
        return [s for s in wanted if s in self._global.scanners]

    def get_repository(self, key: str) -> RepositoryConfig | None:
        """
        Returns the repository configuration for a key.

        Args:
            key: Repository key

        Returns:
            Repository configuration or None
        """
        return self._repositories.get(key)

    def get_quality_gate(self, name: str) -> QualityGateConfig:
        """
        Returns the quality gate configuration.

        Args:
            name: Name of the quality gate

        Returns:
            Quality gate configuration (default if not found)
        """
        return self._quality_gates.get(
            name,
            self._quality_gates.get("default", QualityGateConfig(name="default")),
        )

    def get_schedule_for_repo(self, repo_key: str) -> str:
        """
        Returns the cron schedule for a repository.

        Precedence: schedule field on the repository > schedule.custom_schedules >
        schedule.default.

        Args:
            repo_key: Repository key

        Returns:
            Cron expression
        """
        repo_config = self._repositories.get(repo_key)
        if repo_config and repo_config.schedule:
            return repo_config.schedule

        return self._schedule.custom_schedules.get(
            repo_key, self._schedule.default_cron
        )


# Global config instance (singleton pattern)
_config_instance: ConfigManager | None = None


def get_config(reload: bool = False) -> ConfigManager:
    """
    Returns the global config instance.

    Args:
        reload: Reload the configuration

    Returns:
        ConfigManager instance
    """
    # Intentional singleton cache for the configuration
    global _config_instance  # pylint: disable=global-statement

    if _config_instance is None or reload:
        _config_instance = ConfigManager()

    return _config_instance


if __name__ == "__main__":
    # Configuration test
    config = get_config()

    print("=== Global configuration ===")
    print(f"  Default Branch: {config.global_config.default_branch}")
    print(f"  Max Parallel Scans: {config.global_config.max_parallel_scans}")

    print("\n=== Repositories ===")
    for repo in config.enabled_repositories:
        print(f"  {repo.name}:")
        print(f"    URL: {repo.url}")
        print(f"    Branch: {repo.branch}")
        print(f"    Scan Types: {', '.join(repo.scan_types)}")
        print(f"    Deployments: {len(repo.deployments)}")

    print("\n=== Schedule ===")
    print(f"  Default: {config.schedule.default_cron}")
