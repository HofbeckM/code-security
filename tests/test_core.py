"""Tests for findings parsing, git providers, quality gate and configuration."""

import json
import tomllib
from pathlib import Path

import pytest
import yaml

import scripts
from scripts import git_providers, quality_gate
from scripts.config_manager import ConfigManager, QualityGateConfig, RepositoryConfig
from scripts.findings import parse_gitleaks_findings, parse_zap_findings
from scripts.mcp_server import config_store
from scripts.trackers import sync_repository

ROOT = Path(__file__).parent.parent


def test_version_matches_pyproject():
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert data["project"]["version"] == scripts.__version__


# ==========================================================================
# Findings
# ==========================================================================


def test_gitleaks_secret_never_reaches_the_ticket(tmp_path):
    report = tmp_path / "gitleaks.json"
    report.write_text(
        json.dumps(
            [
                {
                    "RuleID": "generic-api-key",
                    "File": "app/settings.py",
                    "StartLine": 3,
                    "Match": 'API_KEY = "s3cr3t-value-123"',
                    "Secret": "s3cr3t-value-123",
                    "Fingerprint": "app/settings.py:generic-api-key:3",
                },
                {"RuleID": "jwt", "File": "a.txt", "StartLine": 1, "Match": "eyJabc"},
            ]
        ),
        encoding="utf-8",
    )

    findings = parse_gitleaks_findings(report)

    text = json.dumps(findings)
    assert "s3cr3t" not in text and "eyJabc" not in text
    assert 'API_KEY = "<redacted>"' in findings[0]["desc"]


def test_zap_alerts_are_grouped_per_rule_and_target(tmp_path):
    alert = {"pluginId": "10038", "alert": "CSP header not set", "riskcode": "2"}
    report = tmp_path / "zap.json"
    report.write_text(
        json.dumps(
            {
                "targets": [
                    {
                        "target": "https://app.example.com",
                        "alerts": [
                            alert | {"url": "https://app.example.com/a"},
                            alert | {"url": "https://app.example.com/b"},
                            {"pluginId": "10020", "alert": "X-Frame", "riskcode": "1"},
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    findings = sorted(parse_zap_findings(report), key=lambda f: f["external_id"])

    assert [f["external_id"] for f in findings] == ["ZAP-10020", "ZAP-10038"]
    assert findings[1]["severity"] == "med" and findings[1]["_tool"] == "zap"
    assert "/a" in findings[1]["desc"] and "/b" in findings[1]["desc"]


# ==========================================================================
# Git providers
# ==========================================================================


@pytest.mark.parametrize(
    ("url", "provider", "clone"),
    [
        (
            "https://github.com/acme/app",
            "github",
            "https://github.com/acme/app.git",
        ),
        ("https://gitlab.com/acme/app", "gitlab", "https://gitlab.com/acme/app.git"),
        (
            "https://dev.azure.com/org/Project",
            "azure_devops",
            "https://dev.azure.com/org/Project/_git/Project",
        ),
        (
            "https://tfs.example.com/Coll/Proj/_git/repo",
            "azure_devops",
            "https://tfs.example.com/Coll/Proj/_git/repo",
        ),
        (
            "https://git.example.com/a/b.git",
            "generic",
            "https://git.example.com/a/b.git",
        ),
        ("git@github.com:acme/app.git", "github", "git@github.com:acme/app.git"),
    ],
)
def test_provider_detection_and_clone_url(url, provider, clone):
    assert git_providers.detect_provider(url) == provider
    assert git_providers.clone_url(url, provider) == clone


def test_token_auth_is_sent_as_header_per_provider(monkeypatch):
    monkeypatch.setenv("MY_TOKEN", "abc")
    repo = RepositoryConfig(
        key="a", name="a", url="https://github.com/acme/app", token_env="MY_TOKEN"
    )

    url, args = git_providers.repo_auth_args(repo)

    assert url == "https://github.com/acme/app.git"
    header = args[-1]
    assert header.startswith("http.extraHeader=Authorization: Basic ")
    assert "abc" not in header and "abc" not in url  # base64, never in the URL
    assert git_providers.auth_args("github", "") == ["-c", "credential.helper="]
    assert git_providers.github_slug("git@github.com:acme/app.git") == "acme/app"


@pytest.mark.parametrize(
    "url", ["https://user:pw@github.com/a/b", "ftp://x/y", "https://github.com"]
)
def test_invalid_repository_urls(url):
    with pytest.raises(ValueError):
        git_providers.validate_url(url)


# ==========================================================================
# Quality gate and configuration
# ==========================================================================


def test_quality_gate():
    gate = QualityGateConfig(name="strict", critical_max=0, high_max=1)
    result = quality_gate.evaluate(gate, {"critical": 0, "high": 2, "low": 3})
    assert not result["passed"]
    assert result["violations"] == {"high": {"open": 2, "max": 1}}
    assert quality_gate.summary(result) == "Quality gate strict FAILED: high 2 > 1"


@pytest.mark.parametrize(
    "defaults, expected", [("default: []", []), ("{}", ["faraday"])]
)
def test_empty_tracker_default_disables_sync(tmp_path, defaults, expected):
    path = tmp_path / "repositories.yaml"
    path.write_text(
        f"trackers: {{{defaults}}}\n" if defaults != "{}" else "trackers: {}\n"
    )
    config = ConfigManager(path)
    assert config.trackers_for(RepositoryConfig(key="self", name="self")) == expected


@pytest.mark.parametrize(
    "name",
    ["../outside", "/tmp/outside", "a/b", "a\\b", "bad;command", "safe\n", "", 42],
)
def test_central_config_rejects_unsafe_repository_directories(tmp_path, name):
    path = tmp_path / "repositories.yaml"
    path.write_text(yaml.safe_dump({"repositories": {"demo": {"name": name}}}))
    with pytest.raises(ValueError, match="Invalid repository name"):
        ConfigManager(path)


def test_central_config_rejects_shared_repository_directories(tmp_path):
    path = tmp_path / "repositories.yaml"
    path.write_text("repositories:\n  first: {name: Demo}\n  second: {name: demo}\n")
    with pytest.raises(ValueError, match="Duplicate repository directory"):
        ConfigManager(path)


def test_reload_removes_deleted_repositories_and_gates(tmp_path):
    path = tmp_path / "repositories.yaml"
    path.write_text("repositories: {demo: {}}\nquality_gates: {old: {high_max: 9}}\n")
    config = ConfigManager(path)
    path.write_text("repositories: {}\nquality_gates: {}\n")
    config.reload()
    assert not config.repositories
    assert "old" not in config.quality_gates
    path.unlink()
    config.reload()
    assert not config.repositories


CONFIG = """\
global:
  scanners: [trivy, gitleaks]
trackers:
  default: [faraday]
  github:
    min_severity: critical
    unknown_option: 1
notifications:
  on_failure: {email: true}
  on_gate_failure: true
repositories:
  legacy:
    name: legacy
    azure_devops_url: "https://tfs.example.com/Coll/Proj"
  gh:
    name: gh
    url: "https://github.com/acme/app"
    scan_types: [trivy, sonarqube, gitleaks]
    trackers: [github, faraday, unknown]
"""


def test_config_trackers_scanners_and_legacy_fields(tmp_path):
    path = tmp_path / "repositories.yaml"
    path.write_text(CONFIG, encoding="utf-8")

    config = ConfigManager(path)
    legacy, gh = config.get_repository("legacy"), config.get_repository("gh")

    assert legacy.url == "https://tfs.example.com/Coll/Proj"
    assert config.trackers_for(legacy) == ["faraday"]
    assert config.trackers_for(gh) == ["github", "faraday"]
    assert config.scanners_for(gh) == ["trivy", "gitleaks"]  # sonarqube not installed
    assert config.scanners_for(legacy) == ["trivy", "gitleaks"]
    assert config.trackers.github.min_severity == "critical"
    assert config.notifications.on_failure and config.notifications.on_gate_failure
    assert not config.notifications.on_success


def test_config_store_writes_tracker_lists(tmp_path, monkeypatch):
    path = tmp_path / "repositories.yaml"
    path.write_text(CONFIG, encoding="utf-8")
    monkeypatch.setenv("REPOSITORIES_CONFIG", str(path))
    monkeypatch.setattr(config_store, "PROJECT_ROOT", tmp_path)

    config_store.add_entry(
        "new",
        {"name": "new", "url": "https://gitlab.com/a/b", "trackers": ["defectdojo"]},
    )
    config_store.update_fields("gh", {"trackers": ["github"], "provider": "github"})

    config = ConfigManager(path)
    assert config.get_repository("new").trackers == ["defectdojo"]
    assert config.get_repository("gh").trackers == ["github"]
    assert "    trackers:\n      - github\n" in path.read_text(encoding="utf-8")


class StubTracker:
    def __init__(self, name, fail=False, accepted=()):
        self.name, self.fail = name, fail
        self.cache_key = f"{name}:x"
        self.location = name
        self.accepted_keys = set(accepted)

    def sync(self, findings, _complete):
        if self.fail:
            raise RuntimeError("tracker down")
        return {"created": len(findings), "errors": 0}


def test_sync_repository_isolates_tracker_errors(tmp_path, monkeypatch):
    report_dir = tmp_path / "gitleaks"
    report_dir.mkdir()
    (report_dir / "gitleaks-20260101-000000.json").write_text(
        json.dumps(
            [
                {"RuleID": "jwt", "File": f"f{i}.txt", "StartLine": i, "Match": "x"}
                for i in range(3)
            ]
        ),
        encoding="utf-8",
    )
    config_path = tmp_path / "repositories.yaml"
    config_path.write_text(CONFIG, encoding="utf-8")
    config = ConfigManager(config_path)
    repo = config.get_repository("gh")
    keys = []

    def fake_make(name, _repo, _config):
        if name == "github":
            return StubTracker(name, accepted=keys[:1])
        return StubTracker(name, fail=True)

    monkeypatch.setattr("scripts.trackers.make_tracker", fake_make)
    from scripts.findings import parse_reports  # pylint: disable=C0415

    keys += [f["_dedup_key"] for f in parse_reports(tmp_path)[0]]

    result = sync_repository(repo, config, tmp_path)

    assert not result["ok"]
    assert result["trackers"]["github"]["created"] == 3
    assert "tracker down" in result["trackers"]["faraday"]["error"]
    # One accepted risk in the primary tracker is not counted by the gate
    assert result["severity_counts"] == {"high": 2}
