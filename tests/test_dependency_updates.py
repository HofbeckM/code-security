"""Tests for scripts/dependency_updates.py (generated update tool configuration)."""

import json
import logging
import re
import shutil
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft7Validator

from scripts import dependency_updates as du

ROOT = Path(__file__).resolve().parent.parent
DOCKERFILE = ROOT / "agent" / "Dockerfile"
DEPENDABOT_SCHEMA = ROOT / "tests" / "schemas" / "dependabot-2.0.json"
# Areas owned by Dependabot; each has exactly one updater.
UPSTREAM_DEPENDABOT = [
    ("uv", ["/"]),
    ("pip", ["/deployment/airflow"]),
    ("npm", ["/deployment/pipeline/node"]),
    ("docker", ["/deployment/*", "/scanners/*", "/agent"]),
    ("github-actions", ["/"]),
    ("docker-compose", ["/", "/tests/e2e"]),
]


@pytest.fixture(name="repo")
def fixture_repo(tmp_path) -> Path:
    """A scratch repository root with the control file and the agent Dockerfile."""
    (tmp_path / "config").mkdir()
    (tmp_path / "agent").mkdir()
    shutil.copy(ROOT / du.CONFIG_PATH, tmp_path / du.CONFIG_PATH)
    shutil.copy(DOCKERFILE, tmp_path / "agent" / "Dockerfile")
    shutil.copy(ROOT / du.LOCK_PATH, tmp_path / du.LOCK_PATH)
    return tmp_path


def _set_tool(repo: Path, tool: str, **extra) -> None:
    path = repo / du.CONFIG_PATH
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["tool"] = tool
    data.update(extra)
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")


def _generate(repo: Path, tool: str, **extra) -> tuple[dict | None, dict | None]:
    _set_tool(repo, tool, **extra)
    assert du.main(["--root", str(repo)]) == 0
    renovate = repo / du.RENOVATE_PATH
    dependabot = repo / du.DEPENDABOT_PATH
    return (
        json.loads(renovate.read_text()) if renovate.exists() else None,
        yaml.safe_load(dependabot.read_text()) if dependabot.exists() else None,
    )


def _ecosystems(dependabot: dict) -> list[tuple[str, list[str]]]:
    return [
        (
            item["package-ecosystem"],
            item.get("directories") or [item["directory"]],
        )
        for item in dependabot["updates"]
    ]


def _validate_dependabot(dependabot: dict) -> None:
    schema = json.loads(DEPENDABOT_SCHEMA.read_text(encoding="utf-8"))
    errors = list(Draft7Validator(schema).iter_errors(dependabot))
    assert not errors, [e.message for e in errors]


def test_default_tool_is_both():
    config = du.load_config(ROOT / du.CONFIG_PATH)
    assert config["tool"] == "both"


def test_committed_files_are_in_sync():
    assert du.main(["--root", str(ROOT), "--check"]) == 0


def test_both_generates_two_files(repo):
    renovate, dependabot = _generate(repo, "both")
    assert renovate is not None and dependabot is not None
    assert _ecosystems(dependabot) == UPSTREAM_DEPENDABOT
    assert {u["schedule"]["interval"] for u in dependabot["updates"]} == {"weekly"}
    _validate_dependabot(dependabot)
    assert du.HEADER in (repo / du.DEPENDABOT_PATH).read_text().splitlines()[0]
    assert du.HEADER in renovate["description"][0]


def test_both_has_no_overlap(repo):
    renovate, dependabot = _generate(repo, "both")
    assert "pep621" not in renovate["enabledManagers"]
    # Renovate shares the dockerfile and github-actions managers only for files
    # Dependabot does not own.
    ceded = {
        r["matchManagers"][0]: r["matchFileNames"]
        for r in renovate["packageRules"]
        if r.get("enabled") is False
    }
    assert set(ceded) == {"github-actions"}
    docker_dirs = next(d for e, d in _ecosystems(dependabot) if e == "docker")
    assert "dockerfile" not in renovate["enabledManagers"]
    assert "/agent" in docker_dirs
    assert ceded["github-actions"] == [".github/workflows/**", ".github/actions/**"]
    # Compose images move to Dependabot; binary downloads remain with Renovate.
    assert "docker-compose" not in renovate["enabledManagers"]
    assert ("docker-compose", ["/", "/tests/e2e"]) in _ecosystems(dependabot)


def test_renovate_mode_owns_everything(repo):
    renovate, dependabot = _generate(repo, "renovate")
    assert dependabot is None
    assert not (repo / du.DEPENDABOT_PATH).exists()
    assert {"pep621", "github-actions", "docker-compose", "dockerfile"} <= set(
        renovate["enabledManagers"]
    )
    assert not [r for r in renovate["packageRules"] if r.get("enabled") is False]


def test_dependabot_mode_reports_unmanaged_areas(repo, caplog):
    with caplog.at_level(logging.WARNING):
        renovate, dependabot = _generate(repo, "dependabot")
    assert renovate is None
    assert not (repo / du.RENOVATE_PATH).exists()
    assert _ecosystems(dependabot) == UPSTREAM_DEPENDABOT
    _validate_dependabot(dependabot)
    text = caplog.text
    for area in ("embedded-image-pins", "agent-tool-versions"):
        assert f"not updated automatically: {area}" in text
    assert "TRIVY_VERSION" in text and "JDK_VERSION" in text
    assert "python-uv" not in text


def test_none_removes_both_files(repo):
    _generate(repo, "both")
    renovate, dependabot = _generate(repo, "none")
    assert renovate is None and dependabot is None
    assert not (repo / du.RENOVATE_PATH).exists()
    assert not (repo / du.DEPENDABOT_PATH).exists()


def test_generation_is_deterministic(repo):
    _generate(repo, "both")
    first = (repo / du.RENOVATE_PATH).read_bytes()
    assert du.main(["--root", str(repo)]) == 0
    assert (repo / du.RENOVATE_PATH).read_bytes() == first


def test_check_detects_drift(repo, caplog):
    _generate(repo, "both")
    assert du.main(["--root", str(repo), "--check"]) == 0
    dependabot = repo / du.DEPENDABOT_PATH
    dependabot.write_text(dependabot.read_text() + "# hand edit\n", encoding="utf-8")
    with caplog.at_level(logging.ERROR):
        assert du.main(["--root", str(repo), "--check"]) == 1
    assert "dependabot.yml: differs" in caplog.text


def test_check_detects_missing_and_surplus_files(repo):
    _generate(repo, "both")
    (repo / du.RENOVATE_PATH).unlink()
    assert du.main(["--root", str(repo), "--check"]) == 1
    _generate(repo, "both")
    _set_tool(repo, "renovate")  # dependabot.yml is now surplus
    assert du.main(["--root", str(repo), "--check"]) == 1


def test_check_detects_changed_control_file(repo):
    _generate(repo, "both")
    _set_tool(repo, "both", schedule="monthly")
    assert du.main(["--root", str(repo), "--check"]) == 1


def test_groups_and_limit_reach_both_tools(repo):
    groups = [
        {
            "name": "actions-minor",
            "area": "github-actions",
            "update_types": ["minor", "patch"],
        }
    ]
    renovate, dependabot = _generate(
        repo, "both", groups=groups, open_pull_requests_limit=3, schedule="daily"
    )
    assert next(
        u for u in dependabot["updates"] if u["package-ecosystem"] == "github-actions"
    )["groups"] == {"actions-minor": {"update-types": ["minor", "patch"]}}
    assert {u["open-pull-requests-limit"] for u in dependabot["updates"]} == {3}
    _validate_dependabot(dependabot)
    assert renovate["prConcurrentLimit"] == 3
    assert "schedule:daily" in renovate["extends"]
    renovate, _ = _generate(repo, "renovate", groups=groups)
    group_rule = [r for r in renovate["packageRules"] if "groupName" in r]
    assert group_rule[0]["matchManagers"] == ["github-actions"]


@pytest.mark.parametrize(
    "change",
    [
        {"tool": "everything"},
        {"schedule": "hourly"},
        {"open_pull_requests_limit": 0},
        {"groups": [{"name": "g", "area": "nope", "update_types": ["minor"]}]},
    ],
)
def test_invalid_control_file_is_rejected(repo, change):
    _set_tool(repo, "both")
    _set_tool(repo, change.pop("tool", "both"), **change)
    assert du.main(["--root", str(repo)]) == 2
    assert not (repo / du.RENOVATE_PATH).exists()


def _version_args(text: str) -> list[str]:
    return [a for a in du.ARG_RE.findall(text) if a.endswith("_VERSION")]


def _python_regex(pattern: str) -> re.Pattern:
    return re.compile(pattern.replace("(?<", "(?P<"))


def test_every_version_arg_has_exactly_one_regex_manager(repo):
    renovate, _ = _generate(repo, "renovate")
    text = DOCKERFILE.read_text(encoding="utf-8")
    versions = _version_args(text)
    assert len(versions) >= 9
    for arg in versions:
        hits = [
            m
            for m in renovate["customManagers"]
            if any(_python_regex(s).search(text) for s in m["matchStrings"])
            and f"ARG {arg}=" in m["matchStrings"][0]
        ]
        assert len(hits) == 1, arg
        manager = hits[0]
        current = _python_regex(manager["matchStrings"][0]).search(text)["currentValue"]
        assert current == re.search(rf"^ARG {arg}=(\S+)", text, re.MULTILINE).group(1)
        assert manager["managerFilePatterns"] == ["/^agent/Dockerfile$/"]


def test_every_checksum_arg_belongs_to_one_version(repo):
    config = du.load_config(repo / du.CONFIG_PATH)
    tools = [t for a in config["areas"] for t in a["renovate"].get("tools", [])]
    text = DOCKERFILE.read_text(encoding="utf-8")
    checksums = [
        a for a in du.ARG_RE.findall(text) if a.endswith(("_SHA256", "_SHA512"))
    ]
    assert checksums
    for arg in checksums:
        owners = [t["arg"] for t in tools if t["checksum"] == arg]
        assert len(owners) == 1 and owners[0] in _version_args(text), arg


def test_checksum_is_never_rewritten_by_a_manager(repo):
    renovate, _ = _generate(repo, "renovate")
    for manager in renovate["customManagers"]:
        assert not re.search(r"SHA(256|512)", manager["matchStrings"][0])
        assert not re.search(
            r"SHA(256|512)", manager.get("autoReplaceStringTemplate", "")
        )
    note = [r for r in renovate["packageRules"] if r.get("labels")]
    assert note[0]["automerge"] is False and "checksum" in note[0]["prBodyNotes"][0]


def test_jdk_version_and_release_are_rewritten_together(repo):
    renovate, _ = _generate(repo, "renovate")
    manager = next(
        m for m in renovate["customManagers"] if "JDK_VERSION" in m["matchStrings"][0]
    )
    text = DOCKERFILE.read_text(encoding="utf-8")
    assert _python_regex(manager["matchStrings"][0]).search(
        text
    ), "ARGs must stay adjacent"
    template = manager["autoReplaceStringTemplate"]
    # Emulate the two Handlebars `replace` helpers for a new tag "21.0.14+1".
    new_value = "21.0.14+1"
    rendered = re.sub(
        r"\{\{\{replace '\[\+\]' '([^']*)' newValue\}\}\}",
        lambda m: re.sub(r"[+]", m.group(1), new_value),
        template,
    )
    assert rendered == "ARG JDK_VERSION=21.0.14_1\nARG JDK_RELEASE=jdk-21.0.14%2B1"


def test_version_arg_without_manager_fails_the_check(repo, caplog):
    path = repo / "agent" / "Dockerfile"
    path.write_text(path.read_text() + "ARG NEWTOOL_VERSION=1.0.0\n", encoding="utf-8")
    _set_tool(repo, "both")
    with caplog.at_level(logging.ERROR):
        assert du.main(["--root", str(repo), "--check"]) == 1
        assert du.main(["--root", str(repo)]) == 1
    assert "NEWTOOL_VERSION: 0 regex managers" in caplog.text


def test_checksum_without_version_fails_the_check(repo, caplog):
    path = repo / "agent" / "Dockerfile"
    path.write_text(path.read_text() + "ARG ORPHAN_SHA256=abc\n", encoding="utf-8")
    _set_tool(repo, "both")
    with caplog.at_level(logging.ERROR):
        assert du.main(["--root", str(repo), "--check"]) == 1
    assert "ORPHAN_SHA256: checksum without a version manager" in caplog.text


def test_control_file_has_no_secrets_or_platform_settings():
    text = (ROOT / du.CONFIG_PATH).read_text(encoding="utf-8").lower()
    for word in ("token", "endpoint", "platform:"):
        assert not re.search(rf"^[^#]*{word}", text, re.MULTILINE), word


# --------------------------------------------------------------------------
# Image and action pins embedded in code and templates
# --------------------------------------------------------------------------

DIGEST_PIN = re.compile(r"@sha256:[0-9a-f]{64}")
# Files a built-in Renovate manager (or Dependabot) already reads.
MANAGED_FILE = re.compile(
    r"(^|/)(Dockerfile|docker-compose[^/]*\.ya?ml|uv\.lock|requirements\.lock|"
    r"renovate\.json)$|^docs/|^tests/golden/|^\.github/|^config/versions\.yaml$"
)


def _pins(config: dict) -> list[dict]:
    return [pin for area in config["areas"] for pin in area["renovate"].get("pins", [])]


def _python_regex(pattern: str) -> re.Pattern:
    return re.compile(re.sub(r"\(\?<(?![=!])", "(?P<", pattern))


def _files_with_digest_pins() -> list[str]:
    found = []
    for path in sorted(ROOT.rglob("*")):
        rel = path.relative_to(ROOT).as_posix()
        if (
            not path.is_file()
            or path.suffix not in (".py", ".sh", ".yml", ".yaml")
            or rel.startswith((".venv/", ".git/", "node_modules/"))
            or MANAGED_FILE.search(rel)
        ):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if re.search(r"@sha256:\s*\"?\s*\"?[0-9a-f]{64}", text):
            found.append(rel)
    return found


def test_every_embedded_image_pin_is_covered_by_a_pin_entry():
    config = du.load_config(ROOT / du.CONFIG_PATH)
    covered = {pin["file"] for pin in _pins(config)}
    # the workflow templates carry action pins instead (manager github-actions)
    template_actions = {
        rel for rel in _files_with_digest_pins() if rel.startswith("templates/github/")
    }
    pinned = set(_files_with_digest_pins()) - template_actions
    # files that only talk about the pin format (a regex, not a pin) hold no digest
    assert pinned == covered, pinned ^ covered


def test_every_pin_pattern_finds_its_pin_with_name_tag_and_digest():
    config = du.load_config(ROOT / du.CONFIG_PATH)
    for pin in _pins(config):
        text = (ROOT / pin["file"]).read_text(encoding="utf-8")
        matches = list(_python_regex(pin["pattern"]).finditer(text))
        assert len(matches) == 1, pin["file"]
        groups = matches[0].groupdict()
        assert re.fullmatch(r"[\w./-]+", groups["depName"]), pin["file"]
        assert re.fullmatch(r"sha256:[0-9a-f]{64}", groups["currentDigest"])
        assert DIGEST_PIN.search(text)


def test_pins_are_updated_by_one_tool_only(repo):
    renovate, _ = _generate(repo, "both")
    pinned = {p["file"] for p in _pins(du.load_config(repo / du.CONFIG_PATH))}
    managers = renovate["customManagers"]
    for file in pinned:
        patterns = [
            m for m in managers if m["managerFilePatterns"] == [du.glob_pattern(file)]
        ]
        assert len(patterns) == 1, file
    # Dependabot only reads Dockerfiles below deployment/ and scanners/, the
    # workflows and the Python project: none of the pinned files
    assert not [
        f for f in pinned if f.endswith("Dockerfile") or f.startswith(".github")
    ]


def test_workflow_templates_are_read_by_renovate_and_ceded_files_are_not(repo):
    for tool in ("both", "renovate"):
        renovate, _ = _generate(repo, tool)
        assert "github-actions" in renovate["enabledManagers"]
        assert renovate["github-actions"]["managerFilePatterns"] == [
            "/^templates/github/[^/]*\\.yml$/"
        ]


def test_dependabot_mode_reports_the_unreachable_pins(repo, caplog):
    with caplog.at_level(logging.WARNING):
        _generate(repo, "dependabot")
    assert "not updated automatically: embedded-image-pins" in caplog.text
    assert "not updated automatically: template-actions" in caplog.text


def test_a_pin_without_digest_group_is_rejected(repo):
    path = repo / du.CONFIG_PATH
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    pins = next(a for a in data["areas"] if a["id"] == "embedded-image-pins")
    pins["renovate"]["pins"][0]["pattern"] = '"(?<depName>[a-z/]+):x"'
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    assert du.main(["--root", str(repo)]) == 2


# --------------------------------------------------------------------------
# agent/versions.lock: a new version needs its own checksum
# --------------------------------------------------------------------------


def _edit_dockerfile(repo: Path, arg: str, value: str) -> None:
    path = repo / "agent" / "Dockerfile"
    text = path.read_text(encoding="utf-8")
    edited = re.sub(rf"^ARG {arg}=\S+$", f"ARG {arg}={value}", text, flags=re.MULTILINE)
    assert edited != text, arg
    path.write_text(edited, encoding="utf-8")


def test_the_committed_lock_backs_the_dockerfile():
    config = du.load_config(ROOT / du.CONFIG_PATH)
    assert not du.check_version_lock(config, ROOT)


def test_a_renovate_style_version_bump_without_checksum_is_red(repo, caplog):
    _edit_dockerfile(repo, "TRIVY_VERSION", "9.9.9")
    _set_tool(repo, "both")
    with caplog.at_level(logging.ERROR):
        assert du.main(["--root", str(repo), "--check"]) == 1
    assert "TRIVY_VERSION=9.9.9: version changed without a new checksum" in caplog.text


def test_a_bump_with_a_new_checksum_still_needs_the_lock_entry(repo):
    _edit_dockerfile(repo, "TRIVY_VERSION", "9.9.9")
    _edit_dockerfile(repo, "TRIVY_SHA256", "ab" * 32)
    _set_tool(repo, "both")
    assert du.main(["--root", str(repo), "--check"]) == 1
    assert du.main(["--root", str(repo), "--update-lock"]) == 0
    assert du.main(["--root", str(repo), "--check"]) == 0
    lock = (repo / du.LOCK_PATH).read_text(encoding="utf-8")
    assert f"TRIVY_VERSION 9.9.9 {'ab' * 32}" in lock
    assert "TRIVY_VERSION 0.72.0" in lock  # earlier entries stay


def test_recording_a_new_version_with_the_old_checksum_is_still_red(repo, caplog):
    recorded_version = du.ARG_VALUE_RE.findall(
        (repo / "agent/Dockerfile").read_text(encoding="utf-8")
    )
    recorded_version = dict(recorded_version)["TRIVY_VERSION"]
    _edit_dockerfile(repo, "TRIVY_VERSION", "9.9.9")
    _set_tool(repo, "both")
    with caplog.at_level(logging.ERROR):
        assert du.main(["--root", str(repo), "--update-lock"]) == 1
    assert f"versions {recorded_version} and 9.9.9 share one checksum" in caplog.text


def test_a_changed_checksum_for_a_recorded_version_is_red(repo, caplog):
    _edit_dockerfile(repo, "GITLEAKS_SHA256", "cd" * 32)
    _set_tool(repo, "both")
    with caplog.at_level(logging.ERROR):
        assert du.main(["--root", str(repo), "--check"]) == 1
    assert "GITLEAKS_VERSION=8.30.1: the checksum differs from the lock" in caplog.text


def test_a_malformed_lock_line_is_reported(repo, caplog):
    path = repo / du.LOCK_PATH
    path.write_text(path.read_text() + "TRIVY_VERSION 1.0 nothex\n", encoding="utf-8")
    _set_tool(repo, "both")
    with caplog.at_level(logging.ERROR):
        assert du.main(["--root", str(repo), "--check"]) == 1
    assert "expected '<ARG> <version> <checksum>'" in caplog.text
