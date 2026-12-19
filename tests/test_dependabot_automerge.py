"""Dependency automation must fail closed before any approval or merge."""

import base64
import copy
import json
import re
from unittest.mock import Mock

import pytest
import yaml

from scripts import dependabot_automerge as bot


def pull_request():
    return {
        "number": 20,
        "user": {"login": bot.BOT, "id": bot.BOT_ID, "type": "Bot"},
        "head": {
            "sha": "a" * 40,
            "ref": "dependabot/docker/python-3.15.3",
            "repo": {"full_name": "HofbeckM/code-security", "id": 1472870095},
        },
        "base": {"ref": "main", "sha": "b" * 40},
        "state": "open",
        "draft": False,
        "mergeable_state": "clean",
    }


@pytest.mark.parametrize(
    "before,after,allowed",
    [
        ("3.15.2-slim", "3.15.3-slim", True),
        ("3.15.2-slim", "3.16.0-slim", True),
        ("20261201", "20261208", True),
        ("26.11.0.121334-community", "26.12.0.130000-community", True),
        ("3.4.0-python3.12", "3.4.1-python3.12", True),
        ("3.4.0-python3.12", "3.4.1-python3.13", False),
        ("3.4.0", "4.0.0", False),
        ("3.4.0", "3.3.9", False),
        ("3.4.0", "3.5.0-rc1", False),
        ("3.4.0", "latest", False),
        ("3.15.2-slim", "3.15.3-alpine", False),
    ],
)
def test_stable_forward_version_policy(before, after, allowed):
    assert bot.same_major(before, after) is allowed


@pytest.mark.parametrize(
    "field,value",
    [
        ("user", {"login": bot.BOT, "id": 123, "type": "Bot"}),
        ("user", {"login": "some-human", "id": bot.BOT_ID, "type": "User"}),
        ("draft", True),
        ("state", "closed"),
        ("head", {"repo": {"full_name": "attacker/fork"}, "ref": "dependabot/fake"}),
        ("base", {"ref": "release"}),
    ],
)
def test_reject_spoofed_author_fork_and_wrong_target(field, value):
    pr = pull_request()
    pr[field] = value
    with pytest.raises(bot.NotEligible):
        bot.ensure_identity(pr, "HofbeckM/code-security", "main")


def test_dependency_constraint_update_cannot_modify_project_code():
    text = (bot.ROOT / "pyproject.toml").read_text()
    bot.validate_change(
        "pyproject.toml", text, text.replace("requests>=2.32.5", "requests>=2.32.6")
    )
    for changed in (
        text.replace("package = false", "package = true"),
        text.replace("requests>=2.32.5", "requests>=3.0.0"),
        text.replace("requests>=2.32.5", "requests @ https://evil.example/x.whl"),
    ):
        with pytest.raises(bot.NotEligible):
            bot.validate_change("pyproject.toml", text, changed)


def test_action_updates_cannot_add_steps_or_permissions():
    old = (
        f"steps:\n  - uses: actions/checkout@{'a' * 40} # v7.0.1\n"
        "    with:\n      persist-credentials: false\n"
    )
    new = old.replace("a" * 40, "b" * 40).replace("v7.0.1", "v7.0.2")
    bot.action_changes(old, new)
    for changed in (new + "  - run: unsafe\n", new.replace("false", "true")):
        with pytest.raises(bot.NotEligible):
            bot.action_changes(old, changed)


def test_image_update_cannot_change_commands_repository_or_variant():
    old = f"FROM python:3.15.2-slim@sha256:{'a' * 64}\nRUN echo ok\n"
    new = old.replace("3.15.2", "3.15.3").replace("a" * 64, "b" * 64)
    bot.image_changes(old, new)
    for changed in (
        new.replace("echo ok", "echo unsafe"),
        new.replace("python:", "evil:"),
        new.replace("slim", "alpine"),
    ):
        with pytest.raises(bot.NotEligible):
            bot.image_changes(old, changed)


def test_lock_sources_and_artifact_urls_are_bounded():
    old = {
        "package": [
            {
                "name": "requests",
                "version": "2.32.5",
                "source": {"registry": "https://pypi.org/simple"},
            }
        ]
    }
    new = copy.deepcopy(old)
    new["package"][0]["version"] = "2.32.6"
    bot.stable_lock(old, new)
    for patch in (
        {"version": "3.0.0"},
        {"version": "2.33.0rc1"},
        {"source": {"git": "https://evil.example/source"}},
        {
            "sdist": {
                "url": "https://evil.example/pkg.tar.gz",
                "hash": "sha256:" + "a" * 64,
            }
        },
    ):
        candidate = copy.deepcopy(new)
        candidate["package"][0].update(patch)
        with pytest.raises(bot.NotEligible):
            bot.stable_lock(old, candidate)


def test_required_check_inventory_cannot_be_empty_or_shortened():
    policy = yaml.safe_load((bot.ROOT / bot.CONFIG).read_text())["automerge"]
    bot.validate_policy(policy)
    with pytest.raises(bot.NotEligible):
        bot.validate_policy({"required_checks": ["Lint and test"]})
    assert not bot.ready_checks([], [])


def test_new_transitive_prerelease_is_also_rejected():
    package = {
        "name": "existing",
        "version": "1.0",
        "source": {"registry": "https://pypi.org/simple"},
    }
    new = package | {"name": "new-transitive", "version": "1.0rc1"}
    with pytest.raises(bot.NotEligible, match="Prerelease"):
        bot.stable_lock({"package": [package]}, {"package": [package, new]})


@pytest.mark.parametrize(
    "change",
    [
        {"status": "in_progress"},
        {"conclusion": "failure"},
        {"conclusion": "skipped"},
        {"app": {"slug": "some-other-app"}},
    ],
)
def test_checks_must_finish_successfully_from_expected_app(change):
    check = {
        "name": "Lint and test",
        "id": 1,
        "status": "completed",
        "conclusion": "success",
        "app": {"slug": "github-actions"},
    }
    assert bot.ready_checks([check], ["Lint and test"])
    newer = check | change | {"id": 2}
    assert not bot.ready_checks([check, newer], ["Lint and test"])


def test_action_sha_must_match_upstream_tag():
    github = Mock()
    github.call.return_value = {"object": {"type": "commit", "sha": "b" * 40}}
    pin = bot.ACTION_PIN.search(f"- uses: actions/checkout@{'a' * 40} # v7.0.2")
    with pytest.raises(bot.NotEligible):
        bot.verify_action(github, pin)


def test_image_digest_must_match_registry(monkeypatch):
    token = Mock(status_code=200)
    token.json.return_value = {"token": "anonymous-registry-token"}
    manifest = Mock(
        status_code=200, headers={"Docker-Content-Digest": "sha256:" + "b" * 64}
    )
    get = Mock(side_effect=[token, manifest])
    monkeypatch.setattr(bot.requests, "get", get)
    with pytest.raises(bot.NotEligible):
        bot.verify_image("python:3.15.3-slim@sha256:" + "a" * 64)
    assert "GH_TOKEN" not in str(get.call_args_list)
    assert get.call_args.kwargs["allow_redirects"] is False


def test_public_ghcr_verification_never_uses_workflow_credentials(monkeypatch):
    monkeypatch.setenv("GH_TOKEN", "synthetic-workflow-token-not-for-registries")
    token = Mock(status_code=200)
    token.json.return_value = {"token": "anonymous-ghcr-token"}
    digest = "sha256:" + "a" * 64
    manifest = Mock(status_code=200, headers={"Docker-Content-Digest": digest})
    get = Mock(side_effect=[token, manifest])
    monkeypatch.setattr(bot.requests, "get", get)
    bot.verify_image("ghcr.io/google/osv-scanner:v2.7.2@" + digest)
    auth, request = get.call_args_list
    assert auth.args == ("https://ghcr.io/token",)
    assert auth.kwargs["params"] == {
        "service": "ghcr.io",
        "scope": "repository:google/osv-scanner:pull",
    }
    assert request.args == ("https://ghcr.io/v2/google/osv-scanner/manifests/v2.7.2",)
    assert request.kwargs["headers"]["Authorization"] == "Bearer anonymous-ghcr-token"
    assert all(call.kwargs["allow_redirects"] is False for call in get.call_args_list)
    assert "synthetic-workflow-token-not-for-registries" not in str(get.call_args_list)


@pytest.mark.parametrize("status", [302, 401, 403])
def test_registry_auth_failure_never_follows_redirects(monkeypatch, status):
    get = Mock(return_value=Mock(status_code=status))
    monkeypatch.setattr(bot.requests, "get", get)
    with pytest.raises(bot.NotEligible, match="authorization failed"):
        bot.verify_image("ghcr.io/google/osv-scanner:v2.7.2@sha256:" + "a" * 64)
    assert get.call_count == 1
    assert get.call_args.kwargs["allow_redirects"] is False


@pytest.mark.parametrize(
    "registry",
    [
        "registry.example.invalid",
        "ghcr.io.example.invalid",
        "untrusted-ghcr.io",
    ],
)
def test_unknown_registry_is_rejected_without_network_access(monkeypatch, registry):
    get = Mock()
    monkeypatch.setattr(bot.requests, "get", get)
    with pytest.raises(bot.NotEligible, match="Unsupported registry"):
        bot.verify_image(registry + "/scanner:1.2.3@sha256:" + "a" * 64)
    get.assert_not_called()


def test_python_pin_is_synchronized_then_second_pass_is_idempotent(monkeypatch):
    monkeypatch.setattr(bot, "verify_image", Mock())
    path = "deployment/pipeline/Dockerfile"
    old = (bot.ROOT / path).read_text()
    version = re.search(r"python:(\d+\.\d+\.\d+)-slim@", old)[1]
    major, minor, patch = version.split(".")
    target = f"{major}.{minor}.{int(patch) + 1}"
    new = old.replace(f"python:{version}-slim", f"python:{target}-slim")
    github = Mock()
    github.content.side_effect = lambda name, _sha: (
        new if name == path else (bot.ROOT / name).read_text()
    )
    additions = bot.prepare_changes(github, [{"filename": path}], "a" * 40)
    updated = {
        item["path"]: base64.b64decode(item["contents"]).decode() for item in additions
    }
    assert target in updated["config/versions.yaml"]
    assert f"python {target}" in updated[".tool-versions"]
    assert not any(name.startswith(".github/workflows/") for name in updated)
    assert f"{target}-slim" in updated["deployment/mcp/Dockerfile"]
    updated[path] = new
    github.content.side_effect = lambda name, _sha: updated.get(
        name, (bot.ROOT / name).read_text()
    )
    assert not bot.prepare_changes(
        github, [{"filename": name} for name in updated], "a" * 40
    )


def test_airflow_lock_preserves_reviewed_vendor_preview_but_rejects_new_ones():
    old = "opentelemetry-exporter-http-transport==0.67b1\nfastapi==0.165.2\n"
    bot.stable_requirements(old, old.replace("0.165.2", "0.165.3"))
    with pytest.raises(bot.NotEligible, match="Prerelease"):
        bot.stable_requirements(old, old.replace("0.67b1", "0.68b1"))
    with pytest.raises(bot.NotEligible, match="Major/downgrade"):
        bot.stable_requirements(
            old, old.replace("fastapi==0.165.2", "fastapi[standard]==1.0.0")
        )


def test_grouped_codeql_update_synchronizes_template(monkeypatch):
    monkeypatch.setattr(bot, "verify_action", Mock())
    path = ".github/workflows/codeql.yml"
    original = (bot.ROOT / path).read_text()
    data = bot.versions.load_manifest(bot.ROOT)
    old = data["actions"]["github/codeql-action/init"]
    major, minor, patch = old["version"].removeprefix("v").split(".")
    target = f"v{major}.{minor}.{int(patch) + 1}"
    new = original.replace(old["sha"], "b" * 40).replace(old["version"], target)
    github = Mock()
    github.content.side_effect = lambda name, _sha: (
        new if name == path else (bot.ROOT / name).read_text()
    )
    changes = bot.prepare_changes(github, [{"filename": path}], "a" * 40)
    updated = {
        item["path"]: base64.b64decode(item["contents"]).decode() for item in changes
    }
    assert not any(name.startswith(".github/workflows/") for name in updated)
    assert (
        f"github/codeql-action/upload-sarif@{'b' * 40} # {target}"
        in updated["templates/github/testcenter-scan.yml"]
    )


def test_airflow_lock_compiles_from_trusted_seed(tmp_path, monkeypatch):
    relative = "deployment/airflow/requirements.txt"
    lock = tmp_path / relative
    lock.parent.mkdir(parents=True)
    manifest = bot.versions.load_manifest(bot.ROOT)
    source = bot.ROOT / relative
    requirements = lock.with_suffix(".in")
    requirements.write_text((bot.ROOT / requirements.relative_to(tmp_path)).read_text())
    lock.write_text("--extra-index-url https://untrusted.invalid/simple\n")

    def compile_lock(command, **kwargs):
        assert lock.read_text() == source.read_text()
        assert command[command.index("--python-version") + 1] == "3.12"
        assert "--no-build" in command
        assert kwargs["cwd"] == tmp_path

    monkeypatch.setattr(bot.subprocess, "run", compile_lock)
    bot.refresh_locks(
        tmp_path, [str(requirements.relative_to(tmp_path)), relative], manifest
    )
    with pytest.raises(bot.NotEligible, match="lock-only"):
        bot.refresh_locks(tmp_path, [relative], manifest)


def test_generated_file_edits_cannot_ride_on_a_bot_pr():
    github = Mock()
    github.content.return_value = "malicious generated content"
    with pytest.raises(bot.NotEligible, match="Generated state"):
        bot.prepare_changes(github, [{"filename": "config/versions.yaml"}], "a" * 40)


def test_signed_commit_uses_head_lease_and_bot_identity():
    github = Mock(repo="HofbeckM/code-security")
    github.sync_call.return_value = {
        "data": {"createCommitOnBranch": {"commit": {"oid": "c" * 40}}}
    }
    assert bot.commit_changes(github, pull_request(), []) == "c" * 40
    body = github.sync_call.call_args.args[2]["variables"]["input"]
    assert body["expectedHeadOid"] == "a" * 40
    assert "installed GitHub App" in body["message"]["body"]
    assert "HofbeckM@" not in json.dumps(body)
    assert not github.call.called


def native_run(name="ci", **changes):
    """Native run bound to the exact same-repository PR head."""
    pr = pull_request()
    return {
        "id": 123,
        "path": f".github/workflows/{name}.yml",
        "event": "pull_request",
        "head_sha": pr["head"]["sha"],
        "status": "completed",
        "conclusion": "success",
        "pull_requests": [
            {
                "number": pr["number"],
                "head": pr["head"],
                "base": pr["base"] | {"repo": pr["head"]["repo"]},
            }
        ],
    } | changes


@pytest.mark.parametrize(
    "patch",
    [
        {"event": "workflow_dispatch"},
        {"head_sha": "c" * 40},
        {"conclusion": "action_required"},
        {"conclusion": "failure"},
        {"status": "queued"},
        {"pull_requests": []},
        {"path": ".github/workflows/other.yml"},
    ],
)
def test_native_tests_cannot_be_replaced_by_dispatches_or_unapproved_runs(patch):
    runs = [native_run(name) for name in ("ci", "integration", "codeql")]
    assert bot.native_tests_passed(runs, pull_request(), "a" * 40)
    runs[0].update(patch)
    assert not bot.native_tests_passed(runs, pull_request(), "a" * 40)


@pytest.mark.parametrize(
    "field,value",
    [
        ("number", 999),
        ("head", {"sha": "a" * 40, "repo": {"id": 1}}),
        ("base", {"ref": "release", "repo": {"id": 1472870095}}),
    ],
)
def test_native_run_must_belong_to_this_pr_and_repository(field, value):
    runs = [native_run(name) for name in ("ci", "integration", "codeql")]
    runs[0]["pull_requests"][0][field] = value
    assert not bot.native_tests_passed(runs, pull_request(), "a" * 40)


def test_newer_native_failure_overrides_old_success():
    runs = [native_run(name) for name in ("ci", "integration", "codeql")]
    runs.append(native_run(id=124, conclusion="failure"))
    assert not bot.native_tests_passed(runs, pull_request(), "a" * 40)


def test_app_token_is_separate_and_only_used_for_sync(monkeypatch):
    monkeypatch.setenv("GITHUB_REPOSITORY", "HofbeckM/code-security")
    monkeypatch.setenv("GH_TOKEN", "synthetic-review-token")
    monkeypatch.setenv("GH_SYNC_TOKEN", "synthetic-app-token")
    github = bot.GitHub()
    assert github.session.headers["Authorization"] == "Bearer synthetic-review-token"
    assert github.sync_session.headers["Authorization"] == "Bearer synthetic-app-token"
    github.sync_session.request = Mock(return_value=Mock(status_code=204, content=b""))
    github.sync_call("POST", "/graphql", {"query": "synthetic"})
    assert github.sync_session.request.call_args.kwargs["allow_redirects"] is False
    with pytest.raises(bot.NotEligible):
        github.sync_call("PUT", "/repos/HofbeckM/code-security/pulls/20/merge")


def test_no_sync_push_without_the_separate_app_token(monkeypatch):
    monkeypatch.setenv("GITHUB_REPOSITORY", "HofbeckM/code-security")
    monkeypatch.setenv("GH_TOKEN", "synthetic-review-token")
    monkeypatch.delenv("GH_SYNC_TOKEN", raising=False)
    github = bot.GitHub()
    with pytest.raises(bot.NotEligible, match="GitHub App"):
        github.sync_call("POST", "/graphql")


@pytest.mark.parametrize("head_changed", [False, True])
def test_exact_head_and_green_checks_before_review_and_merge(head_changed):
    pr = pull_request()
    fresh = copy.deepcopy(pr)
    if head_changed:
        fresh["head"]["sha"] = "c" * 40
    check = {
        "name": "Lint and test",
        "id": 1,
        "status": "completed",
        "conclusion": "success",
        "app": {"slug": "github-actions"},
    }
    github = Mock(repo="HofbeckM/code-security")
    github.repo_call.side_effect = [
        {
            "workflow_runs": [
                native_run(name) for name in ("ci", "integration", "codeql")
            ]
        },
        {"check_runs": [check]},
        fresh,
        {},
        {"merged": True},
    ]
    if head_changed:
        with pytest.raises(bot.NotEligible):
            bot.finish_update(
                github, pr, "a" * 40, {"required_checks": ["Lint and test"]}, "main"
            )
        assert not any(
            c.args[0] in {"PUT", "POST"} for c in github.repo_call.call_args_list
        )
    else:
        bot.finish_update(
            github, pr, "a" * 40, {"required_checks": ["Lint and test"]}, "main"
        )
        assert github.repo_call.call_args.args == (
            "PUT",
            "/pulls/20/merge",
            {"sha": "a" * 40, "merge_method": "squash"},
        )


def test_unapproved_native_runs_do_not_review_merge_or_dispatch():
    github = Mock(repo="HofbeckM/code-security")
    github.repo_call.side_effect = [
        {"workflow_runs": [native_run(conclusion="action_required")]},
    ]
    bot.finish_update(
        github, pull_request(), "a" * 40, {"required_checks": ["Lint and test"]}, "main"
    )
    posts = [c.args for c in github.repo_call.call_args_list if c.args[0] == "POST"]
    assert not posts
    assert not github.sync_call.called


def test_no_merge_for_symlinks(monkeypatch):
    pr = pull_request()
    monkeypatch.setattr(bot.subprocess, "check_output", Mock(return_value="b" * 40))
    github = Mock(repo="HofbeckM/code-security")
    github.pages.return_value = [{"status": "modified", "filename": "uv.lock"}]
    github.repo_call.return_value = {"tree": [{"path": "uv.lock", "mode": "120000"}]}
    with pytest.raises(bot.NotEligible, match="Symlinks"):
        bot.maintain(github, pr, {}, "main")
    assert not github.content.called


def test_behind_update_uses_a_head_lease_before_the_old_base_guard(monkeypatch):
    pr = pull_request()
    pr["mergeable_state"] = "behind"
    git = Mock(return_value="c" * 40)
    monkeypatch.setattr(bot.subprocess, "check_output", git)
    github = Mock(repo="HofbeckM/code-security")

    bot.maintain(github, pr, {}, "main")

    github.sync_call.assert_called_once_with(
        "PUT",
        "/repos/HofbeckM/code-security/pulls/20/update-branch",
        {"expected_head_sha": "a" * 40},
    )
    assert not git.called
    assert not github.pages.called
    assert not github.repo_call.called


def test_a_behind_fork_cannot_use_the_synchronization_token():
    pr = pull_request()
    pr["mergeable_state"] = "behind"
    pr["head"]["repo"]["full_name"] = "attacker/fork"
    github = Mock(repo="HofbeckM/code-security")

    with pytest.raises(bot.NotEligible):
        bot.maintain(github, pr, {}, "main")

    assert not github.sync_call.called


def test_a_changed_base_without_behind_state_still_stops_validation(monkeypatch):
    github = Mock(repo="HofbeckM/code-security")
    monkeypatch.setattr(bot.subprocess, "check_output", Mock(return_value="c" * 40))

    with pytest.raises(bot.NotEligible, match="Default branch advanced"):
        bot.maintain(github, pull_request(), {}, "main")

    assert not github.sync_call.called
    assert not github.pages.called
