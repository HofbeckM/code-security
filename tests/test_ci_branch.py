"""--ci (tracker sync, Sonar project key) runs only on the default branch."""

import subprocess

import pytest

from scripts import ci_branch, scan
from tests.ci_modes_support import build_env, checkout  # noqa: F401  (fixture helper)

# pylint: disable=protected-access


@pytest.fixture(name="env")
def env_fixture(tmp_path, monkeypatch):
    for name in ("BUILD_SOURCEBRANCH", "GITHUB_REF"):
        monkeypatch.delenv(name, raising=False)
    return build_env(tmp_path, monkeypatch)


def _git_checkout(path, branch):
    path.mkdir(exist_ok=True)
    for args in (
        ["init", "-q", "-b", branch],
        ["-c", "user.name=t", "-c", "user.email=t@example.invalid",
         "commit", "-q", "--allow-empty", "-m", "x"],
    ):  # fmt: skip
        subprocess.run(["git", "-C", str(path), *args], check=True)
    return path


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("refs/heads/main", "main"),
        ("refs/heads/feature/x", "feature/x"),
        ("main", "main"),
        ("refs/tags/v1", "refs/tags/v1"),
        ("refs/pull/7/merge", "refs/pull/7/merge"),
    ],
)
def test_the_branch_comes_from_the_option_first(tmp_path, monkeypatch, value, expected):
    monkeypatch.setenv("BUILD_SOURCEBRANCH", "refs/heads/other")
    assert ci_branch.checked_out_branch(tmp_path, value) == expected


def test_the_branch_comes_from_the_pipeline_variable(tmp_path, monkeypatch):
    monkeypatch.delenv("GITHUB_REF", raising=False)
    monkeypatch.setenv("BUILD_SOURCEBRANCH", "refs/heads/release/1")
    assert ci_branch.checked_out_branch(tmp_path, None) == "release/1"

    monkeypatch.delenv("BUILD_SOURCEBRANCH")
    monkeypatch.setenv("GITHUB_REF", "refs/heads/main")
    assert ci_branch.checked_out_branch(tmp_path, None) == "main"


def test_the_branch_falls_back_to_the_checkout(tmp_path, monkeypatch):
    monkeypatch.delenv("BUILD_SOURCEBRANCH", raising=False)
    monkeypatch.delenv("GITHUB_REF", raising=False)
    path = _git_checkout(tmp_path / "co", "topic")
    assert ci_branch.checked_out_branch(path, None) == "topic"


def test_no_branch_is_found_in_a_plain_folder(tmp_path, monkeypatch):
    monkeypatch.delenv("BUILD_SOURCEBRANCH", raising=False)
    monkeypatch.delenv("GITHUB_REF", raising=False)
    assert ci_branch.checked_out_branch(tmp_path, None) is None


def _main_args(source, *extra):
    return scan._build_parser().parse_args(
        ["--ci", "--source", str(source), "-p", "demo", *extra]
    )


def test_a_main_run_on_another_branch_exits_1_before_any_scan(env, caplog):
    args = _main_args(checkout(env.tmp), "--branch", "feature/x")

    with caplog.at_level("ERROR"):
        assert scan._scan_ci_project(env.config, args) == 1

    assert not env.calls  # no scanner, no tracker, no SonarQube upload
    assert "feature/x" in caplog.text and "main" in caplog.text


def test_a_main_run_from_a_pipeline_on_a_feature_branch_exits_1(env, monkeypatch):
    monkeypatch.setenv("BUILD_SOURCEBRANCH", "refs/heads/feature/x")

    assert scan._scan_ci_project(env.config, _main_args(checkout(env.tmp))) == 1
    assert not env.calls


def test_a_main_run_with_an_unknown_branch_exits_1(env):
    assert scan._scan_ci_project(env.config, _main_args(checkout(env.tmp))) == 1
    assert not env.calls


def test_the_expected_branch_is_the_configured_one(env):
    repo = scan.find_repo_config(env.config, "demo")
    assert ci_branch.expected_branch(repo, env.config, found=True) == repo.branch
    default = env.config.global_config.default_branch
    assert ci_branch.expected_branch(repo, env.config, found=False) == default


def test_the_branch_check_passes_on_the_default_branch(env):
    args = _main_args(checkout(env.tmp), "--branch", "main")
    repo = scan.find_repo_config(env.config, "demo")

    assert ci_branch.verify_default_branch(args, repo, env.config, True) is True


def test_a_pull_request_run_is_not_bound_to_a_branch(env, monkeypatch):
    monkeypatch.setenv("BUILD_SOURCEBRANCH", "refs/heads/feature/x")
    args = scan._build_parser().parse_args(
        ["--ci-pr", "--source", str(checkout(env.tmp)), "-p", "demo"]
    )
    repo = scan.find_repo_config(env.config, "demo")

    assert ci_branch.verify_default_branch(args, repo, env.config, True) is True


def test_the_branch_option_needs_a_ci_mode(monkeypatch, capsys):
    monkeypatch.setattr(scan.sys, "argv", ["scan.py", "-p", "demo", "--branch", "x"])
    with pytest.raises(SystemExit):
        scan.main()
    assert "--branch" in capsys.readouterr().err
