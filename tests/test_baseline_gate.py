"""Tests for the baseline gate (scripts/baseline_gate.py and its wiring).

No Docker: the scanners are replaced by functions that turn the staged source
into Trivy reports, so that a real git repository (the fixture generator)
decides what is new compared with the merge base.
"""

# The tests reach into module internals and replace module attributes.
# pylint: disable=protected-access,redefined-outer-name

import json
import logging
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import baseline_gate, ci_workspace, scan
from scripts.baseline_gate import BaselineRequest, Comparison, Side
from scripts.config_manager import ConfigManager, QualityGateConfig
from scripts.executors import docker as docker_module
from scripts.executors import native as native_module
from tests.fixtures.fixture_repo import (
    DEPENDENCY_FILE,
    LINE_SHIFT,
    NEW_VULN_DEP,
    SECRET_FILE,
)

CONFIG = """\
global:
  scanners: [trivy, gitleaks]
repositories:
  demo:
    name: demo
    url: https://example.invalid/acme/demo
"""
GATE = QualityGateConfig(name="open", critical_max=99, high_max=99, medium_max=99)


def trivy_report_for(pins: list[str]) -> dict:
    """One high finding per pinned package of the dependency file."""
    vulnerabilities = []
    for pin in pins:
        package, _, version = pin.partition("==")
        vulnerabilities.append(
            {
                "VulnerabilityID": f"CVE-2030-{package}",
                "Severity": "HIGH",
                "PkgName": package,
                "InstalledVersion": version,
                "FixedVersion": "9.9",
                "Title": f"Synthetic issue in {package}",
            }
        )
    return {
        "Results": [{"Target": DEPENDENCY_FILE, "Vulnerabilities": vulnerabilities}]
    }


def write_report(report_dir: Path, tool: str, data) -> None:
    folder = report_dir / tool
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{tool}-20260101-000000.json").write_text(
        json.dumps(data), encoding="utf-8"
    )


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for name in (
        "DEFECTDOJO_URL",
        "DEFECTDOJO_API_KEY",
        "DEFECTDOJO_READ_API_KEY",
        "SARIF_EXCLUDED_TOOLS",
        "MCP_EXCLUDED_TOOLS",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(name="env")
def env_fixture(tmp_path, monkeypatch, fixture_repo):
    """Config, directories and fake scanners that read the staged source."""
    config_path = tmp_path / "repositories.yaml"
    config_path.write_text(CONFIG, encoding="utf-8")
    config = ConfigManager(config_path)
    monkeypatch.setattr(scan, "REPORTS_DIR", tmp_path / "reports")
    monkeypatch.setattr(scan, "REPOS_DIR", tmp_path / "repos")
    calls: list = []

    def fake_trivy(repo, report_dir):
        dependency_file = scan.REPOS_DIR / repo.name / DEPENDENCY_FILE
        pins = [
            line
            for line in dependency_file.read_text(encoding="utf-8").splitlines()
            if "==" in line
        ]
        calls.append(("trivy", repo.name, len(pins)))
        write_report(report_dir, "trivy", trivy_report_for(pins))
        return report_dir / "trivy"

    def fake_gitleaks(repo, report_dir):
        calls.append(("gitleaks", repo.name, 0))
        write_report(report_dir, "gitleaks", [])
        return report_dir / "gitleaks"

    monkeypatch.setattr(
        scan, "SCANNER_MAP", {"trivy": fake_trivy, "gitleaks": fake_gitleaks}
    )
    return SimpleNamespace(
        config=config,
        repo=config.get_repository("demo"),
        calls=calls,
        tmp=tmp_path,
        git=fixture_repo,
    )


def run_pr(env, variant: str, request: BaselineRequest | None = None) -> dict:
    """Pull request run of a fixture variant against the base branch."""
    env.git.checkout(variant)
    request = request or BaselineRequest("main")
    return scan.scan_ci(
        env.repo, env.config, scan.CI_PR, env.git.path, GATE, baseline=request
    )


def new_findings() -> dict:
    path = scan.REPORTS_DIR / "demo" / baseline_gate.JSON_FILE
    return json.loads(path.read_text(encoding="utf-8"))


# ==========================================================================
# Gate behaviour on a real merge base
# ==========================================================================


def test_a_new_vulnerable_dependency_fails_the_gate(env):
    results = run_pr(env, NEW_VULN_DEP)

    assert scan._ci_exit_code(results) == 2
    data = new_findings()
    assert data["counts"]["gating"] == 1
    assert data["new"][0]["file"] == DEPENDENCY_FILE
    assert "jinja2" in data["new"][0]["name"]
    assert (scan.REPORTS_DIR / "demo" / baseline_gate.MARKDOWN_FILE).is_file()


def test_a_pure_line_shift_is_not_new(env):
    results = run_pr(env, LINE_SHIFT)

    assert scan._ci_exit_code(results) == 0
    assert new_findings()["counts"] == {
        "new": 0,
        "gating": 0,
        "changed": 0,
        "accepted": 0,
    }


def test_the_old_findings_do_not_fail_a_pull_request_without_changes(env):
    assert scan._ci_exit_code(run_pr(env, "main")) == 0


def test_the_baseline_is_scanned_in_its_own_folder_and_cleaned_up(env):
    run_pr(env, NEW_VULN_DEP)

    assert ("trivy", "demo", 1) in env.calls
    assert ("trivy", "demo", 2) in env.calls
    assert (scan.REPORTS_DIR / "demo-pr-base" / "trivy").is_dir()
    assert (scan.REPORTS_DIR / "demo" / "trivy").is_dir()  # the head is back
    assert not (scan.REPORTS_DIR / "demo.head-parked").exists()
    assert not (scan.REPOS_DIR / "demo").exists()


def test_missing_baseline_is_an_error(env):
    results = run_pr(env, NEW_VULN_DEP, BaselineRequest(None))

    assert scan._ci_exit_code(results) == 1
    assert not env.calls  # nothing was scanned


def test_unknown_baseline_ref_is_an_error(env):
    results = run_pr(env, NEW_VULN_DEP, BaselineRequest("no-such-branch"))

    assert scan._ci_exit_code(results) == 1


def test_option_values_cannot_inject_git_options(env):
    results = run_pr(env, NEW_VULN_DEP, BaselineRequest("--output=/tmp/x"))

    assert scan._ci_exit_code(results) == 1


def test_missing_baseline_can_be_allowed_with_a_warning(env, caplog):
    caplog.set_level(logging.WARNING)

    results = run_pr(env, NEW_VULN_DEP, BaselineRequest(None, allow_missing=True))

    assert scan._ci_exit_code(results) == 0
    assert "No baseline" in caplog.text
    assert new_findings()["baseline"]["status"] == "missing"
    assert len(env.calls) == 2  # only the head was scanned


def test_a_failing_baseline_scanner_is_not_compared_and_warns(env, caplog):
    caplog.set_level(logging.WARNING)
    working = scan.SCANNER_MAP["trivy"]
    runs: list = []

    def trivy_fails_on_the_base(repo, report_dir):
        runs.append(repo.name)
        return None if len(runs) == 2 else working(repo, report_dir)

    scan.SCANNER_MAP["trivy"] = trivy_fails_on_the_base

    results = run_pr(env, NEW_VULN_DEP)

    assert scan._ci_exit_code(results) == 0
    assert "trivy not compared" in caplog.text
    assert "trivy" in new_findings()["not_compared"]


# --------------------------------------------------------------------------
# Inline allow markers (a pull request must not hide its own finding)
# --------------------------------------------------------------------------


def commit_line(env, path: str, line: str, base: str = "main") -> None:
    env.git.git("checkout", "-q", "-b", "pr", base)
    target = env.git.path / path
    target.write_text(
        target.read_text(encoding="utf-8") + line + "\n", encoding="utf-8"
    )
    env.git.git("add", "-A")
    env.git.git("commit", "-q", "-m", "test: change")


@pytest.mark.parametrize(
    "marker",
    [
        "# gitleaks:allow",
        "# nosec",
        "// NOSONAR",
        "# trivy:ignore:CVE-1",
        "# nosemgrep",
    ],
)
def test_an_allow_marker_added_by_the_pull_request_fails_the_gate(env, marker):
    commit_line(env, SECRET_FILE, f"OTHER = 1  {marker}")

    results = scan.scan_ci(
        env.repo,
        env.config,
        scan.CI_PR,
        env.git.path,
        GATE,
        baseline=BaselineRequest("main"),
    )

    assert scan._ci_exit_code(results) == 2
    data = new_findings()
    assert [row["rule"] for row in data["new"]] == [baseline_gate.MARKER_RULE]
    assert data["new"][0]["severity"] == "high"
    assert data["new"][0]["file"] == SECRET_FILE


def test_an_allow_marker_that_was_already_there_is_not_blamed_on_the_pr(env):
    env.git.git("checkout", "-q", "main")
    target = env.git.path / SECRET_FILE
    target.write_text(
        target.read_text(encoding="utf-8") + "OLD = 1  # nosec\n", encoding="utf-8"
    )
    env.git.git("add", "-A")
    env.git.git("commit", "-q", "-m", "test: old marker")
    commit_line(env, SECRET_FILE, "NEW = 2", base="main")

    results = scan.scan_ci(
        env.repo,
        env.config,
        scan.CI_PR,
        env.git.path,
        GATE,
        baseline=BaselineRequest("main"),
    )

    assert scan._ci_exit_code(results) == 0


def _commit_files(env, files: dict[str, str], base: str = "main") -> None:
    env.git.git("checkout", "-q", "-b", "pr", base)
    for name, text in files.items():
        (env.git.path / name).write_bytes(text.encode())
    env.git.git("add", "-A")
    env.git.git("commit", "-q", "-m", "test: change")


@pytest.mark.parametrize("attribute", ["-diff", "binary", "diff=nothing"])
def test_gitattributes_of_the_pull_request_cannot_hide_a_marker(env, attribute):
    _commit_files(
        env,
        {".gitattributes": f"*.py {attribute}\n", "extra.py": "x = 1  # nosec\n"},
    )

    found = baseline_gate.find_inline_allow_findings(
        env.git.path, env.git.commit_of("main")
    )

    assert [(f["_file"], f["_line"]) for f in found] == [("extra.py", 1)]


def test_an_added_line_starting_with_plus_signs_is_still_checked(env):
    _commit_files(env, {"extra.txt": "first\n++ x = 1  # nosec\n+++ y = 2  # nosec\n"})

    found = baseline_gate.find_inline_allow_findings(
        env.git.path, env.git.commit_of("main")
    )

    assert sorted((f["_file"], f["_line"]) for f in found) == [
        ("extra.txt", 2),
        ("extra.txt", 3),
    ]


def test_a_removed_line_starting_with_dashes_does_not_shift_the_parser(env):
    env.git.git("checkout", "-q", "main")
    (env.git.path / "extra.txt").write_text("-- a\n--- b\nkeep\n", encoding="utf-8")
    env.git.git("add", "-A")
    env.git.git("commit", "-q", "-m", "test: base file")
    _commit_files(env, {"extra.txt": "keep\nz = 1  # nosec\n"}, base="main")

    found = baseline_gate.find_inline_allow_findings(
        env.git.path, env.git.commit_of("main")
    )

    assert [(f["_file"], f["_line"]) for f in found] == [("extra.txt", 2)]


SEPARATORS = ["\r", "\x0c", "\x0b", "\x1c", "\u2028", "\u2029", "\u0085"]


@pytest.mark.parametrize("sep", SEPARATORS, ids=lambda s: f"U+{ord(s):04X}")
def test_a_marker_behind_a_non_newline_separator_is_still_found(env, sep):
    _commit_files(env, {"extra.py": f'T = "x"{sep}# gitleaks:allow\nOK = 1\n'})

    found = baseline_gate.find_inline_allow_findings(
        env.git.path, env.git.commit_of("main")
    )

    assert [(f["_file"], f["_line"]) for f in found] == [("extra.py", 1)]


@pytest.mark.parametrize("sep", SEPARATORS, ids=lambda s: f"U+{ord(s):04X}")
def test_a_separator_in_a_line_does_not_shift_the_following_lines(env, sep):
    _commit_files(env, {"extra.py": f"A = 1{sep}B = 2\nC = 3  # nosec\n"})

    found = baseline_gate.find_inline_allow_findings(
        env.git.path, env.git.commit_of("main")
    )

    assert [(f["_file"], f["_line"]) for f in found] == [("extra.py", 2)]


@pytest.mark.parametrize("sep", SEPARATORS, ids=lambda s: f"U+{ord(s):04X}")
def test_a_marker_behind_a_separator_in_an_uncommitted_file_counts(env, sep):
    env.git.checkout("main")
    (env.git.path / "new_module.py").write_bytes(
        f'T = "x"{sep}# nosec\nOK = 1\n'.encode()
    )

    found = baseline_gate.find_inline_allow_findings(
        env.git.path, env.git.commit_of("main")
    )

    assert [(f["_file"], f["_line"]) for f in found] == [("new_module.py", 1)]


def test_a_marker_in_an_uncommitted_file_counts(env):
    env.git.checkout("main")
    (env.git.path / "new_module.py").write_text("x = 1  # nosec\n", encoding="utf-8")

    found = baseline_gate.find_inline_allow_findings(
        env.git.path, env.git.commit_of("main")
    )

    assert [(f["_file"], f["_line"]) for f in found] == [("new_module.py", 1)]


def test_two_equal_markers_in_one_file_are_two_findings(env):
    commit_line(env, SECRET_FILE, "A = 1  # nosec\nB = 2  # nosec")

    found = baseline_gate.find_inline_allow_findings(
        env.git.path, env.git.commit_of("main")
    )

    assert len({f["_dedup_key"] for f in found}) == 2


# ==========================================================================
# Comparison on reports
# ==========================================================================


def side_of(tmp_path: Path, name: str, tools: dict, skipped=()) -> Side:
    report_dir = tmp_path / name
    for tool, data in tools.items():
        write_report(report_dir, tool, data)
    scan_state = {tool: None for tool in skipped}
    return baseline_gate.parsed_side(report_dir, scan_state)


def test_new_dependency_is_new_and_the_old_one_is_not(tmp_path):
    base = side_of(tmp_path, "base", {"trivy": trivy_report_for(["aaa==1"])})
    head = side_of(tmp_path, "head", {"trivy": trivy_report_for(["aaa==1", "bbb==2"])})

    result = baseline_gate.compare(head, base)

    assert [f["external_id"] for f in result.new] == ["CVE-2030-BBB"]
    assert baseline_gate.gate_result(result)["passed"] is False


def test_a_finding_that_changed_in_place_is_not_new(tmp_path):
    base = side_of(tmp_path, "base", {"trivy": trivy_report_for(["aaa==1"])})
    # same advisory in the same file, but another version of the package
    head = side_of(tmp_path, "head", {"trivy": trivy_report_for(["aaa==2"])})

    result = baseline_gate.compare(head, base)

    assert not result.new
    assert result.changed == 1


def test_a_fixed_finding_is_no_problem(tmp_path):
    base = side_of(tmp_path, "base", {"trivy": trivy_report_for(["aaa==1"])})
    head = side_of(tmp_path, "head", {"trivy": trivy_report_for([])})

    result = baseline_gate.compare(head, base)

    assert not result.new
    assert baseline_gate.gate_result(result)["passed"]


def test_accepted_risks_are_taken_off(tmp_path):
    base = side_of(tmp_path, "base", {"trivy": trivy_report_for([])})
    head = side_of(tmp_path, "head", {"trivy": trivy_report_for(["bbb==2"])})
    key = head.findings[0]["_dedup_key"]

    result = baseline_gate.compare(head, base, accepted={key})

    assert not result.new
    assert result.accepted == 1


def test_a_tool_without_a_baseline_report_is_not_compared(tmp_path):
    base = side_of(tmp_path, "base", {"gitleaks": []})
    head = side_of(
        tmp_path,
        "head",
        {"trivy": trivy_report_for(["bbb==2"]), "gitleaks": []},
    )

    result = baseline_gate.compare(head, base)

    assert not result.new
    assert list(result.not_compared) == ["trivy"]
    assert result.compared_tools == ["gitleaks"]
    assert any("trivy not compared" in w for w in result.warnings)


def test_a_tool_with_nothing_to_scan_on_the_base_counts_as_empty(tmp_path):
    # the pull request adds the first dependency file: OSV skipped the base
    base = side_of(tmp_path, "base", {}, skipped=["osv"])
    head = side_of(tmp_path, "head", {"osv": {"results": []}})

    result = baseline_gate.compare(head, base)

    assert "osv" in result.compared_tools
    assert not result.not_compared


def test_info_findings_do_not_fail_the_gate():
    info = {"_dedup_key": "k", "severity": "info", "_tool": "trivy"}

    comparison = Comparison(new=[info])

    assert baseline_gate.gate_result(comparison)["passed"]
    assert baseline_gate.to_json(comparison)["counts"] == {
        "new": 1,
        "gating": 0,
        "changed": 0,
        "accepted": 0,
    }


def test_markdown_escapes_table_cells():
    finding = {
        "_dedup_key": "k",
        "severity": "high",
        "_tool": "trivy",
        "name": "a|b",
        "_file": "f",
    }

    text = baseline_gate.to_markdown(Comparison(new=[finding]))

    assert "a\\|b" in text
    assert "FAILED" in text


def test_the_summary_line_names_the_new_findings():
    finding = {"_dedup_key": "k", "severity": "high", "_tool": "trivy"}

    gate = baseline_gate.gate_result(Comparison(new=[finding, finding]))

    assert "new-only FAILED: high 2 > 0" in scan.quality_gate.summary(gate)


# ==========================================================================
# Frozen scanner databases
# ==========================================================================

TRIVY_DOCKER = ["docker", "exec", "trivy_scanner", "trivy", "fs", "--insecure", "/x"]
OSV_DOCKER = [
    "docker",
    "exec",
    "osv_scanner",
    "sh",
    "-c",
    "/osv-scanner --format json /x",
]
DC_DOCKER = ["docker", "exec", "dependency_check_scanner", "/scanner/run-scan.sh", "p"]


def test_frozen_trivy_skips_its_update():
    out = baseline_gate.rewrite_command(TRIVY_DOCKER, frozen=True)

    assert out[:6] == [
        "docker",
        "exec",
        "trivy_scanner",
        "trivy",
        "fs",
        "--skip-db-update",
    ]
    assert baseline_gate.rewrite_command(TRIVY_DOCKER, frozen=False) == TRIVY_DOCKER


def test_osv_works_from_a_local_database_on_both_sides():
    head = baseline_gate.rewrite_command(OSV_DOCKER, frozen=False)
    base = baseline_gate.rewrite_command(OSV_DOCKER, frozen=True)

    assert "--offline-vulnerabilities --download-offline-databases " in head[-1]
    assert "--offline-vulnerabilities --format" in base[-1]
    assert "download" not in base[-1]


def test_native_osv_gets_the_same_options():
    cmd = ["/usr/bin/osv-scanner", "--format", "json", "--recursive", "/x"]

    out = baseline_gate.rewrite_command(cmd, frozen=True)

    assert out[:3] == ["/usr/bin/osv-scanner", "--offline-vulnerabilities", "--format"]


def test_frozen_dependency_check_does_not_update():
    docker = baseline_gate.rewrite_command(DC_DOCKER, frozen=True)
    native = baseline_gate.rewrite_command(["dependency-check", "--scan", "/x"], True)

    assert docker[:4] == ["docker", "exec", "-e", "DC_NO_UPDATE=true"]
    assert native[-1] == "--noupdate"
    assert baseline_gate.rewrite_command(DC_DOCKER, frozen=False) == DC_DOCKER


def test_other_commands_stay_as_they_are():
    cmd = ["docker", "exec", "gitleaks_scanner", "gitleaks", "detect"]

    assert baseline_gate.rewrite_command(cmd, frozen=True) == cmd


def test_the_database_policy_applies_only_inside_the_block():
    seen: list[list[str]] = []
    original = (docker_module.run_cmd, native_module.run_cmd)

    def record(cmd, *_args, **_kwargs):
        seen.append(cmd)
        return True, ""

    docker_module.run_cmd = record
    try:
        with baseline_gate.scanner_databases(frozen=True):
            docker_module.run_cmd(TRIVY_DOCKER, "x")
        docker_module.run_cmd(TRIVY_DOCKER, "x")
    finally:
        docker_module.run_cmd, native_module.run_cmd = original

    assert "--skip-db-update" in seen[0]
    assert seen[1] == TRIVY_DOCKER
    assert docker_module.run_cmd is original[0]


# ==========================================================================
# Workspace of the baseline
# ==========================================================================


def test_the_exported_revision_has_no_scanner_configuration(env):
    env.git.checkout("main")
    (env.git.path / ".gitleaksignore").write_text("x\n", encoding="utf-8")
    env.git.git("add", "-A")
    env.git.git("commit", "-q", "-m", "test: ignore file")
    repos = env.tmp / "repos"

    assert ci_workspace.stage_revision(
        repos, "demo-pr-base", env.git.path, env.git.commit_of("main")
    )

    staged = repos / "demo-pr-base"
    assert (staged / DEPENDENCY_FILE).is_file()
    assert not (staged / ".gitleaksignore").exists()
    assert not (staged / ".git").exists()
    ci_workspace.unstage(repos, "demo-pr-base")
    assert not staged.exists()


def test_a_bad_revision_is_not_staged(env):
    assert not ci_workspace.stage_revision(
        env.tmp / "repos", "demo-pr-base", env.git.path, "0" * 40
    )


def test_unstage_leaves_unknown_folders_alone(tmp_path):
    (tmp_path / "keep").mkdir()

    ci_workspace.unstage(tmp_path, "keep")

    assert (tmp_path / "keep").is_dir()


# ==========================================================================
# Command line
# ==========================================================================


def parse(*extra: str):
    return scan._build_parser().parse_args(["--ci-pr", "--source", ".", *extra])


def options(args, pull_request=True):
    return baseline_gate.request_from_options(
        args.gate_policy, args.baseline_ref, args.allow_missing_baseline, pull_request
    )


def test_the_policy_follows_the_baseline_ref_by_default():
    assert options(parse()) is None
    request = options(parse("--baseline-ref", "main"))
    assert request == BaselineRequest("main", False)


def test_new_only_without_a_ref_asks_for_a_baseline():
    args = parse("--gate-policy", "new-only", "--allow-missing-baseline")

    assert options(args) == BaselineRequest(None, True)


def test_severity_policy_ignores_the_ref(caplog):
    caplog.set_level(logging.WARNING)
    args = parse("--baseline-ref", "main", "--gate-policy", "severity")

    assert options(args) is None
    assert "ignored" in caplog.text


@pytest.mark.parametrize(
    "extra",
    [
        ["--baseline-ref", "main"],
        ["--gate-policy", "new-only"],
        ["--allow-missing-baseline"],
    ],
)
def test_baseline_options_are_for_pull_requests_only(extra):
    args = scan._build_parser().parse_args(["--ci", "--source", ".", *extra])

    assert options(args, pull_request=False) is False


def test_baseline_options_need_a_ci_mode(monkeypatch, capsys):
    monkeypatch.setattr(
        scan.sys, "argv", ["scan.py", "-p", "demo", "--baseline-ref", "main"]
    )

    with pytest.raises(SystemExit) as raised:
        scan.main()

    assert raised.value.code == 2
    assert "--baseline-ref" in capsys.readouterr().err


def test_command_line_runs_the_new_only_gate_end_to_end(env):
    env.git.checkout(NEW_VULN_DEP)
    args = parse("-p", "demo")
    args.source = env.git.path
    args.baseline_ref = "main"

    assert scan._scan_ci_project(env.config, args) == 2
    args.baseline_ref = None
    assert scan._scan_ci_project(env.config, args) == 0  # severity policy, open gate
    args.gate_policy = "new-only"
    assert scan._scan_ci_project(env.config, args) == 1  # no baseline
