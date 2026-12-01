"""Tests for the build profile (scripts/build_profile.py and the native Sonar step).

The programs involved are stub scripts on a temporary PATH that record their
arguments, working directory and environment; nothing is analyzed for real.
"""

# The tests reach into module internals.
# pylint: disable=protected-access,redefined-outer-name

import contextlib
import os
import re
import signal
import stat
import subprocess
import time
from pathlib import Path

import pytest

from scripts import build_profile as profiles
from scripts import process_guard, scan, scanners
from scripts.config_manager import ConfigManager, RepositoryConfig, load_project_file
from scripts.executors.docker import DockerExecutor
from scripts.executors.native import NativeExecutor
from tests import test_ci_modes as ci_modes

TOKEN = "synthetic-sonar-token-0123"
SECRET_ENV = {
    "SONAR_TOKEN": TOKEN,
    "DEFECTDOJO_API_KEY": "synthetic-dd-key",
    "DEFECTDOJO_READ_API_KEY": "synthetic-dd-read-key",
    "FARADAY_PASSWORD": "synthetic-faraday-pass",
    "GITHUB_TOKEN": "synthetic-gh-token",
    "NVD_API_KEY": "synthetic-nvd-key",
    "AZP_TOKEN": "synthetic-azp-token",
    "SYSTEM_ACCESSTOKEN": "synthetic-system-token",
    "MY_DEPLOY_SECRET": "synthetic-secret",
}

# Records "<name> <argv...>" and the environment of every stub in one log.
RECORDER = """\
#!/bin/sh
{
  printf 'CALL %s' "$(basename "$0")"
  for arg in "$@"; do printf ' [%s]' "$arg"; done
  printf '\\n'
  printf 'CWD %s\\n' "$(pwd)"
  env | sed 's/^/ENV /'
  printf 'END\\n'
} >> "{log}"
{body}
"""


@pytest.fixture(name="stubs")
def stubs_fixture(tmp_path, monkeypatch):
    """Stub programs on PATH; ``stubs.add(name, body)`` creates one."""
    bin_dir = tmp_path / "stub-bin"
    bin_dir.mkdir()
    log = tmp_path / "stub.log"
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    for name, value in SECRET_ENV.items():
        monkeypatch.setenv(name, value)

    def add(name: str, body: str = "exit 0") -> Path:
        path = bin_dir / name
        path.write_text(
            RECORDER.replace("{log}", str(log)).replace("{body}", body),
            encoding="utf-8",
        )
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
        return path

    def blocks() -> list[dict]:
        """One entry per recorded call: name, argv text, cwd, environment."""
        if not log.exists():
            return []
        result: list[dict] = []
        current: dict = {}
        for line in log.read_text(encoding="utf-8").splitlines():
            if line.startswith("CALL "):
                current = {"call": line[5:], "env": {}, "cwd": ""}
            elif line.startswith("CWD "):
                current["cwd"] = line[4:]
            elif line.startswith("ENV "):
                name, _, value = line[4:].partition("=")
                current["env"][name] = value
            elif line == "END":
                result.append(current)
        return result

    def names() -> list[str]:
        return [block["call"].split(" ")[0] for block in blocks()]

    return type(
        "Stubs",
        (),
        {
            "add": staticmethod(add),
            "blocks": staticmethod(blocks),
            "names": staticmethod(names),
            "log": log,
        },
    )


@pytest.fixture(name="repo_path")
def repo_path_fixture(tmp_path) -> Path:
    path = tmp_path / "checkout"
    (path / "src").mkdir(parents=True)
    return path


def sonar(executor_args=None, **kwargs):
    """Native Sonar step with a profile; returns (ok, output)."""
    return NativeExecutor().sonarqube(
        "demo",
        kwargs.pop("repo_path"),
        "demo-key",
        "http://sonar.test",
        TOKEN,
        60,
        **(executor_args or {}),
        **kwargs,
    )


def dotnet(command="buildstub", **extra) -> profiles.BuildProfile:
    return profiles.make_profile("dotnet", command, **extra)


# ==========================================================================
# Parsing and validation
# ==========================================================================


def test_profile_from_mapping_and_string_command_is_split_without_a_shell():
    profile = profiles.parse_build_profile(
        {"type": "cli", "command": "make 'build all' -j4", "working_dir": "src"}
    )
    assert profile.kind == "cli"
    assert profile.command == ("make", "build all", "-j4")
    assert profile.working_dir == "src"
    assert profile.timeout == profiles.DEFAULT_BUILD_TIMEOUT


@pytest.mark.parametrize(
    "data",
    [
        "make",
        {"type": "maven", "command": ["mvn"]},
        {"type": "cli"},
        {"type": "cli", "command": []},
        {"type": "cli", "command": [""]},
        {"type": "cli", "command": [1, 2]},
        {"type": "cli", "command": "make 'unclosed"},
        {"type": "cli", "command": ["make"], "working_dir": "/etc"},
        {"type": "cli", "command": ["make"], "working_dir": "../outside"},
        {"type": "cli", "command": ["make"], "working_dir": "a/../../b"},
        {"type": "cli", "command": ["make"], "timeout": 0},
        {"type": "cli", "command": ["make"], "timeout": 10**6},
        {"type": "cli", "command": ["make"], "timeout": "5"},
        {"type": "cli", "command": ["make"], "quality_gate": "lenient"},
    ],
)
def test_malformed_profiles_are_rejected(data):
    with pytest.raises(profiles.BuildProfileError):
        profiles.parse_build_profile(data)


def test_command_with_shell_syntax_stays_literal(stubs, repo_path, tmp_path):
    stubs.add("echoargs")
    marker = tmp_path / "pwned"
    command = ["echoargs", f"$(touch {marker})", f"; touch {marker}", "`id`", "a|b"]

    ok, _ = profiles.run_build(profiles.make_profile("cli", command), repo_path)

    assert ok
    assert not marker.exists()
    call = stubs.blocks()[0]["call"]
    assert f"[$(touch {marker})]" in call and "[`id`]" in call and "[a|b]" in call


# ==========================================================================
# Environment of the build
# ==========================================================================


def test_build_environment_keeps_the_allowlist_and_drops_credentials():
    base = {
        "PATH": "/usr/bin",
        "HOME": "/home/agent",
        "LANG": "C.UTF-8",
        "LC_ALL": "C",
        "DOTNET_ROOT": "/opt/dotnet",
        "NUGET_PACKAGES": "/cache/nuget",
        "NUGET_TOKEN": "x",
        "JAVA_HOME": "/opt/jdk",
        "UNLISTED": "x",
        "GIT_ASKPASS": "x",
        **SECRET_ENV,
    }

    scrubbed = profiles.build_environment(base)

    assert scrubbed["PATH"] == "/usr/bin" and scrubbed["HOME"] == "/home/agent"
    assert scrubbed["LC_ALL"] == "C" and scrubbed["DOTNET_ROOT"] == "/opt/dotnet"
    assert scrubbed["NUGET_PACKAGES"] == "/cache/nuget"
    assert scrubbed["JAVA_HOME"] == "/opt/jdk"
    for name in (*SECRET_ENV, "NUGET_TOKEN", "UNLISTED", "GIT_ASKPASS"):
        assert name not in scrubbed


def test_build_stub_sees_no_credentials(stubs, repo_path):
    stubs.add("buildstub")

    ok, _ = profiles.run_build(dotnet(), repo_path)

    assert ok
    env = stubs.blocks()[0]["env"]
    assert "PATH" in env
    leaked = [name for name in env if name in SECRET_ENV]
    assert not leaked
    assert not [v for v in env.values() if v in SECRET_ENV.values()]


# ==========================================================================
# Order, abort, token handling (dotnet)
# ==========================================================================


def test_dotnet_runs_begin_build_end_in_this_order(stubs, repo_path):
    for name in ("dotnet-sonarscanner", "buildstub"):
        stubs.add(name)

    ok, _ = sonar(repo_path=repo_path, build_profile=dotnet(working_dir="src"))

    assert ok
    assert stubs.names() == ["dotnet-sonarscanner", "buildstub", "dotnet-sonarscanner"]
    begin, build, end = stubs.blocks()
    assert begin["call"].startswith("dotnet-sonarscanner [begin] [/k:demo-key]")
    assert "[/d:sonar.host.url=http://sonar.test]" in begin["call"]
    assert end["call"] == "dotnet-sonarscanner [end]"
    assert build["cwd"] == str((repo_path / "src").resolve())


def test_token_goes_to_begin_and_end_only_and_never_into_argv(stubs, repo_path):
    for name in ("dotnet-sonarscanner", "buildstub"):
        stubs.add(name)

    sonar(repo_path=repo_path, build_profile=dotnet())

    begin, build, end = stubs.blocks()
    assert begin["env"]["SONAR_TOKEN"] == TOKEN
    assert end["env"]["SONAR_TOKEN"] == TOKEN
    assert "SONAR_TOKEN" not in build["env"]
    assert all(TOKEN not in block["call"] for block in (begin, build, end))
    # begin/end do not see the other credentials either
    others = set(SECRET_ENV) - {"SONAR_TOKEN"}
    for block in (begin, end):
        assert not others & set(block["env"])


def test_begin_reads_the_token_from_a_private_temporary_settings_file(
    stubs, repo_path, tmp_path
):
    seen = tmp_path / "settings-seen"
    stubs.add(
        "dotnet-sonarscanner",
        'for a in "$@"; do case "$a" in /s:*) f="${a#/s:}"; '
        f'cp "$f" "{seen}.xml"; stat -c %a "$f" > "{seen}.mode"; '
        f'echo "$f" > "{seen}.path";; esac; done',
    )
    # the build reads the settings file like the real scanner's build targets do
    stubs.add("buildstub", f'cat "$(cat "{seen}.path")" > "{seen}.during-build"')

    ok, _ = sonar(repo_path=repo_path, build_profile=dotnet())

    assert ok
    assert TOKEN not in (tmp_path / "settings-seen.during-build").read_text(
        encoding="utf-8"
    )
    assert f'<Property Name="sonar.token">{TOKEN}</Property>' in (
        tmp_path / "settings-seen.xml"
    ).read_text(encoding="utf-8")
    assert (tmp_path / "settings-seen.mode").read_text(
        encoding="utf-8"
    ).strip() == "600"
    settings = Path(
        (tmp_path / "settings-seen.path").read_text(encoding="utf-8").strip()
    )
    assert not settings.exists()  # removed after begin
    assert repo_path.resolve() not in settings.parents  # not in the checkout
    # only end carries no settings file argument
    assert "/s:" not in stubs.blocks()[2]["call"]


def test_failed_build_stops_the_run_without_end(stubs, repo_path):
    stubs.add("dotnet-sonarscanner")
    stubs.add("buildstub", "echo compile error; exit 3")

    ok, output = sonar(repo_path=repo_path, build_profile=dotnet())

    assert not ok
    assert "compile error" in output and "exit code 3" in output
    assert stubs.names() == ["dotnet-sonarscanner", "buildstub"]  # no "end"
    assert "[end]" not in stubs.log.read_text(encoding="utf-8")


def test_failed_begin_does_not_run_the_build(stubs, repo_path):
    stubs.add("dotnet-sonarscanner", "exit 1")
    stubs.add("buildstub")

    ok, _ = sonar(repo_path=repo_path, build_profile=dotnet())

    assert not ok
    assert stubs.names() == ["dotnet-sonarscanner"]


def test_dotnet_without_the_scanner_program_fails(stubs, repo_path, monkeypatch):
    stubs.add("buildstub")
    monkeypatch.setattr("scripts.executors.native.shutil.which", lambda _name: None)

    ok, output = sonar(repo_path=repo_path, build_profile=dotnet())

    assert not ok and "dotnet-sonarscanner" in output
    assert stubs.names() == []


# ==========================================================================
# cli profile
# ==========================================================================


def test_cli_runs_the_build_and_then_sonar_scanner(stubs, repo_path):
    for name in ("sonar-scanner", "buildstub"):
        stubs.add(name)

    ok, _ = sonar(
        repo_path=repo_path, build_profile=profiles.make_profile("cli", "buildstub")
    )

    assert ok
    assert stubs.names() == ["buildstub", "sonar-scanner"]
    build, scanner = stubs.blocks()
    assert "SONAR_TOKEN" not in build["env"]
    assert scanner["env"]["SONAR_TOKEN"] == TOKEN
    assert TOKEN not in scanner["call"]


def test_cli_build_failure_skips_sonar_scanner(stubs, repo_path):
    stubs.add("sonar-scanner")
    stubs.add("buildstub", "exit 1")

    ok, _ = sonar(
        repo_path=repo_path, build_profile=profiles.make_profile("cli", "buildstub")
    )

    assert not ok
    assert stubs.names() == ["buildstub"]


def test_without_a_profile_only_sonar_scanner_runs(stubs, repo_path):
    stubs.add("sonar-scanner")

    ok, _ = sonar(repo_path=repo_path)

    assert ok and stubs.names() == ["sonar-scanner"]


def test_profile_reaches_the_executor_from_the_repository_config(
    stubs, repo_path, tmp_path, monkeypatch
):
    for name in ("sonar-scanner", "buildstub"):
        stubs.add(name)
    monkeypatch.setattr(scanners, "REPOS_DIR", tmp_path)
    monkeypatch.setenv("SCAN_EXECUTOR", "native")
    (tmp_path / "demo").symlink_to(repo_path)
    repo = RepositoryConfig(
        key="demo",
        name="demo",
        build_profile=profiles.make_profile("cli", "buildstub"),
    )

    assert scanners.run_sonarqube_scan(repo)
    assert stubs.names() == ["buildstub", "sonar-scanner"]


# ==========================================================================
# Time limit, working directory, executors
# ==========================================================================


def test_build_is_killed_at_the_time_limit_with_its_children(
    stubs, repo_path, tmp_path
):
    pid_file = tmp_path / "child.pid"
    stubs.add("slowbuild", f"sleep 120 &\necho $! > {pid_file}\nsleep 120")
    profile = profiles.make_profile("cli", "slowbuild", timeout=1)

    started = time.monotonic()
    ok, output = profiles.run_build(profile, repo_path)

    assert not ok and "TIMEOUT after 1s" in output
    assert time.monotonic() - started < 20
    child = int(pid_file.read_text(encoding="utf-8"))
    for _ in range(50):
        try:
            os.kill(child, 0)
        except ProcessLookupError:
            break
        time.sleep(0.1)
    else:
        os.kill(child, signal.SIGKILL)
        pytest.fail("child process of the build survived the time limit")


def test_timeout_of_the_build_skips_end(stubs, repo_path):
    stubs.add("dotnet-sonarscanner")
    stubs.add("slowbuild", "sleep 120")

    ok, _ = sonar(repo_path=repo_path, build_profile=dotnet("slowbuild", timeout=1))

    assert not ok
    assert stubs.names() == ["dotnet-sonarscanner", "slowbuild"]


def test_working_dir_cannot_leave_the_repository(stubs, repo_path, tmp_path):
    stubs.add("buildstub")
    (tmp_path / "outside").mkdir()
    (repo_path / "link").symlink_to(tmp_path / "outside")

    ok, output = profiles.run_build(
        profiles.make_profile("cli", "buildstub", working_dir="link"), repo_path
    )

    assert not ok and "leaves the repository" in output
    assert stubs.names() == []


def test_missing_working_dir_and_missing_program_fail_cleanly(repo_path):
    ok, output = profiles.run_build(
        profiles.make_profile("cli", "buildstub", working_dir="nope"), repo_path
    )
    assert not ok and "does not exist" in output

    ok, output = profiles.run_build(
        profiles.make_profile("cli", "no-such-program-here"), repo_path
    )
    assert not ok and "no-such-program-here" in output


def test_docker_executor_refuses_a_build_profile(tmp_path, monkeypatch):
    called = []
    monkeypatch.setattr(
        "scripts.executors.docker.run_cmd", lambda *a, **k: called.append(a)
    )

    ok, output = DockerExecutor().sonarqube(
        "demo",
        tmp_path,
        "demo",
        "http://sonar.test",
        TOKEN,
        60,
        build_profile=profiles.make_profile("cli", "make"),
    )

    assert not ok and "SCAN_EXECUTOR=native" in output
    assert not called


# ==========================================================================
# Descendants that detach themselves (setsid, double fork)
# ==========================================================================

DETACH = (
    "setsid sh -c 'trap \"\" TERM; echo $$ > {pid}; while :; do sleep 1; done' &\n"
    "while [ ! -s {pid} ]; do sleep 0.05; done\n{tail}"
)
END_PROBE = (
    'if [ "$1" = end ]; then\n'
    '  if kill -0 "$(cat {pid})" 2>/dev/null; then echo alive > {alive}; fi\n'
    "fi\n"
)


def is_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    with open(f"/proc/{pid}/stat", encoding="utf-8") as stream:
        return stream.read().rpartition(")")[2].split()[0] != "Z"


@pytest.mark.parametrize("tail", ["exit 0", "sleep 120"])
def test_detached_process_is_gone_before_end_starts(stubs, repo_path, tmp_path, tail):
    """Normal end and time limit: a setsid child ignoring TERM must not survive."""
    pid_file, alive_file = tmp_path / "detached.pid", tmp_path / "alive"
    stubs.add("dotnet-sonarscanner", END_PROBE.format(pid=pid_file, alive=alive_file))
    stubs.add("build", DETACH.format(pid=pid_file, tail=tail))

    try:
        ok, _ = sonar(repo_path=repo_path, build_profile=dotnet("build", timeout=2))
    finally:
        if pid_file.exists():
            with contextlib.suppress(ProcessLookupError):
                os.kill(int(pid_file.read_text(encoding="utf-8")), signal.SIGKILL)

    assert not alive_file.exists(), "the process lived while end ran"
    assert ok is (tail == "exit 0")
    assert not is_alive(int(pid_file.read_text(encoding="utf-8")))


def test_run_build_fails_when_a_descendant_cannot_be_ended(
    stubs, repo_path, monkeypatch
):
    stubs.add("build")
    monkeypatch.setattr(process_guard, "end_descendants", lambda grace=None: [4242])

    ok, output = profiles.run_build(profiles.make_profile("cli", "build"), repo_path)

    assert not ok and "4242" in output


def test_orphans_are_found_through_the_subreaper_and_ended():
    process_guard.become_subreaper()
    subprocess.run(
        ["sh", "-c", "setsid sleep 120 </dev/null >/dev/null 2>&1 &"], check=True
    )
    found: list[int] = []
    for _ in range(50):
        found = process_guard.descendants()
        if found:
            break
        time.sleep(0.05)
    assert found, "an orphan is re-parented to this process"

    assert process_guard.end_descendants(grace=0.2) == []
    assert not any(is_alive(pid) for pid in found)


def test_build_changing_the_settings_file_stops_the_run_before_end(stubs, repo_path):
    stubs.add("dotnet-sonarscanner")
    stubs.add(
        "tamper",
        "for f in ${TMPDIR:-/tmp}/sonar-settings-*/SonarQube.Analysis.xml;"
        ' do echo x >> "$f"; done',
    )

    ok, output = sonar(repo_path=repo_path, build_profile=dotnet("tamper"))

    assert not ok and "settings file" in output
    assert stubs.names() == ["dotnet-sonarscanner", "tamper"]


# ==========================================================================
# Sources of the profile: the repository file cannot touch gate or project
# ==========================================================================

CONFIG = ci_modes.CONFIG + """\
  central:
    name: central
    url: https://example.invalid/acme/central
    build_profile: {type: cli, command: [central-build]}
"""


@pytest.fixture(name="ci")
def ci_fixture(tmp_path, monkeypatch):
    """Config plus a checkout; scan_ci is replaced by a recorder."""
    config_path = tmp_path / "repositories.yaml"
    config_path.write_text(CONFIG, encoding="utf-8")
    config = ConfigManager(config_path)
    source = tmp_path / "checkout"
    source.mkdir(exist_ok=True)
    seen: dict = {}

    def fake_scan_ci(repo, _config, mode, _source, gate, **_kwargs):
        seen.update(repo=repo, gate=gate, mode=mode)
        return {"scans": {}, "import": True, "quality_gate": {"passed": True}}

    monkeypatch.setattr(scan, "scan_ci", fake_scan_ci)
    monkeypatch.setattr(scan, "_print_summary", lambda _results: None)

    def run(*extra, file_text=None):
        if file_text is not None:
            (source / ".codeanalytics.yml").write_text(file_text, encoding="utf-8")
        args = scan._build_parser().parse_args(
            ["--ci-pr", "--source", str(source), *extra]
        )
        return scan._scan_ci_project(config, args)

    return type("Ci", (), {"run": staticmethod(run), "seen": seen, "config": config})


FILE_PROFILE = (
    "build_profile:\n  type: dotnet\n  command: [dotnet, build]\n  working_dir: src\n"
)


def test_repository_file_supplies_the_profile_but_not_the_gate(ci):
    code = ci.run(
        "-p",
        "demo",
        file_text="quality_gate: lenient\ncritical_max: 99\n" + FILE_PROFILE,
    )

    assert code == 0
    assert ci.seen["repo"].build_profile.kind == "dotnet"
    assert ci.seen["repo"].build_profile.working_dir == "src"
    assert ci.seen["gate"].name == "default"  # the file cannot pick another gate
    assert ci.seen["gate"].critical_max == 0


def test_a_profile_in_the_repository_file_cannot_rename_the_project(ci):
    ci.run("-p", "demo", file_text="project: other\n" + FILE_PROFILE)
    assert ci.seen["repo"].name == "demo"


def test_command_line_beats_central_configuration_beats_repository_file(ci):
    ci.run("-p", "demo", file_text=FILE_PROFILE)
    assert ci.seen["repo"].build_profile.command == ("dotnet", "build")

    ci.run("-p", "central", file_text=FILE_PROFILE)
    assert ci.seen["repo"].build_profile.command == ("central-build",)

    ci.run(
        "-p",
        "central",
        "--build-profile",
        "cli",
        "--build-command",
        "pipeline-build --fast",
        "--build-dir",
        "src",
        file_text=FILE_PROFILE,
    )
    profile = ci.seen["repo"].build_profile
    assert profile.command == ("pipeline-build", "--fast")
    assert profile.working_dir == "src"


@pytest.mark.parametrize(
    "extra",
    [
        ["--build-profile", "dotnet"],
        ["--build-command", "make"],
        ["--build-dir", "src"],
        ["--build-profile", "gradle"],
    ],
)
def test_incomplete_command_line_profile_exits_1(ci, extra):
    try:
        code = ci.run("-p", "demo", *extra)
    except SystemExit as exit_info:  # argparse rejects an unknown kind
        code = exit_info.code
    assert code in (1, 2)
    assert not ci.seen


def test_broken_profile_in_the_repository_file_stops_the_run(ci):
    code = ci.run(
        "-p",
        "demo",
        file_text="build_profile:\n  type: cli\n  command: []\n",
    )
    assert code == 1
    assert not ci.seen  # nothing was scanned


def test_project_file_collects_profile_errors_separately(tmp_path):
    (tmp_path / ".codeanalytics.yml").write_text(
        "build_profile: python\n", encoding="utf-8"
    )
    loaded = load_project_file(tmp_path)
    assert loaded.build_profile is None
    assert loaded.errors and "mapping" in loaded.errors[0]


def test_build_options_need_a_ci_mode(monkeypatch, capsys):
    monkeypatch.setattr(
        scan.sys, "argv", ["scan.py", "-p", "demo", "--build-command", "make"]
    )
    with pytest.raises(SystemExit) as exit_info:
        scan.main()
    assert exit_info.value.code == 2
    assert "--build-command need --ci or --ci-pr" in capsys.readouterr().err


def test_central_configuration_with_a_broken_profile_is_an_error(tmp_path):
    path = tmp_path / "repositories.yaml"
    path.write_text(
        "repositories:\n  x:\n    name: x\n    build_profile: {type: cli}\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="repository 'x'"):
        ConfigManager(path)


# ==========================================================================
# Image A: current .NET SDK and the synthetic net9.0 sample
# ==========================================================================

ROOT = Path(__file__).resolve().parent.parent


def test_agent_image_pins_the_current_dotnet_sdk_with_a_checksum():
    text = (ROOT / "agent" / "Dockerfile").read_text(encoding="utf-8")
    version = re.search(r"^ARG DOTNET_SDK_VERSION=(\S+)$", text, re.MULTILINE)
    checksum = re.search(r"^ARG DOTNET_SDK_SHA512=([0-9a-f]{128})$", text, re.MULTILINE)
    assert version and version.group(1).startswith("11.0.")
    assert checksum
    assert "fetch-verified" in text and "${DOTNET_SDK_SHA512}" in text


def test_dotnet_sample_targets_net9_and_has_no_dependencies():
    sample = ROOT / "tests" / "fixtures" / "dotnet_net9"
    project = (sample / "Demo.csproj").read_text(encoding="utf-8")
    assert "<TargetFramework>net9.0</TargetFramework>" in project
    assert "PackageReference" not in project
    loaded = load_project_file(sample)
    assert not loaded.errors and not loaded.warnings
    assert loaded.build_profile.kind == "dotnet"
    assert loaded.build_profile.command[:2] == ("dotnet", "build")
