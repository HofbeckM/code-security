"""
The build runs code of the scanned repository with the user of the scan.

These tests start the real scan entry point in a child process, with a build
command that searches ``/proc`` for the token, and check that it finds nothing
(environment and memory of every readable process); a control process holding the
same dummy value proves that the probe can see what it is meant to see.
"""

# The tests call internals of the scan entry point.
# pylint: disable=protected-access,import-outside-toplevel

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from scripts import secret_inputs

ROOT = Path(__file__).resolve().parent.parent
DUMMY = "dummy-not-a-secret-0123456789abcdef0123456789"

PROBE = """\
import json, os, subprocess, sys, time

out, needle_file, stop_pid, canary = sys.argv[1:5]
needle = open(needle_file, "rb").read().strip()
me, stop_pid, canary = os.getpid(), int(stop_pid), int(canary)


def parent(pid):
    with open(f"/proc/{pid}/stat") as stream:
        return int(stream.read().rpartition(")")[2].split()[1])


chain, pid = [], me
while pid > 1 and pid != stop_pid:
    chain.append(pid)
    pid = parent(pid)
chain = [p for p in chain if p != me] + [canary]
# Control for the memory search: a child of this probe (so even a strict ptrace
# policy allows reading it) that holds the value only in its memory.
holder = subprocess.Popen(
    [sys.executable, "-c", "import sys, time; x = sys.stdin.read(); time.sleep(60)"],
    stdin=subprocess.PIPE,
)
holder.stdin.write(needle)
holder.stdin.close()
time.sleep(1)


def in_memory(pid):
    try:
        maps = open(f"/proc/{pid}/maps").read().splitlines()
        fd = os.open(f"/proc/{pid}/mem", os.O_RDONLY)
    except OSError:
        return False
    try:
        for line in maps:
            span, perms = line.split()[:2]
            if not perms.startswith("rw"):
                continue
            start, end = (int(x, 16) for x in span.split("-"))
            if end - start > 256 << 20:
                continue
            try:
                if needle in os.pread(fd, end - start, start):
                    return True
            except OSError:
                continue
    finally:
        os.close(fd)
    return False


result = {"environ": [], "mem": [], "scanned": 0}
for name in os.listdir("/proc"):
    if not name.isdigit() or int(name) == me:
        continue
    try:
        with open(f"/proc/{name}/environ", "rb") as stream:
            result["scanned"] += 1
            if needle in stream.read():
                result["environ"].append(int(name))
    except OSError:
        pass
for pid in chain:
    if in_memory(pid):
        result["mem"].append(pid)
result["chain"] = chain
result["control_mem"] = in_memory(holder.pid)
holder.kill()
with open(out, "w") as stream:
    json.dump(result, stream)
"""

DRIVER = """\
import sys
from pathlib import Path

sys.path.insert(0, {root!r})
from scripts import scan, scanners

base = Path({base!r})
for module in (scan, scanners):
    module.REPORTS_DIR = base / "reports"
    module.REPOS_DIR = base / "repos"
sys.argv = ["scan.py", *sys.argv[1:]]
scan.main()
"""


@pytest.fixture(name="run_scan")
def run_scan_fixture(tmp_path):
    """Runs ``scan.py --ci-pr`` with a probing build; returns the probe result."""
    stub_bin = tmp_path / "bin"
    stub_bin.mkdir()
    sonar_scanner = stub_bin / "sonar-scanner"
    sonar_scanner.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    sonar_scanner.chmod(0o755)
    (tmp_path / "probe.py").write_text(PROBE, encoding="utf-8")
    (tmp_path / "driver.py").write_text(
        DRIVER.format(root=str(ROOT), base=str(tmp_path)), encoding="utf-8"
    )
    (tmp_path / "needle").write_text(DUMMY, encoding="utf-8")
    (tmp_path / "config.yaml").write_text(
        "global:\n  scanners: [sonarqube]\n", encoding="utf-8"
    )
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    canary_env = {**os.environ, "CANARY_SECRET": DUMMY}
    canary = subprocess.Popen(  # pylint: disable=consider-using-with
        [sys.executable, "-c", "import time; time.sleep(120)"],
        env=canary_env,
    )

    def run(secret_env: dict[str, str], extra_args=()) -> dict:
        probe_out = tmp_path / "probe.json"
        env = {
            "PATH": f"{stub_bin}{os.pathsep}{os.environ['PATH']}",
            "HOME": str(tmp_path),
            "SCAN_EXECUTOR": "native",
            "SONAR_HOST_URL": "http://sonar.invalid",
            **secret_env,
        }
        command = " ".join(
            [
                sys.executable,
                str(tmp_path / "probe.py"),
                str(probe_out),
                str(tmp_path / "needle"),
                str(os.getpid()),
                str(canary.pid),
            ]
        )
        done = subprocess.run(
            [
                sys.executable,
                str(tmp_path / "driver.py"),
                "--ci-pr",
                "--config",
                str(tmp_path / "config.yaml"),
                "--source",
                str(checkout),
                "-p",
                "demo",
                "--scanner",
                "sonarqube",
                "--build-profile",
                "cli",
                "--build-command",
                command,
                "--allow-missing-baseline",
                *extra_args,
            ],
            env=env,
            cwd=tmp_path,
            check=False,
            timeout=300,
            capture_output=True,
        )
        assert probe_out.is_file(), done.stdout.decode()[-1500:]
        return json.loads(probe_out.read_text(encoding="utf-8"))

    yield run, canary
    canary.kill()
    canary.wait()


def test_probe_sees_a_process_that_holds_the_value(run_scan):
    """Control: the probe is not blind (environment of a peer, memory of a child)."""
    run, canary = run_scan
    result = run({"SONAR_TOKEN": "other-synthetic-token"})
    assert canary.pid in result["environ"]
    assert result["control_mem"]


def test_token_from_a_file_is_in_no_readable_environment_or_memory(run_scan, tmp_path):
    run, canary = run_scan
    token_file = tmp_path / "sonar-token"
    token_file.write_text(DUMMY, encoding="utf-8")
    token_file.chmod(0o600)

    result = run({"SONAR_TOKEN_FILE": str(token_file)})

    assert [p for p in result["environ"] if p != canary.pid] == []
    assert result["control_mem"]
    assert [p for p in result["mem"] if p != canary.pid] == []
    assert not token_file.exists(), "the file is deleted after reading"


def test_token_in_the_environment_is_hidden_from_the_build_as_well(
    run_scan,
):
    """The scan process is undumpable: its own environment block is closed."""
    run, canary = run_scan
    result = run({"SONAR_TOKEN": DUMMY})
    # the launching process of this test holds nothing; only the control does
    assert [p for p in result["environ"] if p != canary.pid] == []
    assert [p for p in result["mem"] if p != canary.pid] == []


# --------------------------------------------------------------------------
# Secret files
# --------------------------------------------------------------------------


@pytest.fixture(name="clean_env")
def clean_env_fixture(monkeypatch):
    for name in secret_inputs.SECRET_NAMES:
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(f"{name}_FILE", raising=False)


def private_file(path: Path, text: str, mode: int = 0o600) -> Path:
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)
    return path


@pytest.mark.usefixtures("clean_env")
def test_name_file_variables_are_read_deleted_and_removed(tmp_path, monkeypatch):
    token = private_file(tmp_path / "t", f"{DUMMY}\n")
    monkeypatch.setenv("SONAR_TOKEN_FILE", str(token))

    assert secret_inputs.load() == ["SONAR_TOKEN"]

    assert os.environ["SONAR_TOKEN"] == DUMMY
    assert "SONAR_TOKEN_FILE" not in os.environ
    assert not token.exists()


@pytest.mark.usefixtures("clean_env")
def test_secrets_file_holds_name_value_lines(tmp_path, monkeypatch):
    path = private_file(
        tmp_path / "s", f"# comment\nSONAR_TOKEN={DUMMY}\nNVD_API_KEY=abc\n"
    )

    assert secret_inputs.load(path) == ["NVD_API_KEY", "SONAR_TOKEN"]

    assert os.environ["NVD_API_KEY"] == "abc" and not path.exists()
    monkeypatch.delenv("SONAR_TOKEN")
    monkeypatch.delenv("NVD_API_KEY")


@pytest.mark.parametrize(
    ("text", "mode"),
    [
        ("SONAR_TOKEN=x\n", 0o644),
        ("SONAR_TOKEN=x\n", 0o640),
        ("PATH=/evil\n", 0o600),
        ("no separator\n", 0o600),
    ],
)
@pytest.mark.usefixtures("clean_env")
def test_unsafe_secret_files_are_refused(tmp_path, text, mode):
    path = private_file(tmp_path / "s", text, mode)
    with pytest.raises(secret_inputs.SecretInputError):
        secret_inputs.load(path)


@pytest.mark.usefixtures("clean_env")
def test_symlink_and_missing_file_are_refused(tmp_path):
    target = private_file(tmp_path / "real", "SONAR_TOKEN=x\n")
    link = tmp_path / "link"
    link.symlink_to(target)
    for path in (link, tmp_path / "missing"):
        with pytest.raises(secret_inputs.SecretInputError):
            secret_inputs.load(path)


@pytest.mark.usefixtures("clean_env")
def test_scan_stops_with_exit_1_on_a_bad_secrets_file(tmp_path, capsys):
    from scripts import scan

    args = scan._build_parser().parse_args(
        ["--ci-pr", "--secrets-file", str(tmp_path / "missing")]
    )
    with pytest.raises(SystemExit) as stop:
        scan.harden_process(args)
    assert stop.value.code == 1
    capsys.readouterr()


def test_secrets_file_option_needs_a_ci_mode(monkeypatch, capsys):
    from scripts import scan

    monkeypatch.setattr(sys, "argv", ["scan.py", "-p", "demo", "--secrets-file", "x"])
    with pytest.raises(SystemExit):
        scan.main()
    assert "--secrets-file need --ci or --ci-pr" in capsys.readouterr().err
