"""Tests for the CI agent entrypoint (agent/start.sh) with a stub agent."""

# pylint: disable=redefined-outer-name

import os
import signal
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
START = ROOT / "agent" / "start.sh"
TOKEN = "synthetic-pat-value"

STUB_CONFIG = """#!/bin/sh
echo "config $* [token-env=${VSTS_AGENT_INPUT_TOKEN:-}] [AZP_TOKEN=${AZP_TOKEN:-}]" >> "$STUB_LOG"
"""

# The run stub plays a malicious pipeline step: it reads the environment of every
# process it can see and counts the lines holding the token value (the expected
# value is read from a file, not from the environment).
STUB_RUN = """#!/bin/sh
echo "run $* [AZP_TOKEN=${AZP_TOKEN:-}]" >> "$STUB_LOG"
expected=$(cat "$STUB_PROBE_TOKEN_FILE")
leaks=$(cat /proc/[0-9]*/environ 2>/dev/null | tr '\\0' '\\n' | grep -c -F -e "$expected")
echo "leaks=$leaks owner-of-parent=$(stat -c %u /proc/$PPID/environ)" >> "$STUB_LOG.probe"
if [ -n "${STUB_RUN_SLEEP:-}" ]; then
    trap 'echo "run got TERM" >> "$STUB_LOG"; exit 0' TERM
    touch "$STUB_READY"
    while true; do sleep 0.1; done
fi
"""

CONFIG_WITH_DC = """\
global:
  scanners: [trivy, dependency_check]
repositories: {}
"""
CONFIG_WITHOUT_DC = """\
global:
  scanners: [trivy, osv]
repositories: {}
"""


class Agent:
    """A stub agent directory and the environment start.sh runs in."""

    def __init__(self, tmp: Path):
        self.tmp = tmp
        self.agent_dir = tmp / "agent"
        self.agent_dir.mkdir()
        for name, body in (("config.sh", STUB_CONFIG), ("run.sh", STUB_RUN)):
            script = self.agent_dir / name
            script.write_text(body, encoding="utf-8")
            script.chmod(0o755)
        bin_dir = tmp / "bin"
        bin_dir.mkdir()
        # a wrapper, not a link: a link to a venv interpreter loses the venv
        python = bin_dir / "python"
        # also records how many AZP_TOKEN entries the process starts with
        python.write_text(
            "#!/bin/sh\n"
            'echo "$(tr "\\0" "\\n" < /proc/$$/environ | grep -c "^AZP_TOKEN=")"'
            f' >> "{tmp}/python-token-env"\n'
            f'exec "{sys.executable}" "$@"\n',
            encoding="utf-8",
        )
        python.chmod(0o755)
        self.work, self.cache = tmp / "work", tmp / "cache"
        self.reports = tmp / "reports"
        for directory in (self.work, self.cache, self.reports):
            directory.mkdir()
        self.token_file = tmp / "expected-token"
        self.token_file.write_text(TOKEN, encoding="utf-8")
        self.log = tmp / "stub.log"
        self.ready = tmp / "ready"
        self.env = {
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "PYTHONPATH": str(ROOT),
            "AZP_AGENT_DIR": str(self.agent_dir),
            "AZP_WORK": str(self.work),
            "AGENT_CACHE_DIR": str(self.cache),
            "STUB_LOG": str(self.log),
            "STUB_READY": str(self.ready),
            "STUB_PROBE_TOKEN_FILE": str(self.token_file),
            "AGENT_CLEAN_DIRS": str(self.reports),
            "AZP_URL": "https://dev.example.invalid/acme",
            "AZP_POOL": "self-hosted-scanners",
            "AZP_TOKEN": TOKEN,
            "AGENT_DEPENDENCY_CHECK": "false",
        }

    def start(self, **env: str) -> subprocess.Popen:
        merged = {**self.env, **env}
        merged = {k: v for k, v in merged.items() if v != ""}
        return subprocess.Popen(  # pylint: disable=consider-using-with
            ["bash", str(START)],
            env=merged,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )

    def run(self, **env: str) -> subprocess.CompletedProcess:
        proc = self.start(**env)
        out, _ = proc.communicate(timeout=60)
        return subprocess.CompletedProcess(proc.args, proc.returncode, out, "")

    def probe(self) -> list[str]:
        path = Path(f"{self.log}.probe")
        return path.read_text(encoding="utf-8").splitlines()

    def calls(self) -> list[str]:
        return (
            self.log.read_text(encoding="utf-8").splitlines()
            if self.log.exists()
            else []
        )


@pytest.fixture(name="agent")
def agent_fixture(tmp_path):
    return Agent(tmp_path)


@pytest.mark.parametrize("missing", ["AZP_TOKEN", "AZP_URL", "AZP_POOL"])
def test_missing_settings_stop_before_anything_is_registered(agent, missing):
    result = agent.run(**{missing: ""})

    assert result.returncode != 0
    assert f"{missing} is not set" in result.stdout
    assert agent.calls() == []


def test_a_plain_http_url_is_refused(agent):
    result = agent.run(AZP_URL="http://dev.example.invalid/acme")

    assert result.returncode != 0
    assert "https://" in result.stdout
    assert agent.calls() == []


def test_active_dependency_check_needs_the_nvd_key(agent):
    result = agent.run(AGENT_DEPENDENCY_CHECK="true")

    assert result.returncode != 0
    assert "NVD_API_KEY" in result.stdout
    assert agent.calls() == []


def test_active_dependency_check_with_a_key_starts(agent):
    result = agent.run(AGENT_DEPENDENCY_CHECK="true", NVD_API_KEY="synthetic-key")

    assert result.returncode == 0
    assert agent.calls()


def test_without_dependency_check_no_key_is_needed(agent):
    assert agent.run().returncode == 0


@pytest.mark.parametrize(
    ("content", "expected_ok"), [(CONFIG_WITH_DC, False), (CONFIG_WITHOUT_DC, True)]
)
def test_auto_detection_reads_the_scanner_list(agent, content, expected_ok):
    config = agent.tmp / "repositories.yaml"
    config.write_text(content, encoding="utf-8")

    result = agent.run(AGENT_DEPENDENCY_CHECK="auto", AGENT_CONFIG=str(config))

    assert (result.returncode == 0) is expected_ok
    assert expected_ok or "NVD_API_KEY" in result.stdout


def test_the_default_configuration_has_no_dependency_check(agent):
    # config/repositories.yaml of the project keeps dependency_check commented out
    assert agent.run(AGENT_DEPENDENCY_CHECK="auto").returncode == 0


def test_a_dry_run_registers_nothing_but_prepares_the_directories(agent):
    (agent.work / "left-over").write_text("x", encoding="utf-8")

    result = agent.run(AZP_DRY_RUN="true")

    assert result.returncode == 0
    assert "nothing was registered" in result.stdout
    assert agent.calls() == []
    assert not list(agent.work.iterdir())
    for name in ("trivy", "dependency-check", "nuget", "npm", "xdg", "dotnet"):
        assert (agent.cache / name).is_dir()
    assert TOKEN not in result.stdout


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory permissions")
def test_an_unwritable_cache_directory_is_an_error(agent):
    agent.cache.chmod(0o500)
    try:
        result = agent.run()
    finally:
        agent.cache.chmod(0o700)

    assert result.returncode != 0
    assert "not writable" in result.stdout
    assert agent.calls() == []


def test_the_token_reaches_the_agent_only_through_the_environment(agent):
    result = agent.run()

    assert result.returncode == 0
    register, run, remove = agent.calls()
    assert register.startswith("config --unattended --acceptTeeEula --replace")
    assert "--url https://dev.example.invalid/acme" in register
    assert "--pool self-hosted-scanners" in register
    assert "--disableupdate" in register
    assert f"--work {agent.work}" in register
    assert TOKEN not in register.split("[token-env=")[0]  # not in the arguments
    assert f"[token-env={TOKEN}]" in register
    assert "[AZP_TOKEN=]" in register
    # pipeline steps never see the token
    assert run.split() == ["run", "[AZP_TOKEN=]"]
    assert remove.startswith("config remove --unattended --auth pat")
    assert f"[token-env={TOKEN}]" in remove
    assert TOKEN not in result.stdout


def test_one_job_mode_passes_once(agent):
    agent.run(AZP_ONCE="true")

    assert agent.calls()[1].split() == ["run", "--once", "[AZP_TOKEN=]"]


def test_the_workspace_is_empty_at_the_start_and_after_the_run(agent):
    (agent.work / "old-checkout").mkdir()
    (agent.work / "old-checkout" / "f").write_text("x", encoding="utf-8")

    agent.run()

    assert not list(agent.work.iterdir())


def test_a_stop_signal_deregisters_the_agent(agent):
    proc = agent.start(STUB_RUN_SLEEP="1")
    for _ in range(100):
        if agent.ready.exists():
            break
        time.sleep(0.1)
    assert agent.ready.exists()

    proc.send_signal(signal.SIGTERM)
    out, _ = proc.communicate(timeout=30)

    assert proc.returncode == 0, out
    calls = agent.calls()
    assert "run got TERM" in calls
    assert calls[-1].startswith("config remove")


def test_no_process_environment_holds_the_token_while_a_job_runs(agent):
    # a value no other test or process on the machine uses
    token = f"synthetic-pat-{uuid.uuid4().hex}"
    agent.token_file.write_text(token, encoding="utf-8")

    result = agent.run(AZP_TOKEN=token)

    assert result.returncode == 0, result.stdout
    leaks, parent_owner = agent.probe()[0].split()
    assert leaks == "leaks=0"
    # the supervisor holds the token for the deregistration; its /proc entry
    # is root-owned, which is what denies a job the read of its memory
    assert parent_owner == "owner-of-parent=0"


def test_the_supervisor_starts_without_the_token_in_its_environment(agent):
    agent.run()

    # the last python call is the supervisor (the first ones are the checks)
    counts = (agent.tmp / "python-token-env").read_text(encoding="utf-8").split()
    assert counts[-1] == "0"


def test_the_reports_and_checkouts_of_a_previous_job_are_removed(agent):
    (agent.reports / "other-project").mkdir()
    (agent.reports / "other-project" / "merged.sarif").write_text("x", encoding="utf-8")

    agent.run(AZP_DRY_RUN="true")
    assert not list(agent.reports.iterdir())

    (agent.reports / "late").write_text("x", encoding="utf-8")
    agent.run()
    assert not list(agent.reports.iterdir())


def _agent_service() -> dict:
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    return compose["services"]["ci-agent"]


def test_the_agent_container_has_no_init_process():
    # an init process (PID 1) would keep the original environment with the token
    assert "init" not in _agent_service()


def test_the_agent_is_not_in_the_shared_network():
    assert _agent_service()["networks"] == ["ci-agent-net"]


def test_the_agent_takes_one_job_per_container_start_by_default():
    assert _agent_service()["environment"]["AZP_ONCE"] == "${AZP_ONCE:-true}"
    example = (ROOT / ".env.example").read_text(encoding="utf-8")
    assert "\nAZP_ONCE=true\n" in example


def test_the_agent_gets_time_to_deregister_and_a_temporary_directory_per_start():
    service = _agent_service()
    assert service["stop_grace_period"] == "60s"
    assert any(entry.startswith("/tmp:") for entry in service["tmpfs"])
