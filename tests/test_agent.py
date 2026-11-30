"""Tests for the CI agent entrypoint (agent/start.sh) with a stub agent."""

# pylint: disable=redefined-outer-name

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
START = ROOT / "agent" / "start.sh"
TOKEN = "synthetic-pat-value"

STUB_CONFIG = """#!/bin/sh
echo "config $* [token-env=${VSTS_AGENT_INPUT_TOKEN:-}] [AZP_TOKEN=${AZP_TOKEN:-}]" >> "$STUB_LOG"
"""

STUB_RUN = """#!/bin/sh
echo "run $* [AZP_TOKEN=${AZP_TOKEN:-}]" >> "$STUB_LOG"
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
        python.write_text(
            f'#!/bin/sh\nexec "{sys.executable}" "$@"\n', encoding="utf-8"
        )
        python.chmod(0o755)
        self.work, self.cache = tmp / "work", tmp / "cache"
        self.work.mkdir()
        self.cache.mkdir()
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
