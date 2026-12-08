"""Tests for the CI agent entrypoint (agent/start.sh) with a stub agent."""

# pylint: disable=redefined-outer-name

import json
import os
import shutil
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


class Agent:
    """A stub agent directory and the environment start.sh runs in."""

    def __init__(self, tmp: Path):
        self.tmp = tmp
        self.template = tmp / "agent-template"  # read-only in the image
        self.template.mkdir()
        self.agent_dir = tmp / "agent-run"  # a tmpfs in the container
        for name, body in (("config.sh", STUB_CONFIG), ("run.sh", STUB_RUN)):
            script = self.template / name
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
            "AZP_AGENT_TEMPLATE": str(self.template),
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


def test_an_nvd_key_in_the_agent_environment_is_refused(agent):
    result = agent.run(NVD_API_KEY="synthetic-key")

    assert result.returncode != 0
    assert "NVD_API_KEY must not be set" in result.stdout
    assert "synthetic-key" not in result.stdout
    assert agent.calls() == []


def test_the_agent_starts_without_an_nvd_key(agent):
    assert agent.run().returncode == 0


def test_the_agent_runs_from_a_fresh_copy_of_the_template_at_every_start(agent):
    agent.run(AZP_DRY_RUN="true")
    # what a malicious job would leave behind in the copy
    (agent.agent_dir / "run.sh").write_text("#!/bin/sh\necho planted\n")
    (agent.agent_dir / "planted").write_text("x", encoding="utf-8")
    (agent.agent_dir / ".credentials").write_text("stolen", encoding="utf-8")

    result = agent.run(AZP_DRY_RUN="true")

    assert result.returncode == 0
    assert not (agent.agent_dir / "planted").exists()
    assert not (agent.agent_dir / ".credentials").exists()
    assert (agent.agent_dir / "run.sh").read_text() == STUB_RUN
    assert (agent.template / "run.sh").read_text() == STUB_RUN


def test_registration_and_run_leave_the_template_untouched(agent):
    before = sorted(path.name for path in agent.template.iterdir())
    (agent.template / "run.sh").chmod(0o555)

    agent.run()

    assert agent.calls()
    assert sorted(path.name for path in agent.template.iterdir()) == before


def test_the_template_must_exist_and_differ_from_the_agent_directory(agent):
    missing = agent.run(AZP_AGENT_TEMPLATE=str(agent.tmp / "nowhere"))
    same = agent.run(AZP_AGENT_DIR=str(agent.template))

    assert missing.returncode != 0 and "no agent" in missing.stdout
    assert same.returncode != 0 and "must not be the template" in same.stdout
    assert agent.calls() == []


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
    # Undumpable /proc files are root-owned. In a user namespace without a
    # mapping for UID 0, stat reports the kernel's overflow UID instead.
    root_is_mapped = any(
        int(line.split()[0]) == 0
        for line in Path("/proc/self/uid_map").read_text(encoding="utf-8").splitlines()
    )
    overflow = Path("/proc/sys/kernel/overflowuid").read_text(encoding="utf-8")
    expected_owner = 0 if root_is_mapped else int(overflow.strip())
    assert parent_owner == f"owner-of-parent={expected_owner}"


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


def _services(*files: str) -> dict:
    """Services of docker-compose.yml, `extends` resolved by `docker compose`."""
    command = ["docker", "compose", "--profile", "*", "--env-file", ".env.example"]
    for name in ("docker-compose.yml", *files):
        command += ["-f", name]
    result = subprocess.run(
        [*command, "config", "--format", "json"],
        env={
            **os.environ,
            **{
                key: "synthetic-compose-config"
                for key in (
                    "REDIS_PASSWORD",
                    "POSTGRES_PASSWORD",
                    "FARADAY_DB_PASSWORD",
                    "FARADAY_PASSWORD",
                    "ZAP_API_KEY",
                )
            },
        },
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(result.stdout)["services"]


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


def test_the_agent_container_is_read_only_with_tmpfs_for_everything_it_writes():
    service = _agent_service()
    tmpfs = {entry.split(":")[0] for entry in service["tmpfs"]}
    assert service["read_only"] is True
    assert {"/tmp", "/run/azp-agent", "/home/agent", "/work"} <= tmpfs
    assert {"/opt/testcenter/reports", "/opt/testcenter/repos"} <= tmpfs
    environment = service["environment"]
    assert environment.get("AZP_AGENT_DIR", "/run/azp-agent") == "/run/azp-agent"


def test_the_agent_environment_has_no_nvd_key():
    # every job can read the environment of the container
    assert "NVD_API_KEY" not in _agent_service()["environment"]


def _cache_mount(service):
    (mount,) = [v for v in service["volumes"] if v["target"] == "/cache"]
    return mount


@pytest.mark.skipif(shutil.which("docker") is None, reason="needs docker compose")
def test_only_the_main_agent_can_write_the_scanner_cache():
    services = _services()
    pull_request, main = services["ci-agent"], services["ci-agent-main"]

    assert _cache_mount(pull_request)["read_only"] is True
    assert not _cache_mount(main).get("read_only")
    assert pull_request["environment"]["AGENT_CACHE_READONLY"] == "true"
    assert main["environment"]["AGENT_CACHE_READONLY"] == "false"
    for overlay in ("docker-compose.local.yml", "docker-compose.prod.yml"):
        assert _cache_mount(_services(overlay)["ci-agent"])["read_only"] is True


@pytest.mark.skipif(shutil.which("docker") is None, reason="needs docker compose")
def test_the_main_agent_has_its_own_pool_cache_and_container_but_the_same_hardening():
    services = _services()
    pull_request, main = services["ci-agent"], services["ci-agent-main"]

    assert pull_request["environment"]["AZP_POOL"] != main["environment"]["AZP_POOL"]
    assert pull_request["container_name"] != main["container_name"]
    caches = [_cache_mount(s) for s in (pull_request, main)]
    assert caches[0]["source"] == caches[1]["source"]  # the main agent's cache
    for key in ("read_only", "user", "cap_drop", "security_opt", "tmpfs", "networks"):
        assert main[key] == pull_request[key], key
    assert "NVD_API_KEY" not in main["environment"]


@pytest.mark.skipif(shutil.which("docker") is None, reason="needs docker compose")
def test_both_agents_restart_in_every_overlay():
    for overlay in ("docker-compose.local.yml", "docker-compose.prod.yml"):
        services = _services(overlay)
        for name in ("ci-agent", "ci-agent-main"):
            assert services[name]["restart"] != "no", (overlay, name)


def _fill_databases(agent):
    for name in ("trivy/db/trivy.db", "dependency-check/odc.mv.db"):
        path = agent.cache / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("db", encoding="utf-8")
    (agent.cache / "xdg" / "osv-scanner").mkdir(parents=True)


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory permissions")
def test_a_read_only_cache_with_databases_starts_and_is_not_written(agent):
    _fill_databases(agent)
    before = sorted(p.relative_to(agent.cache) for p in agent.cache.rglob("*"))
    agent.cache.chmod(0o500)
    try:
        result = agent.run(
            AGENT_CACHE_READONLY="true",
            HOME=str(agent.tmp / "home"),
            AZP_DRY_RUN="true",
        )
    finally:
        agent.cache.chmod(0o700)

    assert result.returncode == 0, result.stdout
    assert sorted(p.relative_to(agent.cache) for p in agent.cache.rglob("*")) == before
    assert (agent.tmp / "home" / "cache" / "dependency-check" / "odc.mv.db").is_file()


@pytest.mark.parametrize(
    "missing", ["trivy/db/trivy.db", "xdg/osv-scanner", "dependency-check/odc.mv.db"]
)
def test_a_missing_database_in_the_read_only_cache_stops_the_agent(agent, missing):
    _fill_databases(agent)
    target = agent.cache / missing
    if target.is_dir():
        shutil.rmtree(target)
    else:
        target.unlink()

    result = agent.run(AGENT_CACHE_READONLY="true", HOME=str(agent.tmp / "home"))

    assert result.returncode != 0
    assert f"{agent.cache}/{missing} is missing in the read-only cache" in result.stdout
    assert "never download" in result.stdout
    assert agent.calls() == []  # nothing was registered
    assert not (agent.cache / missing).exists()  # and nothing was fetched
