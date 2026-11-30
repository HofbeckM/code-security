"""Tests for the container hardening: pins, credentials, report directories."""

import os
import re
import stat
import subprocess
import sys
from pathlib import Path

import dotenv
import pytest

from scripts import ci_workspace, process_utils
from scripts.executors.base import DC_ONLINE_ANALYZER_ARGS
from scripts.executors.docker import DockerExecutor
from scripts.executors.native import NativeExecutor
from tests.compose_support import compose_block

ROOT = Path(__file__).parent.parent
TOKEN = "synthetic-sonar-token"
NVD_KEY = "synthetic-nvd-key"
PINNED = re.compile(r"@sha256:[0-9a-f]{64}")


# --------------------------------------------------------------------------
# Digest pins
# --------------------------------------------------------------------------


def _base_image_lines() -> list[tuple[Path, str]]:
    files = [
        *ROOT.glob("scanners/*/Dockerfile"),
        *ROOT.glob("deployment/*/Dockerfile"),
    ]
    lines = []
    for path in files:
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.startswith("FROM "):
                lines.append((path, line))
    return lines


def test_all_base_images_are_pinned_by_digest():
    lines = _base_image_lines()
    assert len(lines) >= 14
    unpinned = [
        f"{p.relative_to(ROOT)}: {line}" for p, line in lines if not PINNED.search(line)
    ]
    assert not unpinned


def test_third_party_compose_images_are_pinned_by_digest():
    for name in (
        "docker-compose.yml",
        "docker-compose.prod.yml",
        "docker-compose.local.yml",
    ):
        text = (ROOT / name).read_text(encoding="utf-8")
        for match in re.finditer(r"^\s*image:\s*(\S+)", text, re.MULTILINE):
            image = match.group(1)
            if image.startswith("${IMAGE_PREFIX"):
                continue
            assert PINNED.search(image), f"{name}: {image}"


def test_default_sonar_scanner_image_is_pinned():
    from scripts.executors import docker  # pylint: disable=import-outside-toplevel

    assert PINNED.search(docker.SONAR_SCANNER_IMAGE)


def _sonar_scanner_image_with_env(value: str | None) -> str:
    """The image the module resolves in a fresh interpreter."""
    env = {k: v for k, v in os.environ.items() if k != "SONAR_SCANNER_IMAGE"}
    if value is not None:
        env["SONAR_SCANNER_IMAGE"] = value
    code = "from scripts.executors import docker; print(docker.SONAR_SCANNER_IMAGE)"
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.strip()


@pytest.mark.parametrize("value", [None, "", "   "])
def test_an_empty_sonar_scanner_image_falls_back_to_the_pinned_default(value):
    assert PINNED.search(_sonar_scanner_image_with_env(value))


def test_a_configured_sonar_scanner_image_is_used():
    assert _sonar_scanner_image_with_env("example/scanner:1") == "example/scanner:1"


def test_compose_does_not_replace_the_pinned_sonar_scanner_default():
    text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    match = re.search(r"^\s*SONAR_SCANNER_IMAGE:\s*(\S+)", text, re.MULTILINE)
    assert match
    assert match.group(1) == "${SONAR_SCANNER_IMAGE:-}"


# --------------------------------------------------------------------------
# Unprivileged scanner containers, read-only source tree
# --------------------------------------------------------------------------


@pytest.mark.parametrize("dockerfile", ["trivy", "gitleaks"])
def test_scanner_images_do_not_end_as_root(dockerfile):
    text = (ROOT / "scanners" / dockerfile / "Dockerfile").read_text(encoding="utf-8")
    users = re.findall(r"^USER\s+(\S+)", text, re.MULTILINE)
    assert users
    assert users[-1] not in ("root", "0", "0:0")


@pytest.mark.parametrize("service", ["trivy", "osv-scanner", "gitleaks"])
def test_scanner_services_run_as_scanner_user_with_read_only_repos(service):
    block = compose_block(service)
    assert 'user: "${SCANNER_UID:-1000}:${SCANNER_GID:-1000}"' in block
    assert "./repos:/scan:ro" in block


@pytest.mark.parametrize("service", ["dependency-check", "zap"])
def test_dependency_check_and_zap_use_the_configurable_scanner_user(service):
    assert 'user: "${SCANNER_UID:-1000}:${SCANNER_GID:-1000}"' in compose_block(service)


def test_zap_keeps_its_home_in_a_directory_that_any_uid_can_write():
    assert '- "-dir"\n      - "/zap/home"' in compose_block("zap")
    text = (ROOT / "scanners" / "zap" / "Dockerfile").read_text(encoding="utf-8")
    assert "chmod 0777 /zap/home" in text
    assert "ENV HOME=/zap/home" in text


@pytest.mark.parametrize(
    ("scanner", "path"),
    [
        ("trivy", "/cache/trivy"),
        ("osv", "/cache/osv-scanner"),
        ("dependency-check", "/usr/share/dependency-check/data"),
    ],
)
def test_database_caches_are_writable_for_any_uid(scanner, path):
    text = (ROOT / "scanners" / scanner / "Dockerfile").read_text(encoding="utf-8")
    assert re.search(rf"chmod 0777 .*{re.escape(path)}", text)


def test_the_osv_cache_is_a_named_volume():
    assert "osv_cache_scanner:/cache/osv-scanner" in compose_block("osv-scanner")
    assert "XDG_CACHE_HOME=/cache" in (
        ROOT / "scanners" / "osv" / "Dockerfile"
    ).read_text(encoding="utf-8")


# --------------------------------------------------------------------------
# Sonar token: never in the argument list
# --------------------------------------------------------------------------


def _capture_run(monkeypatch) -> list[dict]:
    calls: list[dict] = []

    def fake_run(cmd, **kwargs):
        calls.append({"cmd": list(cmd), "env": kwargs.get("env")})
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    return calls


@pytest.mark.parametrize("executor_class", [DockerExecutor, NativeExecutor])
def test_sonar_token_is_not_in_the_argument_list(executor_class, monkeypatch, tmp_path):
    calls = _capture_run(monkeypatch)
    executor_class().sonarqube("demo", tmp_path, "demo", "http://sonar.test", TOKEN, 60)
    assert len(calls) == 1
    call = calls[0]
    assert TOKEN not in " ".join(call["cmd"])
    assert call["env"]["SONAR_TOKEN"] == TOKEN


def test_docker_sonar_scanner_gets_read_only_source_and_external_working_dir(
    monkeypatch, tmp_path
):
    calls = _capture_run(monkeypatch)
    DockerExecutor().sonarqube("demo", tmp_path, "demo", "http://sonar.test", TOKEN, 60)
    cmd = calls[0]["cmd"]
    assert f"{tmp_path}:/usr/src:ro" in cmd
    assert cmd[cmd.index("-e") + 1] == "SONAR_TOKEN"
    assert "-Dsonar.working.directory=/tmp/.scannerwork" in cmd


# --------------------------------------------------------------------------
# Report directories are created on the host side
# --------------------------------------------------------------------------


def test_report_dirs_are_created_world_writable(tmp_path):
    os.umask(0o022)
    assert process_utils.ensure_report_dirs(tmp_path / "demo", "trivy", "trivy_images")
    for name in ("trivy", "trivy_images"):
        mode = stat.S_IMODE((tmp_path / "demo" / name).stat().st_mode)
        assert mode == 0o777


def test_docker_runners_issue_no_root_exec(tmp_path, monkeypatch):
    from tests.executor_recording import (  # pylint: disable=import-outside-toplevel
        run_all_docker_runners,
    )

    recorded = run_all_docker_runners(tmp_path, monkeypatch)
    for calls in recorded.values():
        for argv, _timeout in calls:
            assert "-u" not in argv


# --------------------------------------------------------------------------
# Dependency-Check wrapper: the NVD key is neither argument nor log output
# --------------------------------------------------------------------------

DC_STUB = """#!/bin/sh
echo "ARGS: $*"
while [ $# -gt 0 ]; do
  case "$1" in
    --propertyfile) cp "$2" "$STUB_COPY"; stat -c %a "$2" > "$STUB_MODE"; echo "$2" > "$STUB_PATH" ;;
    --out) echo '{}' > "$2/dependency-check-report.json" ;;
  esac
  shift
done
"""


BUSYBOX_MKTEMP = """#!/bin/sh
# Like the BusyBox applet of the Dependency-Check image: the template must end
# in XXXXXX, otherwise "Invalid argument".
for last; do :; done
case "$last" in
  *XXXXXX) exec /usr/bin/mktemp "$@" ;;
  *) echo "mktemp: : Invalid argument" >&2; exit 1 ;;
esac
"""
BROKEN_MKTEMP = """#!/bin/sh
echo "mktemp: read-only file system" >&2
exit 1
"""


def run_dc_wrapper(
    tmp_path: Path, mktemp: str | None, extra_env: dict[str, str] | None = None
):
    """Runs the wrapper with a stub scanner; returns (result, stub log path)."""
    stub = tmp_path / "dependency-check.sh"
    stub.write_text(DC_STUB, encoding="utf-8")
    stub.chmod(0o755)
    script = (ROOT / "scanners/dependency-check/scripts/run-scan.sh").read_text(
        encoding="utf-8"
    )
    script = script.replace(
        "/usr/share/dependency-check/bin/dependency-check.sh", str(stub)
    )
    wrapper = tmp_path / "run-scan.sh"
    wrapper.write_text(script, encoding="utf-8")
    (tmp_path / "scan" / "demo").mkdir(parents=True)
    path = os.environ["PATH"]
    if mktemp is not None:
        (tmp_path / "bin").mkdir()
        shim = tmp_path / "bin" / "mktemp"
        shim.write_text(mktemp, encoding="utf-8")
        shim.chmod(0o755)
        path = f"{tmp_path / 'bin'}:{path}"
    env = {
        "PATH": path,
        "NVD_API_KEY": NVD_KEY,
        "DC_SCAN_PATH": str(tmp_path / "scan" / "demo"),
        "DC_OUT_DIR": str(tmp_path / "out"),
        "STUB_COPY": str(tmp_path / "copy"),
        "STUB_MODE": str(tmp_path / "mode"),
        "STUB_PATH": str(tmp_path / "path"),
        **(extra_env or {}),
    }
    return subprocess.run(
        ["sh", str(wrapper), "demo", "report.json"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.parametrize("mktemp", [None, BUSYBOX_MKTEMP])
def test_dependency_check_wrapper_keeps_the_nvd_key_out_of_argv_and_log(
    tmp_path, mktemp
):
    result = run_dc_wrapper(tmp_path, mktemp)

    assert result.returncode == 0, result.stderr
    assert NVD_KEY not in result.stdout + result.stderr
    assert "ARGS:" in result.stdout and "--propertyfile" in result.stdout
    assert f"nvd.api.key={NVD_KEY}" in (tmp_path / "copy").read_text(encoding="utf-8")
    assert (tmp_path / "mode").read_text(encoding="utf-8").strip() == "600"
    assert not Path((tmp_path / "path").read_text(encoding="utf-8").strip()).exists()


def test_dependency_check_wrapper_offline_switches_off_the_online_analyzers(tmp_path):
    result = run_dc_wrapper(tmp_path, None, {"DC_OFFLINE": "true"})

    assert result.returncode == 0, result.stderr
    (args_line,) = [x for x in result.stdout.splitlines() if x.startswith("ARGS:")]
    assert args_line.split().count("--noupdate") == 1
    for flag in DC_ONLINE_ANALYZER_ARGS:
        assert flag in args_line.split()


def test_dependency_check_wrapper_offline_and_no_update_give_one_noupdate(tmp_path):
    result = run_dc_wrapper(
        tmp_path, None, {"DC_OFFLINE": "true", "DC_NO_UPDATE": "true"}
    )

    (args_line,) = [x for x in result.stdout.splitlines() if x.startswith("ARGS:")]
    assert args_line.split().count("--noupdate") == 1


def test_dependency_check_wrapper_keeps_the_analyzers_without_the_offline_switch(
    tmp_path,
):
    result = run_dc_wrapper(tmp_path, None)

    assert "--disableCentral" not in result.stdout
    assert "--noupdate" not in result.stdout


def test_dependency_check_wrapper_fails_closed_without_a_property_file(tmp_path):
    result = run_dc_wrapper(tmp_path, BROKEN_MKTEMP)

    assert result.returncode != 0
    assert "ERROR" in result.stderr and "property file" in result.stderr
    assert NVD_KEY not in result.stdout + result.stderr
    assert "ARGS:" not in result.stdout  # the scanner never started


# --------------------------------------------------------------------------
# A later load_dotenv must not bring the write credentials back
# --------------------------------------------------------------------------


def test_late_load_dotenv_does_not_restore_write_credentials(monkeypatch, tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "".join(f"{n}=from-dotenv\n" for n in ci_workspace.WRITE_CREDENTIALS)
        + "HARMLESS_SETTING=kept\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(dotenv, "load_dotenv", dotenv.load_dotenv)
    monkeypatch.delenv("HARMLESS_SETTING", raising=False)
    for name in ci_workspace.WRITE_CREDENTIALS:
        monkeypatch.setenv(name, "secret-for-test")

    ci_workspace.scrub_write_credentials()
    dotenv.load_dotenv(env_file)

    assert not any(os.environ.get(n) for n in ci_workspace.WRITE_CREDENTIALS)
    assert os.environ["HARMLESS_SETTING"] == "kept"
    monkeypatch.delenv("HARMLESS_SETTING")


# --------------------------------------------------------------------------
# CI: the container based end-to-end tests stay out of the normal test run
# --------------------------------------------------------------------------


def test_the_ci_test_step_deselects_the_end_to_end_tests():
    text = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    steps = [line for line in text.splitlines() if "pytest" in line and "run:" in line]
    assert steps
    for line in steps:
        assert '-m "not e2e"' in line
