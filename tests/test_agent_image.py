"""Static checks of the CI agent image and its compose service."""

import hashlib
import re
import subprocess
import tomllib
from pathlib import Path

import pytest

from tests.compose_support import compose_block

ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = (ROOT / "agent" / "Dockerfile").read_text(encoding="utf-8")
FETCH = ROOT / "agent" / "fetch-verified.sh"
SHA256 = re.compile(
    r"^([0-9a-f]{64}|[0-9a-f]{128})$"
)  # SHA256, or SHA512 where the vendor publishes only that


# --------------------------------------------------------------------------
# Pins
# --------------------------------------------------------------------------


def test_every_base_image_is_pinned_by_digest():
    froms = re.findall(r"^FROM\s+(\S+)", DOCKERFILE, re.MULTILINE)
    external = [ref for ref in froms if ref not in ("base", "tools")]
    assert external
    assert all(re.search(r"@sha256:[0-9a-f]{64}$", ref) for ref in external)


def test_every_download_is_verified_against_a_pinned_sha256():
    calls = re.findall(
        r"fetch-verified \\\n\s+\"[^\"]+\" \\\n\s+\"\$\{(\w+)\}\"", DOCKERFILE
    )
    pins = dict(
        re.findall(r"^ARG (\w+_SHA(?:256|512))=(\S+)$", DOCKERFILE, re.MULTILINE)
    )

    assert len(calls) >= 10
    assert sorted(calls) == sorted(pins)
    assert all(SHA256.match(value) for value in pins.values())


def test_every_pinned_download_has_a_version_argument():
    pins = re.findall(r"^ARG (\w+)_SHA(?:256|512)=", DOCKERFILE, re.MULTILINE)
    for name in pins:
        assert re.search(rf"^ARG {name}_VERSION=\S+", DOCKERFILE, re.MULTILINE), name


def test_no_download_bypasses_the_verification():
    unverified = [
        line
        for line in DOCKERFILE.splitlines()
        if re.search(r"\b(curl|wget)\s+(-|https?:)|^ADD\s+https?:", line)
    ]
    assert not unverified


def test_dotnet_sonarscanner_is_part_of_the_image():
    assert "ARG DOTNET_SONARSCANNER_VERSION=" in DOCKERFILE
    assert "dotnet-sonarscanner" in DOCKERFILE


def test_the_python_dependencies_are_installed_from_the_hash_locked_list():
    assert "pip install --no-cache-dir --require-hashes -r /tmp/requirements.lock" in (
        DOCKERFILE
    )


def test_the_hash_locked_list_matches_uv_lock():
    locked = {
        pkg["name"]: pkg["version"]
        for pkg in tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))[
            "package"
        ]
        if "version" in pkg
    }
    listed = dict(
        re.findall(
            r"^([A-Za-z0-9_.-]+)==(\S+) \\$",
            (ROOT / "agent" / "requirements.lock").read_text(encoding="utf-8"),
            re.MULTILINE,
        )
    )
    assert listed
    assert {name: locked[name.lower()] for name in listed} == listed
    assert all("--hash=sha256:" in line for line in _requirement_lines())


def _requirement_lines() -> list[str]:
    text = (ROOT / "agent" / "requirements.lock").read_text(encoding="utf-8")
    return [
        entry
        for entry in text.replace("\\\n", " ").splitlines()
        if "==" in entry and not entry.lstrip().startswith("#")
    ]


# --------------------------------------------------------------------------
# Run-time properties
# --------------------------------------------------------------------------


def test_the_image_ends_as_a_non_root_user_and_uses_the_native_executor():
    users = re.findall(r"^USER\s+(\S+)", DOCKERFILE, re.MULTILINE)
    assert users[-1] not in ("root", "0", "0:0")
    assert "SCAN_EXECUTOR=native" in DOCKERFILE
    assert "TRIVY_IMAGE_SCAN=false" in DOCKERFILE


def test_the_image_has_no_docker_client():
    assert not re.search(r"docker(\.io|-ce|-cli)", DOCKERFILE)


def test_the_compose_service_is_unprivileged_and_has_no_socket():
    block = compose_block("ci-agent")

    assert "docker.sock" not in block
    assert "privileged: true" not in block
    assert re.search(
        r'^    user: "\$\{AGENT_UID:-1000\}:\$\{AGENT_GID:-1000\}"$',
        block,
        re.MULTILINE,
    )
    assert "privileged: false" in block
    assert "- ALL" in block and "no-new-privileges:true" in block
    assert "profiles:\n      - ci-agent" in block


def test_the_token_is_only_taken_from_the_environment():
    block = compose_block("ci-agent")

    assert "AZP_TOKEN: ${AZP_TOKEN:-}" in block
    assert "env_file" not in block
    example = (ROOT / ".env.example").read_text(encoding="utf-8")
    assert re.search(r"^AZP_TOKEN=$", example, re.MULTILINE)


def test_ci_validates_the_profile_but_does_not_build_the_large_image():
    """The large agent image is built where the agent runs, not per pull request."""
    text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")

    assert "agent/Dockerfile" not in text
    assert re.search(r"COMPOSE_PROFILES: .*\bci-agent\b", text)
    assert "bash -n agent/start.sh" in text


# --------------------------------------------------------------------------
# fetch-verified.sh
# --------------------------------------------------------------------------


def _fetch(source: Path, digest: str, target: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["sh", str(FETCH), source.as_uri(), digest, str(target)],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


def test_fetch_keeps_a_file_with_the_right_checksum(tmp_path):
    source = tmp_path / "tool.bin"
    source.write_bytes(b"binary")

    result = _fetch(source, hashlib.sha256(b"binary").hexdigest(), tmp_path / "out")

    assert result.returncode == 0, result.stderr
    assert (tmp_path / "out").read_bytes() == b"binary"


def test_fetch_refuses_and_removes_a_file_with_a_wrong_checksum(tmp_path):
    source = tmp_path / "tool.bin"
    source.write_bytes(b"tampered")

    result = _fetch(source, hashlib.sha256(b"binary").hexdigest(), tmp_path / "out")

    assert result.returncode != 0
    assert "checksum mismatch" in result.stderr
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("arguments", [[], ["only-one"], ["a", "b", "c", "d"]])
def test_fetch_needs_exactly_three_arguments(arguments):
    result = subprocess.run(
        ["sh", str(FETCH), *arguments],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )

    assert result.returncode == 2


def test_the_agent_template_is_root_owned_and_not_writable():
    assert "chmod 0777 /opt/azp-agent" not in DOCKERFILE
    assert re.search(r"chown -R root:root /opt/azp-agent", DOCKERFILE)
    assert re.search(r"chmod -R go-w /opt/azp-agent", DOCKERFILE)
    # the agent runs from a copy on tmpfs, not from the template
    assert "AZP_AGENT_TEMPLATE=/opt/azp-agent" in DOCKERFILE
    assert "AZP_AGENT_DIR=/run/azp-agent" in DOCKERFILE


def test_no_directory_with_programs_is_world_writable_in_the_image():
    for match in re.finditer(r"chmod (0?777|a\+w|o\+w)\b([^\n]*)", DOCKERFILE):
        paths = match.group(2)
        assert not re.search(r"/opt/(azp-agent|bin|venv|testcenter/scripts)\b", paths)
        assert "/usr" not in paths and "/etc" not in paths
