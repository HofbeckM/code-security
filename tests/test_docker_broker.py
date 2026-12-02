"""Adversarial broker requests, real Unix transport and fixed Docker actions."""

# pylint: disable=protected-access

import os
import socket
import struct
import tempfile
import threading
from dataclasses import replace
from pathlib import Path

import pytest
import yaml

from scripts.docker_broker import backend, client
from scripts.docker_broker.backend import Backend, copy_snapshot
from scripts.docker_broker.policy import OPERATIONS, Policy
from scripts.docker_broker.server import Server
from scripts.executors.broker import BrokerExecutor


def message(operation="trivy_fs", **params):
    """Minimal untrusted request."""
    return {"operation": operation, "params": params}


@pytest.mark.parametrize(
    "payload",
    [
        {},
        [],
        {"operation": "exec", "params": {"argv": ["sh"]}},
        message("status", container="unrelated"),
        message("sonarqube", image="evil", privileged=True, mounts=["/:/host"]),
        {"operation": "health", "params": {}, "docker_api": "/containers/create"},
        message(repo_name="../escape", report_name="x.json", severity="HIGH"),
        message(repo_name="demo\n", report_name="x.json", severity="HIGH"),
        message(repo_name="demo", report_name="../../config.json", severity="HIGH"),
        message(repo_name="demo", report_name="x.json", severity="HIGH --user root"),
        message("available", scanner="shell"),
        message("available", scanner=[]),
        message(
            "trivy_image",
            repo_name="demo",
            image="--help",
            index=0,
            severity="HIGH",
            timeout=60,
        ),
        message(
            "trivy_image",
            repo_name="demo",
            image="alpine:3",
            index=True,
            severity="HIGH",
            timeout=60,
        ),
        message(
            "trivy_image",
            repo_name="demo",
            image="alpine:3",
            index=0,
            severity="HIGH",
            timeout=999999,
        ),
        message(
            "zap_scan",
            repo_name="demo",
            url="file:///etc/passwd",
            scan_type="full",
            report_name="x.json",
            timeout=60,
        ),
        message(
            "zap_scan",
            repo_name="demo",
            url="https://user:pass@host/",
            scan_type="full",
            report_name="x.json",
            timeout=60,
        ),
        message(
            "zap_scan",
            repo_name="demo",
            url="https://:pass@host/",
            scan_type="full",
            report_name="x.json",
            timeout=60,
        ),
        message(
            "zap_scan",
            repo_name="demo",
            url="https://@host/",
            scan_type="full",
            report_name="x.json",
            timeout=60,
        ),
        {**message("health"), "frozen": "false"},
    ],
)
def test_host_control_and_malformed_requests_are_rejected(payload):
    with pytest.raises(ValueError):
        Policy().validate(payload)


def test_policy_is_central_and_rejects_unknown_fields(tmp_path):
    path = tmp_path / "policy.yaml"
    path.write_text("local_image_prefixes: [private.example/team/]\nmax_timeout: 60\n")
    policy = Policy.load(path)
    assert policy.local_image_prefixes == ("private.example/team/",)
    assert policy.max_timeout == 60
    for data in (
        {"allow_host_mounts": True},
        {"max_timeout": False},
        {"local_image_prefixes": [""]},
        {"local_image_prefixes": "*"},
        {"sonar_cpus": 0},
        {"sonar_memory": "0g"},
    ):
        path.write_text(yaml.safe_dump(data))
        with pytest.raises(ValueError):
            Policy.load(path)


def test_every_operation_has_an_explicit_closed_schema():
    assert set(OPERATIONS) == {
        "health",
        "status",
        "available",
        "trivy_fs",
        "trivy_image",
        "cleanup_trivy_images",
        "osv",
        "dependency_check",
        "gitleaks",
        "zap_prepare",
        "zap_scan",
        "sonarqube",
    }


def test_snapshot_preserves_links_without_reading_their_targets(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "app.py").write_text("print('test')")
    (source / "link").symlink_to("/etc/shadow")
    (source / "linked-directory").symlink_to("/etc", target_is_directory=True)
    dest = tmp_path / "snapshot"
    copy_snapshot(source, dest, Policy())
    assert (dest / "app.py").read_text() == "print('test')"
    assert (dest / "link").is_symlink()
    assert (dest / "linked-directory").is_symlink()
    assert os.readlink(dest / "link") == "/etc/shadow"


def test_snapshot_rejects_root_links_special_files_and_limits(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    link = tmp_path / "link"
    link.symlink_to(source, target_is_directory=True)
    with pytest.raises(OSError):
        copy_snapshot(link, tmp_path / "bad-root", Policy())
    os.mkfifo(source / "pipe")
    with pytest.raises(ValueError, match="special file"):
        copy_snapshot(source, tmp_path / "bad-pipe", Policy())
    (source / "pipe").unlink()
    (source / "large").write_bytes(b"abc")
    with pytest.raises(ValueError, match="byte limit"):
        copy_snapshot(
            source, tmp_path / "too-large", replace(Policy(), max_snapshot_bytes=2)
        )
    (source / "second").write_text("x")
    with pytest.raises(ValueError, match="file limit"):
        copy_snapshot(
            source, tmp_path / "too-many", replace(Policy(), max_snapshot_files=1)
        )


def container_info(project="test", service="trivy", **host):
    """A project-scoped non-root scanner is eligible for exec."""
    return {
        "Id": "immutable-id",
        "Config": {
            "User": "1000:1000",
            "Labels": {backend.PROJECT_LABEL: project, backend.SERVICE_LABEL: service},
        },
        "HostConfig": host,
        "State": {"Running": True},
        "Mounts": [],
    }


def test_exec_requires_project_service_and_an_isolated_container(tmp_path, monkeypatch):
    instance = Backend(Policy(), "test", tmp_path)
    info = container_info()
    monkeypatch.setattr(backend, "docker_json", lambda *_: info)
    calls = []
    monkeypatch.setattr(
        backend, "run_cmd", lambda cmd, *_args, **_kw: (calls.append(cmd) or True, "ok")
    )
    assert instance._run(
        ["docker", "exec", "trivy_scanner", "trivy", "--version"], "test"
    ) == (True, "ok")
    assert "immutable-id" in calls[0] and "trivy_scanner" not in calls[0]
    assert calls[0][2:4] == ["--user", f"{os.getuid()}:{os.getgid()}"]
    for bad in (
        container_info(project="another"),
        container_info(service="zap"),
        container_info(Privileged=True),
        container_info(PidMode="host"),
    ):
        info = bad
        with pytest.raises(ValueError):
            instance._run(
                ["docker", "exec", "trivy_scanner", "trivy", "--version"], "test"
            )
    assert len(calls) == 1


def test_registry_scans_do_not_get_a_docker_fallback(tmp_path, monkeypatch):
    instance = Backend(Policy(), "test", tmp_path)
    monkeypatch.setattr(backend, "docker_json", lambda *_: container_info())
    calls = []
    monkeypatch.setattr(
        backend, "run_cmd", lambda cmd, *_args, **_kw: (calls.append(cmd) or True, "")
    )
    instance.trivy_image("demo", "unlisted.example/team/image:1", 0, "HIGH", 60)
    assert len(calls) == 1
    assert calls[0][calls[0].index("--image-src") + 1] == "remote"


def test_local_export_uses_immutable_image_id_and_is_cleaned(tmp_path, monkeypatch):
    instance = Backend(Policy(), "test", tmp_path)
    instance.images = tmp_path / "images"
    instance.images.mkdir()
    monkeypatch.setattr(
        backend,
        "docker_json",
        lambda *args: (
            {"Id": "sha256:fixed", "Size": 5}
            if args[0] == "image"
            else container_info()
        ),
    )
    calls = []

    def run(cmd, *_args, **_kw):
        calls.append(cmd)
        if cmd[:3] == ["docker", "image", "save"]:
            Path(cmd[cmd.index("--output") + 1]).write_bytes(b"image")
        return True, ""

    monkeypatch.setattr(backend, "run_cmd", run)
    assert instance.trivy_image("demo", "codeanalytics/private:1", 0, "HIGH", 60)[0]
    assert calls[0][-1] == "sha256:fixed"
    assert "--input" in calls[1]
    assert not list(instance.images.iterdir())


def test_sonar_only_mounts_private_volume_subpaths_and_fixed_image(
    tmp_path, monkeypatch
):
    source = tmp_path / "repos" / "demo"
    source.mkdir(parents=True)
    (source / "app.py").write_text("print(1)")
    instance = Backend(Policy(), "test", tmp_path)
    instance.work = tmp_path / "private-work"
    instance.work.mkdir()

    def inspect(*args):
        if args[0] == "volume":
            return {
                "Labels": {
                    backend.PROJECT_LABEL: "test",
                    "com.docker.compose.volume": "docker_broker_work",
                }
            }
        if args[0] == "network":
            return {"Labels": {backend.PROJECT_LABEL: "test"}}
        if args[0] == "image":
            return {"Id": "sha256:reviewed-image"}
        raise ValueError("already removed")

    monkeypatch.setattr(backend, "docker_json", inspect)
    calls = []

    def run(cmd, *_args, **kwargs):
        calls.append((cmd, kwargs))
        folder = next(instance.work.iterdir())
        (folder / "work" / "report-task.txt").write_text("ceTaskId=own-analysis\n")
        return True, "analysis done"

    monkeypatch.setattr(backend, "run_cmd", run)
    result = instance.sonar(
        "demo", "demo", "http://sonarqube:9000", "synthetic-token", 60
    )
    assert result["task"] == "ceTaskId=own-analysis\n"
    argv, options = calls[0]
    assert "-v" not in argv and "--privileged" not in argv
    assert all(
        "type=volume," in argv[i + 1]
        and "volume-subpath=" in argv[i + 1]
        and "volume-nocopy" in argv[i + 1].split(",")
        for i, arg in enumerate(argv)
        if arg == "--mount"
    )
    assert sum(arg == "--mount" for arg in argv) == 2
    assert "--read-only" in argv and "--cap-drop" in argv and "--pids-limit" in argv
    assert "noexec" in argv[argv.index("--tmpfs") + 1].split(",")
    assert "-Dsonar.scanner.skipJreProvisioning=true" in argv
    assert "-Dsonar.scanner.skipNodeProvisioning=true" in argv
    assert "sha256:reviewed-image" in argv
    assert "synthetic-token" not in " ".join(argv)
    assert options["env"]["SONAR_TOKEN"] == "synthetic-token"
    assert not list(instance.work.iterdir())
    with pytest.raises(ValueError, match="destination"):
        instance.sonar(
            "demo", "demo", "https://untrusted.example", "synthetic-token", 60
        )


def test_unix_transport_rejects_raw_api_and_oversized_frames(monkeypatch):
    try:
        probe = socket.socket(socket.AF_UNIX)
        probe.close()
    except PermissionError:
        pytest.skip("Unix sockets unavailable in sandbox; exercised in GitHub CI")
    with tempfile.TemporaryDirectory(prefix="broker-test-") as folder:
        path = str(Path(folder) / "broker.sock")
        engine = Backend(Policy(), "test")
        with Server(path, lambda: engine, 2) as server:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            monkeypatch.setenv("DOCKER_BROKER_SOCKET", path)
            try:
                assert client.request("health") == {"ok": True}
                with pytest.raises(client.BrokerError, match="Unknown"):
                    client.request(
                        "run", image="evil", mounts=["/:/host"], privileged=True
                    )
                with socket.socket(socket.AF_UNIX) as sock:
                    sock.connect(path)
                    sock.sendall(struct.pack("!I", client.MAX_REQUEST + 1))
                    assert (
                        "size limit"
                        in client.receive(sock, client.MAX_RESPONSE)["error"]
                    )
            finally:
                server.shutdown()
                thread.join()


def test_client_fails_closed_and_preserves_osv_failure(monkeypatch, tmp_path):
    monkeypatch.setenv("DOCKER_BROKER_SOCKET", str(tmp_path / "absent"))
    instance = BrokerExecutor()
    assert instance.available("trivy") is False
    assert instance.osv("demo", tmp_path)[0] is False
    assert instance.osv_failed is True


def test_default_services_never_mount_the_host_socket():
    data = yaml.safe_load(
        (Path(__file__).parents[1] / "docker-compose.yml").read_text()
    )
    services = data["services"]
    owners = [
        name
        for name, cfg in services.items()
        if any("/var/run/docker.sock:" in str(v) for v in cfg.get("volumes", []))
    ]
    assert owners == ["docker-broker"]
    worker = services["arq-worker"]
    assert worker["environment"]["SCAN_EXECUTOR"] == "broker"
    assert worker["read_only"] and worker["cap_drop"] == ["ALL"]
    assert "group_add" not in worker and "group_add" not in services["trivy"]
    assert "./:/workspace" not in worker["volumes"]
    assert "docker_broker_socket:/run/docker-broker:ro" in worker["volumes"]
    assert "ports" not in services["docker-broker"]
