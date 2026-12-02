"""Trusted Docker operations; callers never provide commands, mounts or IDs."""

import json
import os
import shutil
import stat
import subprocess
import uuid
from pathlib import Path

from scripts.docker_broker.policy import IMAGE, Policy
from scripts.executors.docker import (
    SCANNER_CONTAINERS,
    SONAR_SCANNER_IMAGE,
    DockerExecutor,
)
from scripts.process_utils import run_cmd
from scripts.worker_control import MONITORED_CONTAINERS

PROJECT_LABEL = "com.docker.compose.project"
SERVICE_LABEL = "com.docker.compose.service"
SERVICES = {
    "arq_worker": "arq-worker",
    "valkey": "valkey",
    "trivy_scanner": "trivy",
    "osv_scanner": "osv-scanner",
    "gitleaks_scanner": "gitleaks",
    "dependency_check_scanner": "dependency-check",
    "zap_scanner": "zap",
    "sonarqube": "sonarqube",
    "faraday_server": "faraday",
    "faraday_worker": "faraday-worker",
    "faraday_beat": "faraday-beat",
    "mcp_server": "mcp-server",
    "docker_broker": "docker-broker",
}


def docker_json(*args):
    """Inspect silently; daemon metadata may contain credentials."""
    reply = subprocess.run(
        ["docker", *args], capture_output=True, text=True, timeout=30, check=False
    )
    if reply.returncode:
        raise ValueError("Docker object unavailable")
    return json.loads(reply.stdout)


def _copy_file(root_fd, name, target, budget):
    size = 0
    descriptor = os.open(
        name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=root_fd
    )
    with os.fdopen(descriptor, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise ValueError("Sonar snapshot contains a special file")
        with target.open("wb") as output:
            while chunk := handle.read(65536):
                size += len(chunk)
                if size > budget:
                    raise ValueError("Sonar snapshot byte limit exceeded")
                output.write(chunk)
    target.chmod(0o644)
    return size


def copy_snapshot(source, destination, policy):
    """Descriptor-anchored copy without symlink traversal or special files."""
    count = size = 0
    descriptor = os.open(source, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        destination.mkdir(mode=0o755)
        for root, dirs, files, root_fd in os.fwalk(
            ".", dir_fd=descriptor, follow_symlinks=False
        ):
            target = destination / root
            for name in list(dirs):
                if name in {".git", ".venv", "node_modules"}:
                    dirs.remove(name)
                    continue
                if stat.S_ISLNK(
                    os.stat(name, dir_fd=root_fd, follow_symlinks=False).st_mode
                ):
                    (target / name).symlink_to(os.readlink(name, dir_fd=root_fd))
                    dirs.remove(name)
                else:
                    (target / name).mkdir(mode=0o755)
                count += 1
            for name in files:
                count += 1
                if count > policy.max_snapshot_files:
                    raise ValueError("Sonar snapshot file limit exceeded")
                if stat.S_ISLNK(
                    os.stat(name, dir_fd=root_fd, follow_symlinks=False).st_mode
                ):
                    (target / name).symlink_to(os.readlink(name, dir_fd=root_fd))
                    continue
                size += _copy_file(
                    root_fd, name, target / name, policy.max_snapshot_bytes - size
                )
            if count > policy.max_snapshot_files:
                raise ValueError("Sonar snapshot file limit exceeded")
    finally:
        os.close(descriptor)


class Backend(DockerExecutor):
    """Only this process has the host socket; exec targets use scoped IDs."""

    def __init__(self, policy: Policy, project: str, root: Path = Path("/workspace")):
        if not project or not IMAGE.fullmatch(project):
            raise ValueError("Broker needs its Compose project identity")
        self.policy, self.project, self.root = policy, project, root
        self.work = Path(os.getenv("DOCKER_BROKER_WORK", "/var/lib/docker-broker"))
        self.images = Path(
            os.getenv("DOCKER_BROKER_IMAGES", "/var/lib/docker-broker-images")
        )
        self.volume = os.getenv(
            "DOCKER_BROKER_WORK_VOLUME", f"{project}_docker_broker_work"
        )

    def container(self, name):
        """Require both the installation project and the expected service label."""
        if name not in SERVICES:
            raise ValueError("Container is outside broker policy")
        info = docker_json("inspect", "--format", "{{json .}}", name)
        labels = info.get("Config", {}).get("Labels") or {}
        if (
            labels.get(PROJECT_LABEL) != self.project
            or labels.get(SERVICE_LABEL) != SERVICES[name]
        ):
            raise ValueError("Container is outside this Compose project")
        return info

    def status(self):
        """Return lifecycle fields only, never environment or host metadata."""
        result = {}
        for name in MONITORED_CONTAINERS:
            try:
                state = self.container(name)["State"]
                result[name] = {
                    "state": state["Status"],
                    "started_at": state.get("StartedAt"),
                    "health": (state.get("Health") or {}).get("Status"),
                }
            except (ValueError, KeyError, OSError, subprocess.SubprocessError):
                result[name] = {"state": "not found"}
        return result

    def available(self, scanner):
        if scanner not in SCANNER_CONTAINERS:
            return scanner in {"sonarqube", "unused_deps"}
        try:
            return bool(self.container(SCANNER_CONTAINERS[scanner])["State"]["Running"])
        except (ValueError, KeyError, OSError, subprocess.SubprocessError):
            return False

    def _run(self, cmd, label, **options):
        # Commands originate only in the server's finite builders. Replace the
        # inspected name with its immutable ID to prevent name-replacement races.
        if cmd[:2] != ["docker", "exec"]:
            raise ValueError("Only internally built scanner execs are allowed")
        index = next(
            i for i, value in enumerate(cmd) if value in SCANNER_CONTAINERS.values()
        )
        info = self.container(cmd[index])
        host = info.get("HostConfig") or {}
        user = (info.get("Config", {}).get("User") or "").split(":")[0]
        if (
            host.get("Privileged")
            or host.get("PidMode") == "host"
            or host.get("NetworkMode") == "host"
            or user in {"", "root", "0"}
        ):
            raise ValueError("Scanner container is not isolated")
        if any(
            m.get("Source") == "/"
            or m.get("Destination") in {"/var/run/docker.sock", "/run/docker.sock"}
            for m in info.get("Mounts", [])
        ):
            raise ValueError("Scanner has a forbidden host mount")
        argv = [*cmd[:index], info["Id"], *cmd[index + 1 :]]
        argv[2:2] = ["--user", f"{os.getuid()}:{os.getgid()}"]
        if "--image-src" in argv:
            argv[argv.index("--image-src") + 1] = "remote"
        options["timeout"] = min(options.get("timeout", 600), self.policy.max_timeout)
        return run_cmd(argv, label, **options)

    @staticmethod
    def _report_dirs(report_dir, *names):
        # Clients prepare their own paths; never mkdir/chmod through a path
        # a compromised client can swap while the broker is privileged.
        return all((report_dir / name).is_dir() for name in names)

    def trivy_image(self, repo_name, image, index, severity, timeout):
        local = None
        if any(image.startswith(prefix) for prefix in self.policy.local_image_prefixes):
            try:
                local = docker_json("image", "inspect", "--format", "{{json .}}", image)
            except ValueError:
                pass
        if local is None:
            return super().trivy_image(repo_name, image, index, severity, timeout)
        if (
            local.get("Size", self.policy.max_image_bytes + 1)
            > self.policy.max_image_bytes
        ):
            raise ValueError("Local image export exceeds policy limit")
        folder = self.images / uuid.uuid4().hex
        folder.mkdir(mode=0o755)
        archive = folder / "image.tar"
        try:
            ok, _ = run_cmd(
                ["docker", "image", "save", "--output", str(archive), local["Id"]],
                "broker-image-export",
                timeout=timeout,
            )
            if not ok or archive.stat().st_size > self.policy.max_image_bytes:
                raise ValueError("Local image export failed or exceeded its limit")
            archive.chmod(0o644)
            scan_args = (repo_name, image, index, severity, timeout)
            return self._trivy_image(
                *scan_args, archive=f"/broker-images/{folder.name}/image.tar"
            )
        finally:
            shutil.rmtree(folder)

    def sonar(self, repo_name, project_key, host_url, token, timeout):
        """Private volume snapshots: no caller-controlled host bind exists."""
        if host_url.rstrip("/") != os.getenv(
            "SONAR_HOST_URL", "http://sonarqube:9000"
        ).rstrip("/"):
            raise ValueError("Sonar destination differs from broker configuration")
        volume = docker_json("volume", "inspect", "--format", "{{json .}}", self.volume)
        labels = volume.get("Labels") or {}
        if (
            labels.get(PROJECT_LABEL) != self.project
            or labels.get("com.docker.compose.volume") != "docker_broker_work"
        ):
            raise ValueError("Sonar needs the broker's private project volume")
        network = os.getenv("NETWORK_NAME", "devsecops-net")
        network_info = docker_json(
            "network", "inspect", "--format", "{{json .}}", network
        )
        if (network_info.get("Labels") or {}).get(PROJECT_LABEL) != self.project:
            raise ValueError("Sonar network is outside this Compose project")
        try:
            image = docker_json(
                "image", "inspect", "--format", "{{json .}}", SONAR_SCANNER_IMAGE
            )
        except ValueError:
            if not run_cmd(
                ["docker", "image", "pull", SONAR_SCANNER_IMAGE],
                "broker-sonar-image",
                timeout=timeout,
            )[0]:
                return {"ok": False, "output": "Sonar image pull failed"}
            image = docker_json(
                "image", "inspect", "--format", "{{json .}}", SONAR_SCANNER_IMAGE
            )
        folder = self.work / uuid.uuid4().hex
        folder.mkdir(mode=0o700)
        name = f"{self.project}-broker-sonar-{folder.name}"
        try:
            copy_snapshot(
                self.root / "repos" / repo_name, folder / "source", self.policy
            )
            (folder / "work").mkdir(mode=0o700)
            argv = [
                "docker",
                "run",
                "--rm",
                "--name",
                name,
                "--pull",
                "never",
                "--label",
                f"{PROJECT_LABEL}={self.project}",
                "--label",
                "codeanalytics.broker.sonar=true",
                "--network",
                network,
                "--user",
                f"{os.getuid()}:{os.getgid()}",
                "--read-only",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges:true",
                "--memory",
                self.policy.sonar_memory,
                "--cpus",
                self.policy.sonar_cpus,
                "--pids-limit",
                str(self.policy.sonar_pids),
                "--tmpfs",
                "/tmp:rw,noexec,nosuid,nodev,size=512m,mode=1777",
                "--mount",
                (
                    f"type=volume,source={self.volume},target=/usr/src,readonly,"
                    f"volume-subpath={folder.name}/source,volume-nocopy"
                ),
                "--mount",
                (
                    f"type=volume,source={self.volume},target=/tmp/.scannerwork,"
                    f"volume-subpath={folder.name}/work,volume-nocopy"
                ),
                "-e",
                "SONAR_TOKEN",
                "-e",
                "SONAR_USER_HOME=/tmp/sonar",
                "-e",
                "HOME=/tmp",
                image["Id"],
                f"-Dsonar.projectKey={project_key}",
                f"-Dsonar.projectName={repo_name}",
                f"-Dsonar.host.url={host_url}",
                "-Dsonar.working.directory=/tmp/.scannerwork",
                # Use the immutable image's Java/Node instead of downloading
                # executable runtimes into the non-executable temporary cache.
                "-Dsonar.scanner.skipJreProvisioning=true",
                "-Dsonar.scanner.skipNodeProvisioning=true",
                "-Dsonar.sources=.",
                "-Dsonar.tests=",
            ]
            ok, output = run_cmd(
                argv,
                "broker-sonar",
                timeout=timeout,
                env={**os.environ, "SONAR_TOKEN": token},
            )
            task = ""
            if ok:
                descriptor = os.open(
                    folder / "work" / "report-task.txt",
                    os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                )
                with os.fdopen(descriptor, "r", encoding="utf-8") as handle:
                    if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                        raise ValueError("Invalid Sonar task file")
                    task = handle.read(65537)
                if len(task) > 65536:
                    raise ValueError("Sonar task file exceeds size limit")
            return {"ok": ok, "output": output, "task": task}
        finally:
            try:
                info = docker_json("inspect", "--format", "{{json .}}", name)
                labels = info.get("Config", {}).get("Labels") or {}
                if (
                    labels.get(PROJECT_LABEL) == self.project
                    and labels.get("codeanalytics.broker.sonar") == "true"
                ):
                    run_cmd(
                        ["docker", "rm", "-f", info["Id"]],
                        "broker-sonar-cleanup",
                        timeout=30,
                    )
            except (ValueError, OSError, subprocess.SubprocessError):
                pass
            shutil.rmtree(folder)

    def dispatch(self, request):
        """Dispatch the closed schema using broker-owned paths and defaults."""
        operation, params, frozen = self.policy.validate(request)
        if operation == "health":
            return {"ok": True}
        if operation == "status":
            return {"states": self.status()}
        if operation == "available":
            return {"available": self.available(params["scanner"])}
        name = params["repo_name"]
        repo, report = self.root / "repos" / name, self.root / "reports" / name
        with self.scanner_databases(frozen):
            if operation == "sonarqube":
                return self.sonar(**params)
            if operation in {"trivy_fs", "dependency_check", "gitleaks"}:
                result = getattr(self, operation)(
                    **params, repo_path=repo, report_dir=report
                )
            elif operation == "osv":
                result = self.osv(name, repo)
            elif operation == "zap_prepare":
                result = self.zap_prepare(name, report)
            elif operation == "zap_scan":
                result = self.zap_scan(**params, label=f"zap-{name}")
            else:
                result = getattr(self, operation)(**params)
        if isinstance(result, bool):
            return {"ok": result}
        return {
            "ok": result[0],
            "output": result[1],
            "osv_found_no_packages": self.osv_found_no_packages,
            "osv_failed": self.osv_failed,
        }
