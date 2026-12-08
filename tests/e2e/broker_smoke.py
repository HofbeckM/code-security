"""Run inside the unprivileged worker on a disposable full-stack CI runner."""

import json
import os
import shutil
from pathlib import Path

from scripts import sonar_analysis
from scripts.docker_broker.client import BrokerError, request
from scripts.executors.broker import BrokerExecutor
from scripts.format_converter import export_own_sonarqube_findings


def main():
    """Assert the real boundary and retain source/image/Sonar functionality."""
    assert os.getuid() != 0
    assert not Path("/var/run/docker.sock").exists()
    assert not Path("/run/docker.sock").exists()
    assert request("health")["ok"]
    assert request("status")["states"]["arq_worker"]["state"] == "running"
    forbidden = [
        ("exec", {"argv": ["sh", "-c", "id"]}),
        ("run", {"image": "alpine", "privileged": True, "mounts": ["/:/host"]}),
        ("status", {"container": "unrelated-container"}),
        (
            "trivy_fs",
            {"repo_name": "../escape", "report_name": "x.json", "severity": "HIGH"},
        ),
        (
            "sonarqube",
            {
                "repo_name": "demo",
                "project_key": "demo",
                "host_url": "http://sonarqube:9000",
                "token": "synthetic",
                "timeout": 60,
                "image": "evil",
            },
        ),
    ]
    for operation, params in forbidden:
        try:
            request(operation, **params)
        except BrokerError:
            continue
        raise AssertionError(f"Forbidden broker operation accepted: {operation}")
    print(
        "Broker rejects arbitrary commands, privileged containers, "
        "host mounts and path traversal"
    )
    root = Path("/workspace")
    name = "broker-smoke"
    repo, report = root / "repos" / name, root / "reports" / name
    repo.mkdir()
    report.mkdir()
    (repo / "app.py").write_text("def double(value):\n    return value * 2\n")
    (repo / "app.js").write_text("export const double = value => value * 2;\n")
    executor = BrokerExecutor()
    try:
        (report / "trivy_images").mkdir(mode=0o777)
        assert executor.trivy_image(
            name, "codeanalytics/broker-smoke:integration", 0, "HIGH,CRITICAL", 300
        )[0]
        assert (report / "trivy_images" / "image-0.json").is_file()
        print("Trivy scans a local-only image archive without a daemon socket")
        url = "http://sonarqube:9000"
        assert executor.sonarqube(
            name, repo, name, url, os.environ["SONAR_TOKEN"], 600
        )[0]
        task = sonar_analysis.find_report_task(repo)
        assert task is not None
        result = export_own_sonarqube_findings(
            name,
            report / "sonarqube",
            task,
            sonar_url=url,
            sonar_token=os.environ["SONAR_TOKEN"],
        )
        assert result is None or result.is_file()
        print(
            "Real SonarQube analysis, own-task verification and export "
            "passed through broker"
        )
        link = root / "repos" / "broker-root-link"
        link.symlink_to("/etc", target_is_directory=True)
        try:
            assert not executor.sonarqube(
                "broker-root-link", link, name, url, os.environ["SONAR_TOKEN"], 60
            )[0]
        finally:
            link.unlink()
        print("Sonar source-root symlink is rejected")
    finally:
        sonar_analysis.remove_work_dir(repo)
        sonar_analysis.remove_work_dir(root / "repos" / "broker-root-link")
        shutil.rmtree(repo)
        shutil.rmtree(report)
    assert os.environ.get("SCAN_EXECUTOR") == "broker"
    print(json.dumps({"docker_isolation": "passed", "real_sonar_export": "passed"}))


if __name__ == "__main__":
    main()
