"""Unprivileged worker executor using semantic RPC instead of Docker access."""

import logging
from pathlib import Path

from scripts import sonar_analysis
from scripts.docker_broker.client import BrokerError, request
from scripts.executors.base import TRIVY_IMAGE_SUBDIR, Executor
from scripts.process_utils import ensure_report_dirs

LOG = logging.getLogger("broker-executor")


class BrokerExecutor(Executor):
    """No fallback to local Docker, arbitrary exec or caller-controlled mounts."""

    name = "broker"
    supports_image_scans = True

    def _call(self, operation, **params):
        try:
            return request(operation, frozen=self.databases_frozen, **params)
        except (BrokerError, OSError):
            LOG.error("Docker broker request failed: %s", operation)
            return {
                "ok": False,
                "output": "Docker broker request failed",
                "osv_failed": True,
            }

    def _scan(self, operation, **params):
        result = self._call(operation, **params)
        return bool(result.get("ok")), result.get("output", "")

    def available(self, scanner):
        return bool(self._call("available", scanner=scanner).get("available"))

    def trivy_fs(self, repo_name, repo_path, report_dir, report_name, severity):
        if not ensure_report_dirs(report_dir, "trivy", TRIVY_IMAGE_SUBDIR):
            return False, "Cannot prepare report directories"
        return self._scan(
            "trivy_fs", repo_name=repo_name, report_name=report_name, severity=severity
        )

    def trivy_image(self, repo_name, image, index, severity, timeout):
        return self._scan(
            "trivy_image",
            repo_name=repo_name,
            image=image,
            index=index,
            severity=severity,
            timeout=timeout,
        )

    def cleanup_trivy_images(self, repo_name):
        return bool(self._call("cleanup_trivy_images", repo_name=repo_name).get("ok"))

    def osv(self, repo_name, repo_path):
        result = self._call("osv", repo_name=repo_name)
        self.osv_found_no_packages = bool(result.get("osv_found_no_packages"))
        self.osv_failed = bool(result.get("osv_failed"))
        return bool(result.get("ok")), result.get("output", "")

    def dependency_check(self, repo_name, repo_path, report_dir, report_name, timeout):
        if not ensure_report_dirs(report_dir, "dependency_check"):
            return False, "Cannot prepare report directories"
        return self._scan(
            "dependency_check",
            repo_name=repo_name,
            report_name=report_name,
            timeout=timeout,
        )

    def gitleaks(self, repo_name, repo_path, report_dir, report_name):
        if not ensure_report_dirs(report_dir, "gitleaks"):
            return False, "Cannot prepare report directories"
        return self._scan("gitleaks", repo_name=repo_name, report_name=report_name)

    def zap_prepare(self, repo_name, report_dir):
        return ensure_report_dirs(report_dir, "zap")

    def zap_scan(self, repo_name, label, url, scan_type, report_name, timeout):
        return self._scan(
            "zap_scan",
            repo_name=repo_name,
            url=url,
            scan_type=scan_type,
            report_name=report_name,
            timeout=timeout,
        )

    def sonarqube(
        self,
        repo_name,
        repo_path,
        project_key,
        host_url,
        token,
        timeout,
        build_profile=None,
    ):
        if build_profile is not None:
            return False, "A build profile requires the native CI agent executor"
        work = sonar_analysis.prepare_work_dir(Path(repo_path))
        result = self._call(
            "sonarqube",
            repo_name=repo_name,
            project_key=project_key,
            host_url=host_url,
            token=token,
            timeout=timeout,
        )
        if result.get("ok") and result.get("task"):
            (work / sonar_analysis.REPORT_TASK).write_text(
                result["task"], encoding="utf-8"
            )
        return bool(result.get("ok")), result.get("output", "")
