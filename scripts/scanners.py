"""
Scanner runners: execute one scanner for one repository and return its report.

Each run_<scanner>(repo, report_dir) function runs the scanner in its
container (docker exec) or as a subprocess and returns the path of the new
report under reports/<repo>/<scanner>/ (None if the scanner failed or had
nothing to scan). Orchestration and ticket sync live in scripts/scan.py.
"""

import json
import os
import re
from pathlib import Path

from scripts.config_manager import RepositoryConfig
from scripts.process_utils import (
    ensure_container_running,
    ensure_report_dir_writable,
    host_path,
    make_writable_dirs,
    run_as_root,
    run_cmd,
)
from utils.helpers import DEFAULT_SONAR_HOST_URL, local_now, setup_logging

logger = setup_logging("scanners")

PROJECT_ROOT = Path(__file__).parent.parent
REPOS_DIR = PROJECT_ROOT / "repos"
REPORTS_DIR = PROJECT_ROOT / "reports"

# Scanner container names (from docker-compose.yml)
SCANNER_CONTAINERS = {
    "trivy": "trivy_scanner",
    "osv": "osv_scanner",
    "gitleaks": "gitleaks_scanner",
    "dependency_check": "dependency_check_scanner",
    "zap": "zap_scanner",
}

MSG_CONTAINER_NOT_RUNNING = "Container %s is not running!"

# The sonar-scanner indexes the complete repo and uploads the analysis;
# on a bind mount 900s were not enough for a large repository.
SONAR_TIMEOUT = int(os.getenv("SONAR_TIMEOUT", "3600"))
SONAR_SCANNER_IMAGE = os.getenv("SONAR_SCANNER_IMAGE", "sonarsource/sonar-scanner-cli")


# ==========================================================================
# Helper functions
# ==========================================================================


def timestamp() -> str:
    return local_now().strftime("%Y%m%d-%H%M%S")


# ==========================================================================
# Scanner functions
# ==========================================================================


def run_trivy(repo: RepositoryConfig, report_dir: Path) -> Path | None:
    """
    Runs Trivy: filesystem scan of the repo plus a scan of all referenced
    container images (Dockerfile FROM, Compose, Kubernetes - see
    scripts/image_refs.py). Everything ends up in ONE report because the
    Faraday import only reads the newest report per scanner.
    """
    container = SCANNER_CONTAINERS["trivy"]
    if not ensure_container_running(container):
        logger.error(MSG_CONTAINER_NOT_RUNNING, container)
        return None

    scan_path = f"/scan/{repo.name}"
    report_name = f"trivy-{timestamp()}.json"
    report_docker = f"/reports/{repo.name}/trivy/{report_name}"
    previous_report = _latest_trivy_report(report_dir)

    # Create the report directories in the container (writable, so that the
    # merged report can also be replaced during a native run)
    make_writable_dirs(
        container,
        [f"/reports/{repo.name}/trivy", f"/reports/{repo.name}/{TRIVY_IMAGE_SUBDIR}"],
    )

    severity = os.getenv("TRIVY_SEVERITY", "CRITICAL,HIGH,MEDIUM")
    _ok, _output = run_cmd(
        [
            "docker",
            "exec",
            container,
            "trivy",
            "fs",
            "--insecure",
            "--severity",
            severity,
            "--format",
            "json",
            "--output",
            report_docker,
            "--skip-java-db-update",
            scan_path,
        ],
        f"trivy-{repo.name}",
        timeout=600,
    )

    report_path = report_dir / "trivy" / report_name
    if not report_path.exists():
        # Without a repo report, don't write an image-only report either: the
        # import would otherwise close all filesystem findings as "no longer found".
        logger.warning("Trivy report not found: %s", report_path)
        return None

    if os.getenv("TRIVY_IMAGE_SCAN", "true").lower() not in ("0", "false", "no"):
        _add_image_scans(repo, report_path, previous_report, severity)

    logger.info("Trivy Report: %s", report_path)
    return report_path


# Temporary individual reports of the image scans (merged into the Trivy
# report and deleted afterwards).
TRIVY_IMAGE_SUBDIR = "trivy_images"
TRIVY_IMAGE_TIMEOUT = int(os.getenv("TRIVY_IMAGE_TIMEOUT", "900"))
TRIVY_IMAGE_MAX = int(os.getenv("TRIVY_IMAGE_MAX", "40"))
# Marker on every result from an image scan - allows finding an image's
# findings again in the next run (carried over on failure).
IMAGE_RESULT_KEY = "CodeAnalyticsImage"
IMAGE_SUMMARY_KEY = "CodeAnalyticsImages"

_AUTH_ERROR_RE = re.compile(
    r"unauthorized|authentication required|denied|no basic auth credentials|401",
    re.IGNORECASE,
)
_NOT_FOUND_RE = re.compile(r"manifest unknown|not found|name unknown", re.IGNORECASE)


def _latest_trivy_report(report_dir: Path) -> Path | None:
    reports = sorted((report_dir / "trivy").glob("trivy-*.json"))
    return reports[-1] if reports else None


def _image_failure_reason(output: str) -> str:
    if _AUTH_ERROR_RE.search(output or ""):
        return "Registry requires credentials (see deployment/trivy/README.md)"
    if _NOT_FOUND_RE.search(output or ""):
        return "Image/tag not found in the registry"
    if output == "TIMEOUT":
        return f"Timeout after {TRIVY_IMAGE_TIMEOUT}s"
    lines = [line for line in (output or "").strip().splitlines() if line.strip()]
    return lines[-1][:300] if lines else "unknown error"


def _image_target(image: str, result: dict) -> str:
    """
    Stable target name for image findings. Trivy appends the distribution to
    the OS result ("python:3.12 (debian 12.8)") - that would create new
    tickets on every base image update.
    """
    if result.get("Class") == "os-pkgs":
        return f"image:{image}"
    return f"image:{image} > {result.get('Target', '')}"


def _previous_image_results(previous_report: Path | None) -> dict[str, list[dict]]:
    if not previous_report:
        return {}
    try:
        data = json.loads(previous_report.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    carried: dict[str, list[dict]] = {}
    for result in data.get("Results") or []:
        image = result.get(IMAGE_RESULT_KEY)
        if image:
            carried.setdefault(image, []).append(result)
    return carried


def _scan_image(container: str, repo_name: str, image: str, index: int, severity: str):
    """Scans an image; returns (results, error text)."""
    out_docker = f"/reports/{repo_name}/{TRIVY_IMAGE_SUBDIR}/image-{index}.json"
    out_local = REPORTS_DIR / repo_name / TRIVY_IMAGE_SUBDIR / f"image-{index}.json"
    ok, output = run_cmd(
        [
            "docker",
            "exec",
            container,
            "trivy",
            "image",
            "--insecure",
            # First the registry (current state of the tag), then the local
            # Docker daemon (e.g. locally built or already pulled images).
            "--image-src",
            "remote,docker",
            "--scanners",
            "vuln",
            "--severity",
            severity,
            "--format",
            "json",
            "--output",
            out_docker,
            "--skip-java-db-update",
            "--skip-version-check",
            "--timeout",
            f"{max(TRIVY_IMAGE_TIMEOUT - 30, 60)}s",
            image,
        ],
        f"trivy-image-{repo_name}-{index}",
        timeout=TRIVY_IMAGE_TIMEOUT,
    )
    if not ok or not out_local.exists():
        return None, _image_failure_reason(output)
    try:
        data = json.loads(out_local.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return None, f"Report not readable: {exc}"
    results = []
    for result in data.get("Results") or []:
        result = dict(result)
        result["Target"] = _image_target(image, result)
        result[IMAGE_RESULT_KEY] = image
        results.append(result)
    return results, None


def _add_image_scans(
    repo: RepositoryConfig,
    report_path: Path,
    previous_report: Path | None,
    severity: str,
) -> None:
    """Scans all referenced images and appends them to the Trivy report."""
    # pylint: disable-next=import-outside-toplevel
    from scripts.image_refs import find_image_refs

    refs = find_image_refs(REPOS_DIR / repo.name)
    for entry in refs.unresolved:
        logger.warning(
            "Image not resolvable (variable %s without default): %s in %s",
            entry["variable"],
            entry["ref"],
            entry["source"],
        )
    images = list(refs.images.items())
    if len(images) > TRIVY_IMAGE_MAX:
        logger.warning(
            "%d images found, scanning only the first %d (TRIVY_IMAGE_MAX)",
            len(images),
            TRIVY_IMAGE_MAX,
        )
        images = images[:TRIVY_IMAGE_MAX]
    logger.info("Trivy image scan: %d images in %s", len(images), repo.name)

    container = SCANNER_CONTAINERS["trivy"]
    carried = _previous_image_results(previous_report)
    summary: list[dict] = []
    image_results: list[dict] = []
    for index, (image, sources) in enumerate(images):
        results, error = _scan_image(container, repo.name, image, index, severity)
        entry = {"image": image, "sources": sources, "status": "scanned"}
        if results is not None:
            image_results.extend(results)
            entry["vulnerabilities"] = sum(
                len(r.get("Vulnerabilities") or []) for r in results
            )
        else:
            entry["status"] = "failed"
            entry["error"] = error
            # Don't close existing tickets of this image just because the
            # registry is currently unreachable: carry over the last state.
            if image in carried:
                image_results.extend(carried[image])
                entry["carried_over_from"] = previous_report.name
            logger.warning("Image scan failed: %s - %s", image, error)
        summary.append(entry)
    for entry in refs.unresolved:
        summary.append(
            {
                "image": entry["ref"],
                "sources": [entry["source"]],
                "status": "unresolved",
                "error": f"Variable {entry['variable']} without default",
            }
        )

    data = json.loads(report_path.read_text(encoding="utf-8"))
    data["Results"] = (data.get("Results") or []) + image_results
    data[IMAGE_SUMMARY_KEY] = summary
    tmp = report_path.with_name(report_path.name + ".tmp")
    tmp.write_text(json.dumps(data), encoding="utf-8")
    os.replace(tmp, report_path)

    run_as_root(
        container,
        ["rm", "-rf", f"/reports/{repo.name}/{TRIVY_IMAGE_SUBDIR}"],
        "cleanup-trivy-images",
        timeout=60,
    )
    scanned = sum(1 for e in summary if e["status"] == "scanned")
    logger.info(
        "Trivy image scan: %d/%d images scanned, %d finding blocks added",
        scanned,
        len(summary),
        len(image_results),
    )


def run_osv(repo: RepositoryConfig, report_dir: Path) -> Path | None:
    """Runs OSV-Scanner."""
    container = SCANNER_CONTAINERS["osv"]
    if not ensure_container_running(container):
        logger.error(MSG_CONTAINER_NOT_RUNNING, container)
        return None

    scan_path = f"/scan/{repo.name}"
    report_name = f"osv-{timestamp()}.json"
    local_report = report_dir / "osv" / report_name
    local_report.parent.mkdir(parents=True, exist_ok=True)

    # OSV writes to stdout instead of --output
    # Binary is located at /osv-scanner (not in PATH)
    # stderr is redirected inside the container, only stdout (JSON) is captured
    _ok, output = run_cmd(
        [
            "docker",
            "exec",
            container,
            "sh",
            "-c",
            f"/osv-scanner --format json --recursive {scan_path} 2>/dev/null",
        ],
        f"osv-{repo.name}",
        timeout=300,
    )

    if output.strip():
        # Extract only the JSON part (OSV may print warnings)
        json_start = output.find("{")
        if json_start >= 0:
            json_output = output[json_start:]
            # Write without BOM (important for json.load)
            local_report.write_bytes(json_output.encode("utf-8"))
            logger.info("OSV Report: %s", local_report)
            return local_report

    logger.warning("No OSV output received")
    return None


def run_dependency_check(repo: RepositoryConfig, report_dir: Path) -> Path | None:
    """
    Runs OWASP Dependency-Check (SCA against the NVD).

    Complements OSV: Dependency-Check matches artifacts against the NVD via
    CPE/package URL and thus also finds vendored binaries/JARs that are not
    listed in any lockfile.
    """
    container = SCANNER_CONTAINERS["dependency_check"]
    if not ensure_container_running(container):
        logger.error(MSG_CONTAINER_NOT_RUNNING, container)
        return None

    # Dependency-Check runs as UID 1000 and creates its subdirectory itself -
    # that fails on a root-owned folder created on the host side.
    ensure_report_dir_writable(container, repo.name)

    report_name = f"dependency_check-{timestamp()}.json"

    # The scan logic (NVD key, suppressions, report renaming) lives in the
    # container wrapper so that the API key does not show up in the process list.
    ok, _output = run_cmd(
        [
            "docker",
            "exec",
            container,
            "/scanner/run-scan.sh",
            repo.name,
            report_name,
        ],
        f"dependency-check-{repo.name}",
        timeout=int(os.getenv("DC_TIMEOUT", "3600")),
    )

    report_path = report_dir / "dependency_check" / report_name
    if report_path.exists():
        logger.info("Dependency-Check Report: %s", report_path)
        return report_path

    logger.warning(
        "Dependency-Check report not found: %s (exit status ok=%s)",
        report_path,
        ok,
    )
    return None


def run_gitleaks(repo: RepositoryConfig, report_dir: Path) -> Path | None:
    """Runs the Gitleaks secret scan."""
    container = SCANNER_CONTAINERS["gitleaks"]
    if not ensure_container_running(container):
        logger.error(MSG_CONTAINER_NOT_RUNNING, container)
        return None

    scan_path = f"/scan/{repo.name}"
    report_name = f"gitleaks-{timestamp()}.json"
    report_docker = f"/reports/{repo.name}/gitleaks/{report_name}"

    run_cmd(
        ["docker", "exec", container, "mkdir", "-p", f"/reports/{repo.name}/gitleaks"],
        "mkdir-gitleaks",
    )

    ok, _output = run_cmd(
        [
            "docker",
            "exec",
            container,
            "gitleaks",
            "detect",
            "--source",
            scan_path,
            "--report-format",
            "json",
            "--report-path",
            report_docker,
            "--no-git",
            # Secrets never end up in the report (and thus in tickets/AI).
            "--redact",
        ],
        f"gitleaks-{repo.name}",
        timeout=300,
    )

    report_path = report_dir / "gitleaks" / report_name
    if report_path.exists():
        logger.info("Gitleaks Report: %s", report_path)
        return report_path

    # Gitleaks exit 0 = no secrets = empty report
    if ok:
        logger.info("Gitleaks: no secrets found")
        # Write an empty array so that the parser does not crash
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text("[]", encoding="utf-8")
        return report_path

    logger.warning("Gitleaks report not found: %s", report_path)
    return None


ZAP_TIMEOUT = int(os.getenv("ZAP_TIMEOUT", "3600"))
# zap_scan.py scan types per deployment setting zap_scan_type
_ZAP_TYPES = {"baseline": "spider", "full": "full", "api": "full"}


def run_zap(repo: RepositoryConfig, report_dir: Path) -> Path | None:
    """
    DAST scan of all enabled deployments of the repository with OWASP ZAP.

    Each deployment is scanned by scanners/zap/scripts/zap_scan.py inside the
    ZAP container; the results are combined into one report.
    """
    targets = [d for d in repo.deployments if d.enabled and d.url]
    if not targets:
        logger.info("ZAP: no enabled deployments configured for %s", repo.name)
        return None
    container = SCANNER_CONTAINERS["zap"]
    if not ensure_container_running(container):
        logger.error(MSG_CONTAINER_NOT_RUNNING, container)
        return None

    zap_dir = f"/zap/reports/{repo.name}/zap"
    make_writable_dirs(container, [zap_dir])
    stamp = timestamp()
    results = []
    for index, deployment in enumerate(targets):
        name = f"zap-target-{stamp}-{index}.json"
        run_cmd(
            [
                "docker",
                "exec",
                "-e",
                "ZAP_HOST=localhost",
                "-e",
                "ZAP_PORT=8080",
                container,
                "python3",
                "/zap/scripts/zap_scan.py",
                deployment.url,
                "--type",
                _ZAP_TYPES.get(deployment.zap_scan_type, "spider"),
                "--output",
                f"{zap_dir}/{name}",
            ],
            f"zap-{repo.name}-{deployment.name}",
            timeout=ZAP_TIMEOUT,
        )
        partial = report_dir / "zap" / name
        if partial.exists():
            data = json.loads(partial.read_text(encoding="utf-8"))
            results.append({"target": deployment.url, "alerts": data.get("alerts", [])})
            partial.unlink()
        else:
            logger.warning("ZAP: no report for %s", deployment.url)
    if not results:
        return None
    report = report_dir / "zap" / f"zap-{stamp}.json"
    report.write_text(json.dumps({"targets": results}, indent=2), encoding="utf-8")
    logger.info("ZAP Report: %s", report)
    return report


def run_unused_deps(repo: RepositoryConfig, report_dir: Path) -> Path | None:
    """
    Runs the unused-dependencies scan:
      - Python: pip-check-reqs + vulture
      - Node.js: depcheck (for every package.json found)

    Runs on the host (not in Docker) because the tools analyze the locally
    checked-out repo copy as well as the installed Python/Node environment.
    """
    # Imported here to avoid a circular dependency
    # pylint: disable-next=import-outside-toplevel
    from scripts.run_unused_deps import (
        find_node_projects,
        run_depcheck,
        run_pip_check_reqs,
        run_vulture,
        summarize,
    )

    repo_path = REPOS_DIR / repo.name
    if not repo_path.exists():
        logger.error("Repo directory not found: %s", repo_path)
        return None

    report_name = f"unused_deps-{timestamp()}.json"
    out_dir = report_dir / "unused_deps"
    out_dir.mkdir(parents=True, exist_ok=True)
    local_report = out_dir / report_name

    source_dir = str(repo_path)
    exclude_dirs = ["*test*", "*tests*", "__pycache__", ".venv", "node_modules"]

    # pip-check-reqs
    logger.info("[unused_deps] pip-check-reqs on %s", source_dir)
    pip_results = run_pip_check_reqs(source_dir)

    # vulture
    logger.info("[unused_deps] vulture on %s", source_dir)
    vulture_results = run_vulture(
        source_dir,
        min_confidence=80,
        exclude_patterns=exclude_dirs,
    )

    # depcheck (Node.js)
    node_projects = find_node_projects(source_dir, exclude_patterns=["static"])
    logger.info(
        "[unused_deps] depcheck on %d Node.js project(s) in %s",
        len(node_projects),
        source_dir,
    )
    depcheck_results = run_depcheck(node_projects)

    report_data, _total = summarize(pip_results, vulture_results, depcheck_results)
    local_report.write_text(
        json.dumps(report_data, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    logger.info("Unused-Deps Report: %s", local_report)
    return local_report


def run_sonarqube_scan(repo: RepositoryConfig) -> bool:
    """
    Runs the SonarQube analysis.

    Uses sonar-scanner-cli as a Docker container in devsecops-net.
    """
    sonar_token = os.getenv("SONAR_TOKEN", "")
    sonar_url = os.getenv("SONAR_HOST_URL", DEFAULT_SONAR_HOST_URL)

    if not sonar_token:
        logger.warning("SONAR_TOKEN not set - skipping SonarQube")
        return False

    repo_path = REPOS_DIR / repo.name
    project_key = repo.name.lower()  # SonarQube key is lowercase

    # Run sonar-scanner-cli in the Docker network
    ok, _output = run_cmd(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            os.getenv("NETWORK_NAME", "devsecops-net"),
            "-v",
            f"{host_path(repo_path)}:/usr/src",
            SONAR_SCANNER_IMAGE,
            f"-Dsonar.projectKey={project_key}",
            f"-Dsonar.projectName={repo.name}",
            f"-Dsonar.host.url={sonar_url}",
            f"-Dsonar.token={sonar_token}",
            "-Dsonar.sources=.",
            # A repo's own sonar-project.properties is often tailored to the
            # layout of its build pipeline (e.g. paths prefixed with the
            # project folder). If the test paths do not exist in the shallow
            # clone, the scanner fails hard with "Invalid value of
            # sonar.tests". Overridden as empty, it analyzes everything as
            # source code.
            "-Dsonar.tests=",
        ],
        f"sonarqube-{repo.name}",
        timeout=SONAR_TIMEOUT,
    )
    return ok


def export_sonarqube_issues(repo: RepositoryConfig, report_dir: Path) -> Path | None:
    """Exports SonarQube issues as JSON for the Faraday import."""
    project_key = repo.name.lower()  # SonarQube key is lowercase
    try:
        # Imported here to avoid a circular dependency
        # pylint: disable-next=import-outside-toplevel
        from scripts.format_converter import export_sonarqube_findings

        sq_dir = report_dir / "sonarqube"
        sq_dir.mkdir(parents=True, exist_ok=True)
        result = export_sonarqube_findings(project_key, sq_dir)
        if result:
            logger.info("SonarQube Export: %s", result)
        return result
    # The export is optional and must not abort the scan run
    # pylint: disable-next=broad-exception-caught
    except Exception:
        logger.exception("SonarQube export failed")
        return None


# Container scanners by scan type (SonarQube runs separately, see scan.py)
SCANNER_MAP = {
    "trivy": run_trivy,
    "osv": run_osv,
    "dependency_check": run_dependency_check,
    "gitleaks": run_gitleaks,
    "unused_deps": run_unused_deps,
    "zap": run_zap,
}
