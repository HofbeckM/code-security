"""
Scanner runners: execute one scanner for one repository and return its report.

Each run_<scanner>(repo, report_dir) function runs the scanner through the
selected executor (docker containers or native programs, SCAN_EXECUTOR, see
scripts/executors/) and returns the path of the new report under
reports/<repo>/<scanner>/ (None if the scanner failed or had nothing to scan).
Orchestration and ticket sync live in scripts/scan.py.
"""

import contextlib
import contextvars
import json
import os
import re
from collections.abc import Iterator
from pathlib import Path

from scripts import dependency_coverage, sonar_analysis
from scripts.config_manager import RepositoryConfig
from scripts.executors import TRIVY_IMAGE_SUBDIR, get_executor
from scripts.findings import IMAGE_SUMMARY_KEY
from utils.helpers import DEFAULT_SONAR_HOST_URL, local_now, setup_logging

logger = setup_logging("scanners")

PROJECT_ROOT = Path(__file__).parent.parent
REPOS_DIR = PROJECT_ROOT / "repos"
REPORTS_DIR = PROJECT_ROOT / "reports"

# The sonar-scanner indexes the complete repo and uploads the analysis;
# on a bind mount 900s were not enough for a large repository.
SONAR_TIMEOUT = int(os.getenv("SONAR_TIMEOUT", "3600"))


# ==========================================================================
# Helper functions
# ==========================================================================


def timestamp() -> str:
    return local_now().strftime("%Y%m%d-%H%M%S")


# Scanners that had nothing to scan in the current run (not a failure, but not
# a complete result either). Filled by the runners, read by the pipeline modes.
SKIPPED_SCANNERS: set[str] = set()

# Warnings of the current run about scans that saw no package although the
# source holds manifests. Cleared per scan run, read by the pipeline modes.
COVERAGE_WARNINGS: list[str] = []


def _scanned_nothing(scanner: str, repo_name: str, reason: str) -> bool:
    """
    True (and a warning) if the source has manifests but the scanner read none.

    Such a scan is broken, not clean: it must not count as complete, or the
    next sync would close every ticket of the scanner as "no longer found".
    """
    manifests = dependency_coverage.scannable_manifests(REPOS_DIR / repo_name)
    if not manifests:
        return False
    named = ", ".join(manifests[:3])
    more = f", +{len(manifests) - 3} more" if len(manifests) > 3 else ""
    message = (
        f"{scanner} scanned no package although the source holds manifests "
        f"({named}{more}): {reason}; the scan does not count as complete"
    )
    logger.error("[%s] %s", scanner, message)
    COVERAGE_WARNINGS.append(message)
    return True


def _skip(scanner: str, reason: str) -> None:
    """Records that a scanner had nothing to do and says why."""
    SKIPPED_SCANNERS.add(scanner)
    logger.info("[%s] skipped: %s", scanner, reason)


def sonar_project_key(repo: RepositoryConfig, key_suffix: str = "") -> str:
    """SonarQube project key (lowercase); pull requests use their own suffix."""
    return repo.name.lower() + key_suffix


# ==========================================================================
# Scanner functions
# ==========================================================================


# Set by the pipeline modes: True/False overrides TRIVY_IMAGE_SCAN, None leaves
# the decision to the environment.
_IMAGE_SCANS: contextvars.ContextVar[bool | None] = contextvars.ContextVar(
    "trivy_image_scans", default=None
)


@contextlib.contextmanager
def image_scan_policy(enabled: bool | None) -> Iterator[None]:
    """Inside this block the image scans are on/off regardless of the environment."""
    token = _IMAGE_SCANS.set(enabled)
    try:
        yield
    finally:
        _IMAGE_SCANS.reset(token)


def image_scans_enabled() -> bool:
    """Whether Trivy also scans the images referenced in the source tree."""
    forced = _IMAGE_SCANS.get()
    if forced is not None:
        return forced
    return os.getenv("TRIVY_IMAGE_SCAN", "true").lower() not in ("0", "false", "no")


def run_trivy(repo: RepositoryConfig, report_dir: Path) -> Path | None:
    """
    Runs Trivy: filesystem scan of the repo plus a scan of all referenced
    container images (Dockerfile FROM, Compose, Kubernetes - see
    scripts/image_refs.py). Everything ends up in ONE report because the
    Faraday import only reads the newest report per scanner.
    """
    executor = get_executor()
    if not executor.available("trivy"):
        return None
    image_scan = image_scans_enabled()
    if image_scan and not executor.supports_image_scans:
        # Skipping the images silently would make the next sync close their
        # tickets as "no longer found" - abort instead.
        logger.error(
            "Trivy image scans are not supported by the '%s' executor; "
            "set TRIVY_IMAGE_SCAN=false or use SCAN_EXECUTOR=docker",
            executor.name,
        )
        return None

    if not image_scan and not executor.supports_image_scans:
        logger.warning(
            "Trivy report without image results (%s executor): the tickets of "
            "image findings stay as they are (images count as not scanned)",
            executor.name,
        )

    report_name = f"trivy-{timestamp()}.json"
    previous_report = _latest_trivy_report(report_dir)

    severity = os.getenv("TRIVY_SEVERITY", "CRITICAL,HIGH,MEDIUM")
    ok, _output = executor.trivy_fs(
        repo.name, REPOS_DIR / repo.name, report_dir, report_name, severity
    )

    report_path = report_dir / "trivy" / report_name
    if not ok:
        report_path.unlink(missing_ok=True)
        logger.error("Trivy failed; discarding any incomplete report")
        return None
    if not report_path.exists():
        # Without a repo report, don't write an image-only report either: the
        # import would otherwise close all filesystem findings as "no longer found".
        logger.warning("Trivy report not found: %s", report_path)
        return None
    if _trivy_report_is_empty(report_path) and _scanned_nothing(
        "trivy", repo.name, "the report has no result (0 targets)"
    ):
        report_path.unlink(missing_ok=True)
        return None

    if image_scan:
        _add_image_scans(repo, report_path, previous_report, severity)

    logger.info("Trivy Report: %s", report_path)
    return report_path


def _trivy_report_is_empty(report_path: Path) -> bool:
    """A Trivy report without any result entry (no target was analyzed)."""
    try:
        data = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False  # unreadable reports are the parser's business
    return isinstance(data, dict) and not data.get("Results")


TRIVY_IMAGE_TIMEOUT = int(os.getenv("TRIVY_IMAGE_TIMEOUT", "900"))
TRIVY_IMAGE_MAX = int(os.getenv("TRIVY_IMAGE_MAX", "40"))
# Marker on every result from an image scan - allows finding an image's
# findings again in the next run (carried over on failure).
IMAGE_RESULT_KEY = "CodeAnalyticsImage"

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


def _scan_image(repo_name: str, image: str, index: int, severity: str):
    """Scans an image; returns (results, error text)."""
    out_local = REPORTS_DIR / repo_name / TRIVY_IMAGE_SUBDIR / f"image-{index}.json"
    ok, output = get_executor().trivy_image(
        repo_name, image, index, severity, TRIVY_IMAGE_TIMEOUT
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

    carried = _previous_image_results(previous_report)
    summary: list[dict] = []
    image_results: list[dict] = []
    for index, (image, sources) in enumerate(images):
        results, error = _scan_image(repo.name, image, index, severity)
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

    get_executor().cleanup_trivy_images(repo.name)
    scanned = sum(1 for e in summary if e["status"] == "scanned")
    logger.info(
        "Trivy image scan: %d/%d images scanned, %d finding blocks added",
        scanned,
        len(summary),
        len(image_results),
    )


def run_osv(repo: RepositoryConfig, report_dir: Path) -> Path | None:
    """Runs OSV-Scanner."""
    executor = get_executor()
    if not executor.available("osv"):
        return None

    report_name = f"osv-{timestamp()}.json"
    local_report = report_dir / "osv" / report_name
    local_report.parent.mkdir(parents=True, exist_ok=True)

    # OSV writes the report to stdout; the executor returns only stdout
    _ok, output = executor.osv(repo.name, REPOS_DIR / repo.name)
    if executor.osv_found_no_packages:
        if _scanned_nothing(
            "osv",
            repo.name,
            "exit 128 (no package sources); OSV also leaves out files that an "
            ".gitignore of the checkout or of a folder above it ignores",
        ):
            return None
        _skip("osv", "no package manifest found in the source")
        return None

    if executor.osv_failed:
        # OSV prints an empty result next to the error (for example when the
        # offline database is missing): that must not count as "no findings".
        logger.error(
            "OSV-Scanner failed (not a scan result); with frozen databases the "
            "local OSV database must exist already"
        )
        return None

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
    executor = get_executor()
    if not executor.available("dependency_check"):
        return None

    report_name = f"dependency_check-{timestamp()}.json"
    ok, _output = executor.dependency_check(
        repo.name,
        REPOS_DIR / repo.name,
        report_dir,
        report_name,
        int(os.getenv("DC_TIMEOUT", "3600")),
    )

    report_path = report_dir / "dependency_check" / report_name
    if not ok:
        report_path.unlink(missing_ok=True)
        logger.error("Dependency-Check failed; discarding any incomplete report")
        return None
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
    executor = get_executor()
    if not executor.available("gitleaks"):
        return None

    report_name = f"gitleaks-{timestamp()}.json"
    ok, _output = executor.gitleaks(
        repo.name, REPOS_DIR / repo.name, report_dir, report_name
    )

    report_path = report_dir / "gitleaks" / report_name
    if not ok:
        report_path.unlink(missing_ok=True)
        logger.error("Gitleaks failed; discarding any incomplete report")
        return None
    if report_path.exists():
        logger.info("Gitleaks Report: %s", report_path)
        return report_path

    # With --exit-code 0, findings do not masquerade as scanner failures.
    if ok:
        logger.info("Gitleaks: no secrets found")
        # Write an empty array so that the parser does not crash
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text("[]", encoding="utf-8")
        return report_path

    logger.warning("Gitleaks report not found: %s", report_path)
    return None


ZAP_TIMEOUT = int(os.getenv("ZAP_TIMEOUT", "3600"))


def run_zap(repo: RepositoryConfig, report_dir: Path) -> Path | None:
    """
    DAST scan of all enabled deployments of the repository with OWASP ZAP.

    Each deployment is scanned by scanners/zap/scripts/zap_scan.py inside the
    ZAP container; the results are combined into one report.
    """
    targets = [d for d in repo.deployments if d.enabled and d.url]
    if not targets:
        _skip("zap", f"no enabled deployments configured for {repo.name}")
        return None
    executor = get_executor()
    if not executor.available("zap"):
        return None

    executor.zap_prepare(repo.name, report_dir)
    stamp = timestamp()
    results = []
    for index, deployment in enumerate(targets):
        name = f"zap-target-{stamp}-{index}.json"
        executor.zap_scan(
            repo.name,
            f"zap-{repo.name}-{deployment.name}",
            deployment.url,
            deployment.zap_scan_type,
            name,
            ZAP_TIMEOUT,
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
    The native executor skips it (nothing is reported, so nothing is closed).
    """
    executor = get_executor()
    if not executor.available("unused_deps"):
        if "unused_deps" in executor.skipped_scanners:
            _skip("unused_deps", f"not run by the '{executor.name}' executor")
        return None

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


def run_sonarqube_scan(repo: RepositoryConfig, key_suffix: str = "") -> bool:
    """
    Runs the SonarQube analysis (sonar-scanner-cli via the selected executor).

    key_suffix: pull request runs upload under their own project key.
    """
    sonar_token = os.getenv("SONAR_TOKEN", "")
    sonar_url = os.getenv("SONAR_HOST_URL", DEFAULT_SONAR_HOST_URL)

    if not sonar_token:
        logger.warning("SONAR_TOKEN not set - skipping SonarQube")
        return False

    repo_path = REPOS_DIR / repo.name
    project_key = sonar_project_key(repo, key_suffix)

    executor = get_executor()
    if not executor.available("sonarqube"):
        return False

    ok, _output = executor.sonarqube(
        repo.name,
        repo_path,
        project_key,
        sonar_url,
        sonar_token,
        SONAR_TIMEOUT,
        build_profile=repo.build_profile,
    )
    return ok


def export_sonarqube_issues(
    repo: RepositoryConfig, report_dir: Path, key_suffix: str = ""
) -> Path | None:
    """Exports SonarQube issues as JSON for the Faraday import."""
    project_key = sonar_project_key(repo, key_suffix)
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


def export_own_sonarqube_issues(
    repo: RepositoryConfig, report_dir: Path, key_suffix: str
) -> bool:
    """
    Exports the issues of this run's own analysis of a shared project key.

    False (logged) if the analysis of this run cannot be shown to be the one
    that was read: no ``report-task.txt``, a failed task, or another upload to
    the same project before or after the export. Nothing is exported then.
    """
    project_key = sonar_project_key(repo, key_suffix)
    task_file = sonar_analysis.find_report_task(REPOS_DIR / repo.name)
    try:
        if task_file is None:
            raise sonar_analysis.SonarAnalysisError(
                f"{sonar_analysis.REPORT_TASK} of the scanner not found"
            )
        # pylint: disable-next=import-outside-toplevel
        from scripts.format_converter import export_own_sonarqube_findings

        sq_dir = report_dir / "sonarqube"
        sq_dir.mkdir(parents=True, exist_ok=True)
        result = export_own_sonarqube_findings(project_key, sq_dir, task_file)
    except sonar_analysis.SonarAnalysisError as exc:
        logger.error("[sonarqube] %s: no result of this run is used", exc)
        return False
    if result:
        logger.info("SonarQube Export: %s", result)
    return True


# Container scanners by scan type (SonarQube runs separately, see scan.py)
SCANNER_MAP = {
    "trivy": run_trivy,
    "osv": run_osv,
    "dependency_check": run_dependency_check,
    "gitleaks": run_gitleaks,
    "unused_deps": run_unused_deps,
    "zap": run_zap,
}
