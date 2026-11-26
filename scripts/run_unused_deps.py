#!/usr/bin/env python3
"""
Unused Dependencies Scanner Wrapper.

Checks Python projects with pip-check-reqs (missing/unused dependencies)
and vulture (dead code) as well as Node.js projects with depcheck
(missing/unused npm dependencies).
"""

# The project imports deliberately follow the sys.path bootstrap below so the
# script stays executable directly (not only as a module).
# pylint: disable=wrong-import-position

import argparse
import json
import os
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from utils.helpers import save_report, send_notification, setup_logging

logger = setup_logging("unused-deps-scanner")

# In the pipeline container the repo lives on a bind mount; pip-check-reqs and
# vulture take many times their native runtime there.
TOOL_TIMEOUT = int(os.getenv("UNUSED_DEPS_TIMEOUT", "900"))


def _tool_path(name: str) -> str:
    """
    Resolves the path of a console script of the running Python environment.

    The tools are installed next to `sys.executable`. That directory is only on
    the PATH when the venv is activated - when the interpreter is invoked
    directly (and in the pipeline container) they would otherwise be "not
    installed".
    """
    suffix = ".exe" if sys.platform == "win32" else ""
    candidate = Path(sys.executable).parent / f"{name}{suffix}"
    return str(candidate) if candidate.is_file() else name


def _has_project_dependencies(pyproject: Path) -> bool:
    """pyproject.toml with PEP 621 dependencies (the only ones pip-check-reqs reads)."""
    try:
        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return False
    return "dependencies" in (data.get("project") or {})


def _resolve_requirements_file(
    source_dir: str, requirements_file: str | None
) -> Path | None:
    """
    Resolves the dependency file (None = not present): explicitly given,
    else requirements.txt, else pyproject.toml with [project].
    """
    if requirements_file:
        candidate = Path(requirements_file)
        return candidate if candidate.is_file() else None
    requirements = Path(source_dir) / "requirements.txt"
    if requirements.is_file():
        return requirements
    pyproject = Path(source_dir) / "pyproject.toml"
    return pyproject if _has_project_dependencies(pyproject) else None


def _run_pip_check_tool(
    tool: str,
    source_dir: str,
    requirements_path: Path | None,
) -> tuple[list[str], list[str]]:
    """
    Runs pip-missing-reqs or pip-extra-reqs.

    Returns:
        Tuple (found lines, error messages)
    """
    cmd = [
        _tool_path(tool),
        "--ignore-file=**/test*",
        "--ignore-file=**/tests*",
    ]
    if requirements_path:
        cmd.append(f"--requirements-file={requirements_path}")
    cmd.append(source_dir)

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=TOOL_TIMEOUT,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return [], [f"{tool} Timeout"]
    except FileNotFoundError:
        return [], [f"{tool} not installed"]

    # pip-check-reqs logs everything to stderr (stdout stays empty). The findings
    # follow the heading "Missing requirements:" or "Extra requirements:";
    # anything before it is just notes about packages that are not installed.
    lines = (result.stderr or "").strip().splitlines()
    header = next(
        (i for i, line in enumerate(lines) if line.rstrip().endswith("requirements:")),
        None,
    )
    if header is None:
        return [], []

    findings = [line.strip() for line in lines[header + 1 :] if line.strip()]
    return findings, []


def run_pip_check_reqs(
    source_dir: str,
    requirements_file: str | None = None,
) -> dict:
    """
    Runs pip-check-reqs to find unused and missing dependencies.

    Args:
        source_dir: Source code directory
        requirements_file: Path to requirements.txt or pyproject.toml. If not
            given, `<source_dir>/requirements.txt` is used, else
            `<source_dir>/pyproject.toml` (if it has [project] dependencies).

    Returns:
        Dictionary with results
    """
    logger.info("Checking dependencies in: %s", source_dir)

    requirements_path = _resolve_requirements_file(source_dir, requirements_file)
    if requirements_path:
        logger.info("Using requirements file: %s", requirements_path)
    else:
        logger.warning(
            "No requirements.txt/pyproject.toml found - "
            "pip-check-reqs uses its default"
        )

    missing, missing_errors = _run_pip_check_tool(
        "pip-missing-reqs", source_dir, requirements_path
    )
    unused, unused_errors = _run_pip_check_tool(
        "pip-extra-reqs", source_dir, requirements_path
    )

    return {
        "missing": missing,
        "unused": unused,
        "errors": missing_errors + unused_errors,
    }


def run_vulture(
    source_dir: str,
    min_confidence: int = 80,
    exclude_patterns: list[str] | None = None,
) -> dict:
    """
    Runs Vulture to find unused Python code.

    Args:
        source_dir: Source code directory
        min_confidence: Minimum confidence for findings
        exclude_patterns: Path patterns to exclude

    Returns:
        Dictionary with results
    """
    logger.info("Searching for unused code in: %s", source_dir)

    results = {
        "unused_code": [],
        "unused_imports": [],
        "unused_variables": [],
        "unused_functions": [],
        "unused_classes": [],
        "errors": [],
    }

    cmd = [
        _tool_path("vulture"),
        source_dir,
        f"--min-confidence={min_confidence}",
    ]

    if exclude_patterns:
        for pattern in exclude_patterns:
            cmd.append(f"--exclude={pattern}")

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=TOOL_TIMEOUT,
            check=False,
        )

        for line in result.stdout.strip().split("\n"):
            if not line:
                continue

            line_lower = line.lower()

            if "unused import" in line_lower:
                results["unused_imports"].append(line)
            elif "unused variable" in line_lower:
                results["unused_variables"].append(line)
            elif "unused function" in line_lower:
                results["unused_functions"].append(line)
            elif "unused class" in line_lower:
                results["unused_classes"].append(line)
            else:
                results["unused_code"].append(line)

    except subprocess.TimeoutExpired:
        results["errors"].append("vulture Timeout")
    except FileNotFoundError:
        results["errors"].append("vulture not installed")

    return results


def find_node_projects(
    source_dir: str,
    exclude_patterns: list[str] | None = None,
) -> list[str]:
    """
    Finds all Node.js project directories (with package.json) below
    source_dir.

    node_modules as well as bundled third-party/vendor directories
    (e.g. bundled frontend plugins) are skipped, since they are not the
    project's own dependencies.

    Args:
        source_dir: Root directory of the search
        exclude_patterns: Additional directory names to skip

    Returns:
        List of directory paths containing a package.json
    """
    default_excludes = {"node_modules", ".git", "__pycache__", ".venv", "vendor"}
    all_excludes = default_excludes | set(exclude_patterns or [])

    root = Path(source_dir)
    if not root.exists():
        return []

    projects = []
    for package_json in root.rglob("package.json"):
        rel_parts = package_json.relative_to(root).parts
        if any(part in all_excludes for part in rel_parts):
            continue
        projects.append(str(package_json.parent))

    return sorted(projects)


def run_depcheck(
    project_dirs: list[str],
    ignore_patterns: list[str] | None = None,
) -> dict:
    """
    Runs depcheck (via npx) for Node.js projects to find unused and
    missing npm dependencies.

    Args:
        project_dirs: Directories with a package.json
        ignore_patterns: Glob patterns depcheck should ignore

    Returns:
        Dictionary with results per project
    """
    results: dict = {"projects": {}, "errors": []}

    if not project_dirs:
        return results

    logger.info("Checking %d Node.js project(s) with depcheck", len(project_dirs))

    # If depcheck is installed (as in the pipeline container), it is called
    # directly; otherwise npx fetches it at runtime. On Windows both are .cmd
    # scripts that subprocess cannot find without a full path - hence which().
    depcheck_path = shutil.which("depcheck")
    base_cmd = (
        [depcheck_path]
        if depcheck_path
        else [shutil.which("npx") or "npx", "--yes", "depcheck"]
    )

    for project_dir in project_dirs:
        cmd = [*base_cmd, project_dir, "--json"]
        if ignore_patterns:
            cmd.append(f"--ignore-patterns={','.join(ignore_patterns)}")

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=TOOL_TIMEOUT,
                check=False,
            )

            if not result.stdout.strip():
                results["errors"].append(
                    f"{project_dir}: no output from depcheck "
                    f"({result.stderr.strip()[:200]})"
                )
                continue

            try:
                report = json.loads(result.stdout)
            except json.JSONDecodeError:
                results["errors"].append(
                    f"{project_dir}: depcheck output could not be parsed"
                )
                continue

            results["projects"][project_dir] = {
                "dependencies": report.get("dependencies", []),
                "devDependencies": report.get("devDependencies", []),
                "missing": list(report.get("missing", {}).keys()),
            }

        except subprocess.TimeoutExpired:
            results["errors"].append(f"{project_dir}: depcheck Timeout")
        except FileNotFoundError:
            results["errors"].append("depcheck/npx not installed")
            break

    return results


def count_findings(
    pip_results: dict,
    vulture_results: dict,
    depcheck_results: dict | None = None,
) -> dict[str, int]:
    """
    Counts all findings.

    Args:
        pip_results: pip-check-reqs results
        vulture_results: Vulture results
        depcheck_results: depcheck results (Node.js)

    Returns:
        Dictionary of category -> count
    """
    depcheck_results = depcheck_results or {}
    node_projects = depcheck_results.get("projects", {})

    node_unused = sum(
        len(p.get("dependencies", [])) + len(p.get("devDependencies", []))
        for p in node_projects.values()
    )
    node_missing = sum(len(p.get("missing", [])) for p in node_projects.values())

    # Count errors too: without this value a scan that did not run at all
    # (e.g. missing npx) looks like a clean result in the summary.
    scan_errors = sum(
        len(r.get("errors", []))
        for r in (pip_results, vulture_results, depcheck_results)
    )

    return {
        "missing_deps": len(pip_results.get("missing", [])) + node_missing,
        "unused_deps": len(pip_results.get("unused", [])) + node_unused,
        "unused_imports": len(vulture_results.get("unused_imports", [])),
        "unused_variables": len(vulture_results.get("unused_variables", [])),
        "unused_functions": len(vulture_results.get("unused_functions", [])),
        "unused_classes": len(vulture_results.get("unused_classes", [])),
        "unused_code": len(vulture_results.get("unused_code", [])),
        "unused_node_deps": node_unused,
        "missing_node_deps": node_missing,
        "scan_errors": scan_errors,
    }


def generate_whitelist(output_path: str) -> str:
    """
    Generates a Vulture whitelist for known false positives.

    Args:
        output_path: Output path

    Returns:
        Path to the generated file
    """
    whitelist = """# Vulture Whitelist
# Known false positives

# Common Flask/Django variables
app  # unused variable
db  # unused variable
api  # unused variable

# Test Fixtures
setup  # unused function
teardown  # unused function
pytest_*  # unused function

# CLI Entry Points
main  # unused function
cli  # unused function

# Dunder Methods
__init__  # unused function
__str__  # unused function
__repr__  # unused function
"""

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    with open(path, "w", encoding="utf-8") as f:
        f.write(whitelist)

    return str(path)


def summarize(
    pip_results: dict, vulture_results: dict, depcheck_results: dict
) -> tuple[dict, int]:
    """Report data and total number of findings of the three sub-scans."""
    findings = count_findings(pip_results, vulture_results, depcheck_results)
    # unused_node_deps/missing_node_deps are already part of
    # unused_deps/missing_deps and are therefore not counted twice.
    # scan_errors are not findings and do not belong in the total either.
    total = sum(
        v
        for k, v in findings.items()
        if k not in ("unused_node_deps", "missing_node_deps", "scan_errors")
    )
    logger.info("Unused-deps scan completed - issues found: %d", total)

    # Surface errors: a partial scan that did not run must not pass as
    # "0 findings".
    for source, results in (
        ("pip-check-reqs", pip_results),
        ("vulture", vulture_results),
        ("depcheck", depcheck_results),
    ):
        for message in results.get("errors", []):
            logger.warning("%s did not run completely: %s", source, message)

    report_data = {
        "pip_check_reqs": pip_results,
        "vulture": vulture_results,
        "depcheck": depcheck_results,
        "summary": findings,
    }
    return report_data, total


def main():
    """Main function for CLI execution."""
    parser = argparse.ArgumentParser(
        description="Unused dependencies/code scanner for the DevSecOps pipeline"
    )
    parser.add_argument(
        "source_dir",
        nargs="?",
        default="./src",
        help="Source code directory (default: ./src)",
    )
    parser.add_argument(
        "--requirements",
        "-r",
        default=None,
        help=(
            "Path to requirements.txt or pyproject.toml "
            "(default: <source-dir>/requirements.txt, else pyproject.toml)"
        ),
    )
    parser.add_argument(
        "--output-dir",
        "-o",
        default="/reports/unused-deps",
        help="Output directory for reports",
    )
    parser.add_argument(
        "--min-confidence",
        "-m",
        type=int,
        default=80,
        help="Minimum Vulture confidence (default: 80)",
    )
    parser.add_argument(
        "--exclude",
        "-e",
        action="append",
        help="Directories to exclude",
    )
    parser.add_argument(
        "--skip-vulture",
        action="store_true",
        help="Skip the Vulture scan",
    )
    parser.add_argument(
        "--skip-pip-check",
        action="store_true",
        help="Skip the pip-check-reqs scan",
    )
    parser.add_argument(
        "--skip-depcheck",
        action="store_true",
        help="Skip the depcheck (Node.js) scan",
    )
    parser.add_argument(
        "--node-dir",
        help="Directory for the Node.js project search (default: source_dir)",
    )
    parser.add_argument(
        "--node-exclude",
        action="append",
        help="Directory names to exclude from the Node.js project search",
    )
    parser.add_argument(
        "--generate-whitelist",
        action="store_true",
        help="Generate a Vulture whitelist",
    )
    parser.add_argument(
        "--notify",
        "-n",
        action="store_true",
        help="Send a notification",
    )

    args = parser.parse_args()

    # Generate whitelist
    if args.generate_whitelist:
        whitelist_path = generate_whitelist("scanners/unused-deps/whitelist.py")
        logger.info("Whitelist generated: %s", whitelist_path)
        sys.exit(0)

    # Prepare output directory
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    # Run scans
    pip_results = {}
    vulture_results = {}
    depcheck_results = {}

    if not args.skip_pip_check:
        pip_results = run_pip_check_reqs(args.source_dir, args.requirements)

    if not args.skip_vulture:
        vulture_results = run_vulture(
            args.source_dir,
            args.min_confidence,
            args.exclude,
        )

    if not args.skip_depcheck:
        node_projects = find_node_projects(
            args.node_dir or args.source_dir,
            args.node_exclude,
        )
        depcheck_results = run_depcheck(node_projects)

    report_data, total = summarize(pip_results, vulture_results, depcheck_results)
    findings = report_data["summary"]
    for category, count in findings.items():
        if count > 0:
            logger.info("  %s: %d", category, count)

    report_path = save_report(
        data=report_data,
        output_path=str(output_dir),
        scanner_name="unused-deps",
    )
    logger.info("Report saved: %s", report_path)

    # Notification
    if args.notify and total > 0:
        send_notification(f"Unused Deps Scan: {total} issues found")

    # Exit code based on critical findings
    # Missing dependencies are critical
    if findings.get("missing_deps", 0) > 0:
        logger.warning("Missing dependencies found!")
        sys.exit(1)

    sys.exit(0)


if __name__ == "__main__":
    main()
