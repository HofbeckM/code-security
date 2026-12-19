#!/usr/bin/env python3
"""
Scanner Format Converter.

Converts various scanner formats to standardised JSON formats.
"""

import argparse
import json
import logging
import os
import time
from datetime import UTC, datetime
from pathlib import Path

import requests

# Load .env
from dotenv import load_dotenv

from scripts import sonar_analysis

load_dotenv()

logger = logging.getLogger("format-converter")


def _local_now() -> datetime:
    """Current local time as a timezone-aware datetime."""
    return datetime.now(UTC).astimezone()


def _normalize_sonar_url(sonar_url: str) -> str:
    """
    Maps the container address to the host address for native runs.

    scan.py passes SONAR_HOST_URL as http://sonarqube:9000 so that the
    sonar-scanner container reaches the server on the Docker network. On the
    host this name cannot be resolved; only the published port leads there.
    The broker executor runs the export in the worker container and needs the
    Docker address even when HOST_PROJECT_ROOT is unset. Preserve the legacy
    HOST_PROJECT_ROOT signal for other container executors.
    """
    if (
        os.getenv("SCAN_EXECUTOR") == "broker"
        or os.getenv("HOST_PROJECT_ROOT", "").strip()
    ):
        return sonar_url
    return sonar_url.replace("sonarqube:9000", "localhost:9001")


def convert_gitleaks_to_generic(gitleaks_file: Path, output_file: Path) -> Path:
    """
    Converts Gitleaks JSON to the Generic Findings Import Format.

    Generic Findings Format:
    {
        "findings": [
            {
                "title": "Finding Title",
                "severity": "High",
                "description": "Description",
                "file_path": "path/to/file",
                "line": 123,
                "date": "2024-01-01",
                "vuln_id_from_tool": "unique-id"
            }
        ]
    }
    """
    with open(gitleaks_file, "r", encoding="utf-8") as f:
        gitleaks_data = json.load(f)

    findings = []
    for item in gitleaks_data:
        # Severity based on rule
        severity = "High"  # Secrets are generally high severity
        if (
            "api-key" in item.get("RuleID", "").lower()
            or "password" in item.get("RuleID", "").lower()
        ):
            severity = "Critical"
        elif "secret" in item.get("RuleID", "").lower():
            severity = "High"

        # Clean file path (remove /scan/RepoName prefix)
        file_path = item.get("File", "")
        if file_path.startswith("/scan/"):
            parts = file_path.split("/", 3)
            if len(parts) > 3:
                file_path = parts[3]

        rule_id = item.get("RuleID", "secret")
        match_text = item.get("Match", "")
        match_preview = match_text[:100] + ("..." if len(match_text) > 100 else "")

        finding = {
            "title": f"[{rule_id}] Secret in {Path(file_path).name}",
            "severity": severity,
            "description": (
                f"**Rule:** {item.get('RuleID', 'unknown')}\n\n"
                f"**Description:** "
                f"{item.get('Description', 'Potential secret detected')}\n\n"
                f"**Match:** `{match_preview}`\n\n"
                f"**Entropy:** {item.get('Entropy', 0):.2f}\n\n"
                f"**Location:** Line {item.get('StartLine', 0)}, "
                f"Column {item.get('StartColumn', 0)}"
            ),
            "file_path": file_path,
            "line": item.get("StartLine", 0),
            "date": _local_now().strftime("%Y-%m-%d"),
            "vuln_id_from_tool": item.get("Fingerprint", ""),
            "cwe": 798,  # CWE-798: Use of Hard-coded Credentials
            "references": "https://cwe.mitre.org/data/definitions/798.html",
        }
        findings.append(finding)

    output = {"findings": findings}

    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(output, f, indent=2)

    return output_file


def wait_for_sonarqube_analysis(
    project_key: str,
    sonar_url: str | None = None,
    sonar_token: str | None = None,
    timeout: int = 600,
) -> bool:
    """
    Waits until SonarQube has finished processing the analysis.

    The sonar-scanner only uploads the report; the evaluation runs
    asynchronously on the server in the Compute Engine. Without this wait the
    export queries right after the scan and gets 0 issues back for a new
    project - the SonarQube report then silently stays empty.

    Returns:
        True if the queue is empty, False on timeout.
    """
    sonar_url = _normalize_sonar_url(
        sonar_url or os.getenv("SONAR_HOST_URL", "http://localhost:9001")
    )
    sonar_token = sonar_token or os.getenv("SONAR_TOKEN", "")
    headers = {"Authorization": f"Bearer {sonar_token}"}

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            response = requests.get(
                f"{sonar_url}/api/ce/component",
                params={"component": project_key},
                headers=headers,
                timeout=30,
            )
            response.raise_for_status()
            data = response.json()
        except requests.RequestException as exc:
            logger.warning("SonarQube task status not retrievable: %s", exc)
            return False

        pending = data.get("queue", [])
        current = data.get("current", {})
        if not pending and current.get("status") in ("SUCCESS", "FAILED", "CANCELED"):
            logger.info(
                "SonarQube analysis processed (status: %s)",
                current.get("status"),
            )
            return current.get("status") == "SUCCESS"

        logger.info("Waiting for SonarQube processing (%d task(s))...", len(pending))
        time.sleep(5)

    logger.warning("Timeout while waiting for SonarQube processing")
    return False


def fetch_sonarqube_issues(
    project_key: str,
    sonar_url: str | None = None,
    sonar_token: str | None = None,
) -> list:
    """
    Fetches all issues of a project from SonarQube.
    """
    sonar_url = _normalize_sonar_url(
        sonar_url or os.getenv("SONAR_HOST_URL", "http://localhost:9001")
    )
    sonar_token = sonar_token or os.getenv("SONAR_TOKEN", "")

    all_issues = []
    # The SonarQube API is limited to at most 10,000 results per query.
    # To get all issues, we fetch them separately per severity.
    max_results = 10000
    severities = ["BLOCKER", "CRITICAL", "MAJOR", "MINOR", "INFO"]

    for severity in severities:
        page = 1
        page_size = 500
        while True:
            url = f"{sonar_url}/api/issues/search"
            params = {
                "componentKeys": project_key,
                "ps": page_size,
                "p": page,
                "statuses": "OPEN,CONFIRMED,REOPENED",
                "severities": severity,
            }
            headers = {"Authorization": f"Bearer {sonar_token}"}

            response = requests.get(url, params=params, headers=headers, timeout=30)
            response.raise_for_status()

            data = response.json()
            issues = data.get("issues", [])
            all_issues.extend(issues)

            total = data.get("total", 0)
            if page * page_size >= min(total, max_results):
                break
            page += 1

    return all_issues


def convert_sonarqube_to_generic(issues: list, output_file: Path) -> Path:
    """
    Converts SonarQube issues to the Generic Findings Import Format.
    """
    # Severity Mapping
    severity_map = {
        "BLOCKER": "Critical",
        "CRITICAL": "High",
        "MAJOR": "Medium",
        "MINOR": "Low",
        "INFO": "Info",
    }

    findings = []
    for issue in issues:
        severity = severity_map.get(issue.get("severity", "MAJOR"), "Medium")

        # Component to file path
        component = issue.get("component", "")
        file_path = component.split(":")[-1] if ":" in component else component

        issue_type = issue.get("type", "ISSUE")
        message_preview = issue.get("message", "No message")[:80]

        finding = {
            "title": f"[{issue_type}] {message_preview}",
            "severity": severity,
            # Explicit field so the quality gate can separate security findings
            # from code smells without parsing the title.
            "type": issue_type,
            "description": (
                f"**Type:** {issue.get('type', 'ISSUE')}\n\n"
                f"**Rule:** {issue.get('rule', '')}\n\n"
                f"**Message:** {issue.get('message', '')}\n\n"
                f"**Status:** {issue.get('status', '')}\n\n"
                f"**Effort:** {issue.get('effort', 'N/A')}\n\n"
                f"**Tags:** {', '.join(issue.get('tags', []))}"
            ),
            "file_path": file_path,
            "line": issue.get("line", 0),
            "date": _local_now().strftime("%Y-%m-%d"),
            "vuln_id_from_tool": issue.get("key", ""),
            # Stable identity inputs (see scripts/finding_identity.py)
            "rule": issue.get("rule", ""),
            "hash": issue.get("hash", ""),
        }

        # CWE if present
        for tag in issue.get("tags", []):
            if tag.startswith("cwe-"):
                try:
                    finding["cwe"] = int(tag.replace("cwe-", ""))
                except ValueError:
                    pass

        findings.append(finding)

    output = {"findings": findings}

    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(output, f, indent=2)

    return output_file


def export_sonarqube_findings(
    project_key: str,
    output_dir: Path,
    sonar_url: str | None = None,
    sonar_token: str | None = None,
) -> Path | None:
    """
    Exports SonarQube issues as Generic Findings JSON.
    """
    try:
        # First wait until the server has processed the uploaded analysis -
        # otherwise the issues API returns 0 hits for a fresh scan.
        wait_for_sonarqube_analysis(project_key, sonar_url, sonar_token)

        issues = fetch_sonarqube_issues(project_key, sonar_url, sonar_token)
        if not issues:
            print(f"No issues found for {project_key}")
            return None

        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)

        timestamp = _local_now().strftime("%Y%m%d-%H%M%S")
        output_file = output_dir / f"sonarqube-{timestamp}.json"

        convert_sonarqube_to_generic(issues, output_file)
        print(f"SonarQube Export: {len(issues)} Issues -> {output_file}")

        return output_file
    # The export is optional and must not abort the caller
    # pylint: disable-next=broad-exception-caught
    except Exception as e:
        print(f"SonarQube export failed: {e}")
        return None


def export_own_sonarqube_findings(
    project_key: str,
    output_dir: Path,
    task_file: Path,
    sonar_url: str | None = None,
    sonar_token: str | None = None,
) -> Path | None:
    """
    Exports the issues of the analysis that the run behind ``task_file`` uploaded.

    For projects that other runs upload to as well (pull requests): the task of
    ``report-task.txt`` names the analysis; it must be the latest one of the
    project before and after the issues are read. Raises
    ``SonarAnalysisError`` otherwise, never returns a foreign result. Returns
    ``None`` if the analysis has no issues.
    """
    sonar_url = _normalize_sonar_url(
        sonar_url or os.getenv("SONAR_HOST_URL", "http://localhost:9001")
    )
    sonar_token = sonar_token or os.getenv("SONAR_TOKEN", "")
    analysis_id = sonar_analysis.own_analysis_id(
        sonar_url, sonar_token, sonar_analysis.read_task_id(task_file), project_key
    )
    sonar_analysis.require_latest(
        sonar_url, sonar_token, project_key, analysis_id, "before the export"
    )
    try:
        issues = fetch_sonarqube_issues(project_key, sonar_url, sonar_token)
    except requests.RequestException as exc:
        raise sonar_analysis.SonarAnalysisError(
            f"SonarQube issues not retrievable: {exc}"
        ) from exc
    sonar_analysis.require_latest(
        sonar_url, sonar_token, project_key, analysis_id, "after the export"
    )
    if not issues:
        return None
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    output_file = (
        output_dir / f"sonarqube-{_local_now().strftime('%Y%m%d-%H%M%S')}.json"
    )
    convert_sonarqube_to_generic(issues, output_file)
    return output_file


def _cli() -> None:
    """CLI entry point for the format conversion."""
    parser = argparse.ArgumentParser(description="Scanner Format Converter")
    parser.add_argument(
        "--gitleaks",
        type=str,
        help="Gitleaks JSON file to convert",
    )
    parser.add_argument(
        "--sonarqube-project",
        type=str,
        help="SonarQube project key to export",
    )
    parser.add_argument(
        "--output",
        "-o",
        type=str,
        required=True,
        help="Output file or directory",
    )

    args = parser.parse_args()

    if args.gitleaks:
        gitleaks_output = convert_gitleaks_to_generic(
            Path(args.gitleaks),
            Path(args.output),
        )
        print(f"Converted: {gitleaks_output}")

    if args.sonarqube_project:
        sonar_output = export_sonarqube_findings(
            args.sonarqube_project,
            Path(args.output),
        )
        if sonar_output:
            print(f"Exported: {sonar_output}")


if __name__ == "__main__":
    _cli()
