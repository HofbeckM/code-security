"""Tickets of image findings are only closed by a report that scanned images."""

# pylint: disable=protected-access,redefined-outer-name

import json
from pathlib import Path

import pytest

from scripts.config_manager import GitHubIssuesSettings
from scripts.findings import (
    IMAGE_SUMMARY_KEY,
    TRIVY_IMAGES_TOOL,
    _tools_complete,
    parse_reports,
)
from scripts.trackers import github_issues
from tests.test_trackers import FakeGitHub

FILE_VULN = "CVE-2030-0001"
IMAGE_VULN = "CVE-2030-0002"


def vulnerability(vuln_id: str) -> dict:
    return {
        "VulnerabilityID": vuln_id,
        "Severity": "HIGH",
        "PkgName": "lib",
        "InstalledVersion": "1.0",
        "Title": f"{vuln_id} in lib",
    }


def write_trivy_report(reports: Path, *, files=(), images=(), image_scan: bool) -> None:
    """Trivy report; ``image_scan`` = the run scanned images (summary present)."""
    results = [
        {
            "Target": "requirements.txt",
            "Class": "lang-pkgs",
            "Vulnerabilities": [vulnerability(v) for v in files],
        }
    ]
    if images:
        results.append(
            {
                "Target": "alpine:3.20 (alpine 3.20)",
                "Class": "os-pkgs",
                "Vulnerabilities": [vulnerability(v) for v in images],
                "CodeAnalyticsImage": "alpine:3.20",
            }
        )
        # the runner names image targets like this (scripts/scanners.py)
        results[-1]["Target"] = "image:alpine:3.20"
    data: dict = {"Results": results}
    if image_scan:
        data[IMAGE_SUMMARY_KEY] = []
    directory = reports / "trivy"
    directory.mkdir(parents=True, exist_ok=True)
    for old in directory.glob("trivy-*.json"):
        old.unlink()
    (directory / "trivy-1.json").write_text(json.dumps(data), encoding="utf-8")


@pytest.fixture(name="tracker")
def tracker_fixture():
    tracker = github_issues.GitHubIssuesTracker(
        "acme/app", GitHubIssuesSettings(min_severity="low", request_delay_seconds=0)
    )
    tracker._client = FakeGitHub()
    return tracker


def sync(tracker, reports: Path) -> dict:
    findings, _counts, complete = parse_reports(reports)
    return tracker.sync(findings, complete)


def states(tracker) -> dict[str, str]:
    """CVE id -> ticket state."""
    return {
        next(c for c in (FILE_VULN, IMAGE_VULN) if c in i["name"]): i["status"]
        for i in tracker.download()
    }


def test_the_image_pseudo_tool_needs_a_report_with_image_results(tmp_path):
    write_trivy_report(tmp_path, files=[FILE_VULN], image_scan=False)
    _f, _c, without = parse_reports(tmp_path)
    write_trivy_report(tmp_path, files=[FILE_VULN], image_scan=True)
    _f, _c, with_images = parse_reports(tmp_path)

    assert "trivy" in without and TRIVY_IMAGES_TOOL not in without
    assert {"trivy", TRIVY_IMAGES_TOOL} <= with_images


def test_a_report_without_image_scan_closes_file_tickets_but_not_image_tickets(
    tracker, tmp_path
):
    # first run with the docker executor: image scan included
    write_trivy_report(
        tmp_path, files=[FILE_VULN], images=[IMAGE_VULN], image_scan=True
    )
    assert sync(tracker, tmp_path)["created"] == 2

    # both findings are gone, but this run (native executor) scanned no images
    write_trivy_report(tmp_path, image_scan=False)
    stats = sync(tracker, tmp_path)

    assert stats["closed"] == 1
    assert states(tracker) == {FILE_VULN: "closed", IMAGE_VULN: "open"}


def test_a_report_with_image_scan_closes_image_tickets(tracker, tmp_path):
    write_trivy_report(
        tmp_path, files=[FILE_VULN], images=[IMAGE_VULN], image_scan=True
    )
    sync(tracker, tmp_path)

    write_trivy_report(tmp_path, image_scan=True)
    stats = sync(tracker, tmp_path)

    assert stats["closed"] == 2
    assert states(tracker) == {FILE_VULN: "closed", IMAGE_VULN: "closed"}


def test_image_tickets_stay_open_across_runs_without_image_scan(tracker, tmp_path):
    write_trivy_report(tmp_path, images=[IMAGE_VULN], image_scan=True)
    sync(tracker, tmp_path)

    for _ in range(2):
        write_trivy_report(tmp_path, image_scan=False)
        assert sync(tracker, tmp_path)["closed"] == 0

    assert states(tracker) == {IMAGE_VULN: "open"}


def test_faraday_style_ticket_check_uses_the_description():
    image_vuln = {
        "name": f"[Trivy] {IMAGE_VULN}: lib",
        "desc": "**Tool:** Trivy\n**Target:** image:alpine:3.20",
    }
    file_vuln = {"name": f"[Trivy] {FILE_VULN}: lib", "desc": "**Target:** a.txt"}

    assert not _tools_complete(image_vuln, {"trivy"})
    assert _tools_complete(image_vuln, {"trivy", TRIVY_IMAGES_TOOL})
    assert _tools_complete(file_vuln, {"trivy"})
