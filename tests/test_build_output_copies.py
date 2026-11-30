"""Copies of one dependency manifest in several build output folders count once."""

import json
from pathlib import Path

from scripts.findings import parse_reports
from scripts.sarif import export_sarif
from scripts.trackers import gate_severity_counts


def vulnerability(advisory: str, package: str, version: str, severity="HIGH") -> dict:
    return {
        "VulnerabilityID": advisory,
        "Severity": severity,
        "PkgName": package,
        "InstalledVersion": version,
        "FixedVersion": "9.9",
        "Title": f"Synthetic issue in {package}",
    }


def write_trivy(report_dir: Path, results: list[tuple[str, list[dict]]]) -> None:
    folder = report_dir / "trivy"
    folder.mkdir(parents=True)
    data = {
        "Results": [
            {"Target": target, "Vulnerabilities": vulns} for target, vulns in results
        ]
    }
    (folder / "trivy-20260101-000000.json").write_text(
        json.dumps(data), encoding="utf-8"
    )


COPIES = [
    "app/bin/Debug/net9.0/app.deps.json",
    "app/bin/Release/net9.0/app.deps.json",
    "app/obj/Release/net9.0/app.deps.json",
    "tools/publish/app.deps.json",
]
SYNTHETIC = vulnerability("CVE-2030-0001", "libfoo", "1.0.0")


def test_the_same_vulnerability_in_every_build_output_copy_is_one_finding(tmp_path):
    write_trivy(tmp_path, [(copy, [SYNTHETIC]) for copy in COPIES])

    findings, _counts, _complete = parse_reports(tmp_path)

    assert len(findings) == 1
    assert "3 more copies" in findings[0]["desc"]
    assert gate_severity_counts(tmp_path, set())["high"] == 1


def test_the_finding_identity_does_not_depend_on_the_number_of_copies(tmp_path):
    write_trivy(tmp_path / "one", [(COPIES[0], [SYNTHETIC])])
    write_trivy(tmp_path / "many", [(copy, [SYNTHETIC]) for copy in COPIES])

    (one,), (many,) = (parse_reports(tmp_path / name)[0] for name in ("one", "many"))

    assert one["_dedup_key"] == many["_dedup_key"]


def test_the_sarif_file_and_the_gate_count_the_same_findings(tmp_path):
    write_trivy(tmp_path, [(copy, [SYNTHETIC]) for copy in COPIES])

    sarif = export_sarif(tmp_path, tmp_path / "merged.sarif")

    assert sum(len(run["results"]) for run in sarif["runs"]) == 1


def test_different_vulnerabilities_and_versions_stay_separate(tmp_path):
    other_version = vulnerability("CVE-2030-0001", "libfoo", "2.0.0")
    other_advisory = vulnerability("CVE-2030-0002", "libfoo", "1.0.0")
    write_trivy(
        tmp_path,
        [
            (COPIES[0], [SYNTHETIC, other_advisory]),
            (COPIES[1], [SYNTHETIC, other_version]),
        ],
    )

    findings, _counts, _complete = parse_reports(tmp_path)

    assert len(findings) == 3
    assert len({f["_dedup_key"] for f in findings}) == 3


def test_a_manifest_outside_the_build_output_is_not_folded_into_the_copies(tmp_path):
    write_trivy(
        tmp_path,
        [
            (COPIES[0], [SYNTHETIC]),
            (COPIES[1], [SYNTHETIC]),
            ("src/app/app.lock", [SYNTHETIC]),
        ],
    )

    findings, _counts, _complete = parse_reports(tmp_path)

    assert len(findings) == 2


def test_the_same_advisory_in_two_source_files_stays_two_findings(tmp_path):
    write_trivy(tmp_path, [("a/lock.json", [SYNTHETIC]), ("b/lock.json", [SYNTHETIC])])

    findings, _counts, _complete = parse_reports(tmp_path)

    assert len(findings) == 2
