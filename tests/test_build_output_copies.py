"""Copies of one dependency manifest in several build output folders count once."""

import json
from pathlib import Path

from scripts.finding_identity import sca_key
from scripts.findings import parse_reports
from scripts.sarif import export_sarif
from scripts.trackers import gate_severity_counts
from scripts.trackers.engine import SyncPolicy, Ticket, plan_sync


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


# --- tickets and accepted risks from before the copies were merged --------


def _key_before_merging(path: str) -> str:
    """The incident key the scan produced for one copy before copies were merged."""
    return sca_key("cve", "CVE-2030-0001", f"{path}|libfoo|1.0.0")


def _stored(path: str, status: str, ticket_id: int = 1) -> Ticket:
    return Ticket(
        id=ticket_id,
        dedup_key=_key_before_merging(path),
        status=status,
        auto_closed=False,
        title="[Trivy] CVE-2030-0001: libfoo 1.0.0",
        tools={"trivy"},
    )


def test_an_existing_ticket_of_a_copy_is_found_by_its_old_key(tmp_path):
    write_trivy(tmp_path, [(copy, [SYNTHETIC]) for copy in COPIES])
    findings, _counts, complete = parse_reports(tmp_path)
    stored = [_stored(COPIES[0], "open")]

    plan = plan_sync(findings, stored, complete, SyncPolicy())

    assert not plan.create and not plan.close
    assert [t.id for t, _f in plan.update] == [1]


def test_an_accepted_risk_of_a_copy_stays_accepted(tmp_path):
    write_trivy(tmp_path, [(copy, [SYNTHETIC]) for copy in COPIES])
    findings, _counts, complete = parse_reports(tmp_path)
    stored = [_stored(COPIES[2], "risk-accepted")]

    plan = plan_sync(findings, stored, complete, SyncPolicy())

    assert not plan.create and not plan.reopen and not plan.close
    assert plan.accepted_keys == {findings[0]["_dedup_key"]}


def test_a_ticket_of_a_single_copy_is_still_found_when_it_is_the_only_one(tmp_path):
    write_trivy(tmp_path, [(COPIES[3], [SYNTHETIC])])
    findings, _counts, complete = parse_reports(tmp_path)

    plan = plan_sync(findings, [_stored(COPIES[3], "open")], complete, SyncPolicy())

    assert not plan.create and not plan.close
