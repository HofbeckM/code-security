"""End-to-end test of the main run lifecycle against a real DefectDojo.

A main run (``--ci``, Docker executor, real Trivy/OSV-Scanner/Gitleaks
containers) syncs the findings of a synthetic repository
(tests/fixtures/fixture_repo.py) to a throwaway DefectDojo started from
``docker-compose.defectdojo.yml``. Not part of the normal test run:

    .venv/bin/python -m pytest -m e2e tests/e2e/test_main_lifecycle.py

or ``make e2e``, which also removes everything it started. Every test uses
its own project (= DefectDojo product), so the tests do not depend on each
other. The keys of the throwaway instance are generated for the run.
"""

# pylint: disable=protected-access,redefined-outer-name

import json
import shutil
import subprocess

import pytest

from scripts import accepted_keys, scan
from scripts import findings as findings_module
from scripts.config_manager import DefectDojoSettings
from scripts.trackers.defectdojo import TAG_AUTO_CLOSED, TAG_REOPENED, DefectDojoTracker
from tests.e2e.defectdojo import defectdojo_instance
from tests.e2e.scanner_containers import docker, scanner_workspace
from tests.fixtures.fixture_repo import BASE, FIXED, REGRESSED
from tests.scan_support import prepare_docker_scan

pytestmark = pytest.mark.e2e

CONFIG = """\
global:
  scanners: [trivy, osv, gitleaks]
trackers:
  default: [defectdojo]
"""
VOLATILE = {"age", "sla_days_remaining"}  # change with the date, not with a write


@pytest.fixture(scope="module", name="dojo")
def dojo_fixture():
    with defectdojo_instance() as instance:
        yield instance


@pytest.fixture(scope="module", name="workspace")
def workspace_fixture(tmp_path_factory):
    with scanner_workspace(tmp_path_factory.mktemp("e2e-main")) as workspace:
        yield workspace


@pytest.fixture(name="run")
def run_fixture(dojo, workspace, monkeypatch, fixture_repo, tmp_path):
    """Runs ``--ci`` or ``--ci-pr`` for a variant of the fixture repository."""
    config = prepare_docker_scan(monkeypatch, tmp_path, CONFIG, workspace)
    monkeypatch.setenv("DEFECTDOJO_URL", dojo.url)
    monkeypatch.delenv("DEFECTDOJO_API_KEY", raising=False)
    monkeypatch.delenv("DEFECTDOJO_READ_API_KEY", raising=False)

    def _run(project: str, variant: str, *mode_and_options: str, **keys: str) -> dict:
        """Mode (default ``--ci``) and options; ``keys``: the DefectDojo keys of
        this run (none are set otherwise)."""
        mode, *options = mode_and_options or ("--ci",)
        for name in ("DEFECTDOJO_API_KEY", "DEFECTDOJO_READ_API_KEY"):
            monkeypatch.delenv(name, raising=False)
        for name, value in keys.items():
            monkeypatch.setenv(name, value)
        (workspace.reports / project).mkdir(mode=0o777, exist_ok=True)
        (workspace.reports / project).chmod(0o777)
        fixture_repo.git("checkout", "-q", "main" if variant == BASE else variant)
        # The variants stand in for successive states of the default branch.
        branch = ["--branch", "main"] if mode == "--ci" else []
        args = scan._build_parser().parse_args(
            [mode, "--source", str(fixture_repo.path), "-p", project, *branch, *options]
        )
        code = scan._scan_ci_project(config, args)
        return {"code": code, "reports": workspace.reports / project}

    def main_run(project: str, variant: str) -> dict:
        return _run(project, variant, DEFECTDOJO_API_KEY=dojo.admin_key)

    _run.main = main_run
    yield _run


def current_keys(reports) -> dict[str, dict]:
    """Findings of the latest reports by dedup key (what the sync saw)."""
    parsed, _counts, _complete = findings_module.parse_reports(reports)
    return {finding["_dedup_key"]: finding for finding in parsed}


def tagged(findings: list[dict], tag: str) -> list[dict]:
    return [f for f in findings if tag in f["tags"]]


def stable(finding: dict) -> str:
    return json.dumps(
        {k: v for k, v in finding.items() if k not in VOLATILE}, sort_keys=True
    )


def test_a_first_main_run_creates_the_tickets(dojo, run):
    outcome = run.main("e2e-created", BASE)

    stored = dojo.admin.by_key("e2e-created")
    assert outcome["code"] in (0, 2)  # 2 = quality gate, the fixture is vulnerable
    assert set(stored) == set(current_keys(outcome["reports"]))
    assert tagged(list(stored.values()), "tool:gitleaks")
    assert tagged(list(stored.values()), "tool:trivy")
    assert all(f["active"] and not f["risk_accepted"] for f in stored.values())
    assert all(TAG_AUTO_CLOSED not in f["tags"] for f in stored.values())


def test_a_fixed_variant_closes_what_is_gone(dojo, run):
    run.main("e2e-closed", BASE)
    created = dojo.admin.by_key("e2e-closed")

    outcome = run.main("e2e-closed", FIXED)

    gone = set(created) - set(current_keys(outcome["reports"]))
    assert gone  # the raised pin and the removed secret
    stored = dojo.admin.by_key("e2e-closed")
    assert set(stored) == set(created)  # nothing duplicated
    for key in gone:
        assert not stored[key]["active"], key
        assert stored[key]["is_mitigated"], key
        assert TAG_AUTO_CLOSED in stored[key]["tags"], key


def test_a_regression_reopens_the_closed_tickets(dojo, run):
    run.main("e2e-reopened", BASE)
    created = dojo.admin.by_key("e2e-reopened")
    run.main("e2e-reopened", FIXED)

    outcome = run.main("e2e-reopened", REGRESSED)

    stored = dojo.admin.by_key("e2e-reopened")
    assert set(stored) == set(created)  # reopened, not created again
    for key in set(created) & set(current_keys(outcome["reports"])):
        assert stored[key]["active"], key
        assert TAG_REOPENED in stored[key]["tags"], key
        assert TAG_AUTO_CLOSED not in stored[key]["tags"], key


def test_an_accepted_risk_is_never_touched(dojo, run):
    run.main("e2e-accepted", BASE)
    secret = tagged(list(dojo.admin.by_key("e2e-accepted").values()), "tool:gitleaks")[
        0
    ]
    dojo.admin.accept_risk(secret["id"])
    before = stable(dojo.admin.request("GET", f"/findings/{secret['id']}/").json())
    count = len(dojo.admin.findings("e2e-accepted"))

    for variant in (FIXED, REGRESSED):  # gone, then reported again
        run.main("e2e-accepted", variant)
        after = dojo.admin.request("GET", f"/findings/{secret['id']}/").json()
        assert stable(after) == before, variant
        assert after["risk_accepted"], variant
    assert len(dojo.admin.findings("e2e-accepted")) == count


@pytest.mark.parametrize("failure", ["container-down", "broken-report"])
def test_a_failed_scanner_closes_nothing(dojo, run, monkeypatch, failure):
    project = f"e2e-{failure}"
    run.main(project, BASE)
    created = dojo.admin.by_key(project)
    original = scan._scan_and_collect

    def break_trivy(repo, config, report_dir, *args, **kwargs):
        scans = original(repo, config, report_dir, *args, **kwargs)
        assert list((report_dir / "trivy").glob("*.json"))  # the scan itself ran
        # the report belongs to the container user: cut it off from inside
        docker(
            "exec", "trivy_scanner", "sh", "-c",
            f"for f in /reports/{report_dir.name}/trivy/*.json;"
            ' do echo \'{"Results": [\' > "$f"; done',
        )  # fmt: skip
        return scans

    if failure == "broken-report":
        monkeypatch.setattr(scan, "_scan_and_collect", break_trivy)
    else:
        docker("stop", "trivy_scanner")
    try:
        outcome = run.main(project, FIXED)
    finally:
        if failure == "container-down":
            docker("start", "trivy_scanner")

    stored = dojo.admin.by_key(project)
    assert set(stored) == set(created)
    trivy = tagged(list(created.values()), "tool:trivy")
    assert trivy
    for ticket in trivy:  # its scanner did not report: nothing may be closed
        now = stored[ticket["unique_id_from_tool"]]
        assert now["active"], now["title"]
        assert TAG_AUTO_CLOSED not in now["tags"]
    # a scanner that did report still closes what is gone
    secrets_gone = tagged(list(stored.values()), "tool:gitleaks")
    assert secrets_gone
    assert all(not f["active"] and TAG_AUTO_CLOSED in f["tags"] for f in secrets_gone)
    if failure == "container-down":
        assert outcome["code"] == 1  # a scan failure is an error, not a gate result


def test_a_pull_request_run_honours_accepted_risks_and_writes_nothing(dojo, run):
    project = "e2e-pr-reader"
    first = run.main(project, BASE)
    assert first["code"] == 2  # the gate is red without any acceptance
    for finding in dojo.admin.findings(project):
        dojo.admin.accept_risk(finding["id"])
    before = [stable(f) for f in dojo.admin.findings(project)]

    # the write key is present as well - a pull request run must not use it
    outcome = run(
        project,
        BASE,
        "--ci-pr",
        DEFECTDOJO_API_KEY=dojo.admin_key,
        DEFECTDOJO_READ_API_KEY=dojo.reader_key,
    )

    assert outcome["code"] == 0
    assert [stable(f) for f in dojo.admin.findings(project)] == before
    unaccepted = run(project, BASE, "--ci-pr")  # no reader key: strict
    assert unaccepted["code"] == 2
    assert [stable(f) for f in dojo.admin.findings(project)] == before


def test_a_pull_request_run_reads_the_exported_file_without_any_key(
    dojo, run, tmp_path, monkeypatch
):
    project = "e2e-pr-file"
    assert run.main(project, BASE)["code"] == 2
    for finding in dojo.admin.findings(project):
        dojo.admin.accept_risk(finding["id"])
    # the next main run exports what the tracker accepted
    exported = run.main(project, BASE)
    keys_file = exported["reports"] / accepted_keys.FILE_NAME
    assert accepted_keys.load(keys_file, project) == set(
        current_keys(exported["reports"])
    )
    artifact = tmp_path / "artifact" / accepted_keys.FILE_NAME
    artifact.parent.mkdir()
    shutil.copy(keys_file, artifact)
    before = [stable(f) for f in dojo.admin.findings(project)]
    monkeypatch.delenv("DEFECTDOJO_URL")  # no store, no key, no URL

    outcome = run(project, BASE, "--ci-pr", "--accepted-keys-file", str(artifact))

    assert outcome["code"] == 0  # the accepted risks do not turn the gate red
    monkeypatch.setenv("DEFECTDOJO_URL", dojo.url)
    assert [stable(f) for f in dojo.admin.findings(project)] == before
    # without the file the same run is strict
    assert run(project, BASE, "--ci-pr")["code"] == 2
    # a damaged file is an error, not "nothing accepted"
    artifact.write_text("{}", encoding="utf-8")
    broken = run(project, BASE, "--ci-pr", "--accepted-keys-file", str(artifact))
    assert broken["code"] == 1


def test_a_ticket_with_a_legacy_key_is_adopted(dojo, run):
    project = "e2e-legacy"
    outcome = run.main(project, BASE)
    parsed = current_keys(outcome["reports"])
    legacy = {
        key: finding["_alias_keys"][0]
        for key, finding in parsed.items()
        if finding.get("_alias_keys")
    }
    assert legacy
    stored = dojo.admin.by_key(project)
    for key, old_key in legacy.items():
        dojo.admin.patch(stored[key]["id"], {"unique_id_from_tool": old_key})

    run.main(project, BASE)

    after = dojo.admin.by_key(project)
    assert set(after) == set(stored)  # same tickets, new keys, no duplicates
    assert {f["id"] for f in after.values()} == {f["id"] for f in stored.values()}


def test_the_instance_listens_on_the_loopback_only(dojo):
    assert dojo.url.startswith("http://127.0.0.1:")
    listing = subprocess.run(
        [
            "docker",
            "ps",
            "--format",
            "{{.Ports}}",
            "--filter",
            "name=codeanalytics-e2e-dd",
        ],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert "0.0.0.0" not in listing and "::" not in listing


def test_branch_sync_never_closes_or_deduplicates_another_branch(dojo, monkeypatch):
    """One product, isolated engagements/tests, independent finding lifecycles."""
    monkeypatch.setenv("DEFECTDOJO_URL", dojo.url)
    monkeypatch.setenv("DEFECTDOJO_API_KEY", dojo.admin_key)
    main = DefectDojoTracker("e2e-branches", DefectDojoSettings(), "main")
    feature = DefectDojoTracker("e2e-branches", DefectDojoSettings(), "feature/example")
    item = {
        "name": "[Gitleaks] Synthetic branch finding",
        "desc": "Tool: gitleaks",
        "data": "File: app.py\nLine: 3",
        "severity": "high",
        "_dedup_key": "synthetic-branch-key",
        "_tool": "gitleaks",
        "_file": "app.py",
        "_line": 3,
    }
    assert main.sync([dict(item)], {"gitleaks"})["created"] == 1
    assert feature.sync([dict(item)], {"gitleaks"})["created"] == 1
    assert main.sync([], {"gitleaks"})["closed"] == 1
    assert main.download()[0]["status"] == "closed"
    assert feature.download()[0]["status"] == "open"
    assert main.download()[0]["id"] != feature.download()[0]["id"]
