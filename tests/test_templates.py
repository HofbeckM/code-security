"""Policy tests for the pipeline templates in templates/azure and templates/github.

The templates are never run here (that needs Azure DevOps or GitHub). The tests
parse them and check what must hold for every project that copies them: secrets
reach the scan only as a file, a pull request job has no DefectDojo or NVD key,
no credentials stay in the checkout, no hosted pool, pinned actions.
"""

import itertools
import json
import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = ROOT / "templates"
# templates/azure/renovate.yml belongs to the dependency updates, not to the scan
OWN = [path for path in sorted(TEMPLATES.rglob("*.yml")) if path.name != "renovate.yml"]
AZURE_STEPS = TEMPLATES / "azure" / "testcenter-steps.yml"
AZURE_EXAMPLE = TEMPLATES / "azure" / "example-pipeline.yml"
GITHUB = TEMPLATES / "github" / "testcenter-scan.yml"

SECRET_VARIABLES = re.compile(
    r"SONAR_TOKEN|NVD_API_KEY|DEFECTDOJO_API_KEY|DEFECTDOJO_READ_API_KEY|"
    r"FARADAY_|GITHUB_ISSUES_TOKEN|SonarToken|NvdApiKey|DefectDojoApiKey|"
    r"secrets\.",
)
TRACKER_OR_NVD = re.compile(
    r"DEFECTDOJO_(READ_)?API_KEY|DefectDojo(Read)?ApiKey|NVD_API_KEY|NvdApiKey",
    re.IGNORECASE,
)
CONDITION = re.compile(
    r"\$\{\{\s*if\s+(eq|ne)\(parameters\.(\w+),\s*(?:'([^']*)'|(true|false))\)\s*\}\}"
)


def load(path: Path):
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def holds(condition: str, values: dict) -> bool:
    match = CONDITION.fullmatch(condition)
    assert match, f"unsupported template expression: {condition}"
    operator, name, text, flag = match.groups()
    expected = text if text is not None else flag == "true"
    return (values[name] == expected) == (operator == "eq")


def expand(node, values: dict):
    """Evaluates the compile-time `${{ if ... }}` blocks of an Azure template."""
    if isinstance(node, list):
        result = []
        for item in node:
            if isinstance(item, dict) and len(item) == 1:
                (key, value), *_ = item.items()
                if isinstance(key, str) and key.startswith("${{ if"):
                    if holds(key, values):
                        result.extend(expand(value, values))
                    continue
            result.append(expand(item, values))
        return result
    if isinstance(node, dict):
        result = {}
        for key, value in node.items():
            if isinstance(key, str) and key.startswith("${{ if"):
                if holds(key, values):
                    result.update(expand(value, values))
            else:
                result[key] = expand(value, values)
        return result
    return node


def azure_variants():
    """The step lists of both modes with every combination of the switches."""
    parameters = load(AZURE_STEPS)["parameters"]
    defaults = {p["name"]: p.get("default") for p in parameters}
    for mode, sonar, nvd in itertools.product(
        ("main", "pr"), (False, True), (False, True)
    ):
        values = {**defaults, "mode": mode, "useSonar": sonar, "useNvdKey": nvd}
        values["defectdojoUrl"] = "https://dojo.example.invalid"
        yield f"{mode}-sonar={sonar}-nvd={nvd}", mode, expand(
            load(AZURE_STEPS)["steps"], values
        )


AZURE = list(azure_variants())


def scan_steps(steps: list) -> list[dict]:
    return [step for step in steps if "scan.py" in str(step.get("script", ""))]


def test_the_templates_exist_and_parse():
    assert AZURE_STEPS in OWN and AZURE_EXAMPLE in OWN and GITHUB in OWN
    for path in TEMPLATES.rglob("*.yml"):
        assert isinstance(load(path), dict), path


@pytest.mark.parametrize("name,_mode,steps", AZURE, ids=[a[0] for a in AZURE])
def test_azure_scan_step_has_no_secret_in_its_environment(name, _mode, steps):
    scans = scan_steps(steps)
    assert len(scans) == 1, name
    scan = scans[0]
    assert "--secrets-file" in scan["script"]
    # the DefectDojo URL is configuration, not a secret
    assert not SECRET_VARIABLES.search(json.dumps(scan.get("env", {})))
    assert not SECRET_VARIABLES.search(scan["script"].replace("--secrets-file", ""))
    assert set(scan.get("env", {})) <= {
        "DEFECTDOJO_URL",
        "SCAN_COMMIT_SHA",
        "SCAN_BUILD_ID",
    }


@pytest.mark.parametrize("_name,_mode,steps", AZURE, ids=[a[0] for a in AZURE])
def test_azure_secrets_are_written_to_a_private_file_before_the_scan(
    _name, _mode, steps
):
    handover = [s for s in steps if "umask 077" in str(s.get("script", ""))]
    assert len(handover) == 1
    assert steps.index(handover[0]) < steps.index(scan_steps(steps)[0])


@pytest.mark.parametrize("_name,mode,steps", AZURE, ids=[a[0] for a in AZURE])
def test_azure_pull_request_job_has_no_defectdojo_or_nvd_key(_name, mode, steps):
    text = json.dumps(steps)
    if mode == "pr":
        assert not TRACKER_OR_NVD.search(text)
        assert "--ci-pr" in text and "--accepted-keys-file" in text
        assert "--ci " not in text
    else:
        assert "DefectDojoApiKey" in text and "--ci " in text


@pytest.mark.parametrize("_name,_mode,steps", AZURE, ids=[a[0] for a in AZURE])
def test_azure_checkout_keeps_no_credentials_and_the_full_history(_name, _mode, steps):
    checkouts = [s for s in steps if "checkout" in s]
    assert len(checkouts) == 1 and checkouts[0]["checkout"] == "self"
    assert checkouts[0]["persistCredentials"] is False
    assert checkouts[0]["fetchDepth"] == 0


@pytest.mark.parametrize("_name,mode,steps", AZURE, ids=[a[0] for a in AZURE])
def test_azure_results_are_published_even_when_the_gate_is_red(_name, mode, steps):
    sarif = [s for s in steps if s.get("inputs", {}).get("ArtifactName")]
    assert [s["inputs"]["ArtifactName"] for s in sarif] == ["CodeAnalysisLogs"]
    assert sarif[0]["condition"] == "always()"
    for task, expected in (("PublishPipelineArtifact@1", "main"),
                           ("DownloadPipelineArtifact@2", "pr")):  # fmt: skip
        keys = [
            s
            for s in steps
            if s.get("task") == task and s["inputs"]["artifact"] == "AcceptedKeys"
        ]
        assert bool(keys) == (mode == expected), task


def test_azure_pull_request_refuses_forks_before_anything_is_checked_out():
    steps = next(s for n, m, s in AZURE if m == "pr")
    first = steps[0]
    assert "checkout" not in first
    assert "System.PullRequest.IsFork" in first["script"]
    assert "exit 1" in first["script"]
    assert "condition" not in first  # runs and fails whatever happened before
    assert [i for i, s in enumerate(steps) if "checkout" in s] == [1]


def test_fork_builds_are_not_offered_as_an_option_anywhere():
    for path in (AZURE_EXAMPLE, GITHUB, ROOT / "docs" / "pipelines.md"):
        text = path.read_text(encoding="utf-8")
        assert "at least" not in text.lower(), path
        assert "Make secrets available to builds of forks" not in text, path
    assert "OFF" in AZURE_EXAMPLE.read_text(encoding="utf-8")
    text = GITHUB.read_text(encoding="utf-8")
    assert "never in a public repository" in text.replace("\n# ", " ")


def test_azure_templates_never_ask_for_a_hosted_agent():
    for path in (AZURE_STEPS, AZURE_EXAMPLE):
        text = path.read_text(encoding="utf-8")
        assert "vmImage" not in text, path
        assert not re.search(r"ubuntu-|windows-|macos-|Azure Pipelines", text), path
    pools = [job["pool"] for job in load(AZURE_EXAMPLE)["jobs"]]
    assert pools and all(set(pool) == {"name"} for pool in pools)
    assert len(pools) == 2


def test_pull_request_and_main_jobs_use_different_pools():
    example = load(AZURE_EXAMPLE)
    defaults = {p["name"]: p["default"] for p in example["parameters"]}
    assert set(defaults) == {"agentPoolMain", "agentPoolPr", "sonarLockEnvironment"}
    assert defaults["agentPoolMain"] != defaults["agentPoolPr"]
    jobs = example_jobs()
    assert jobs["scan_main"]["pool"] == {"name": "${{ parameters.agentPoolMain }}"}
    assert jobs["scan_pull_request"]["pool"] == {
        "name": "${{ parameters.agentPoolPr }}"
    }


def test_renovate_runs_in_the_main_pool_never_in_the_pull_request_pool():
    renovate = load(TEMPLATES / "azure" / "renovate.yml")
    defaults = {p["name"]: p["default"] for p in renovate["parameters"]}
    example = {p["name"]: p["default"] for p in load(AZURE_EXAMPLE)["parameters"]}
    assert renovate["pool"] == {"name": "${{ parameters.agentPoolMain }}"}
    assert defaults["agentPoolMain"] == example["agentPoolMain"]
    assert defaults["agentPoolMain"] != example["agentPoolPr"]


def example_jobs() -> dict:
    """The jobs of the Azure example by name (``job:`` or ``deployment:``)."""
    return {
        job.get("job") or job["deployment"]: job for job in load(AZURE_EXAMPLE)["jobs"]
    }


def test_azure_main_job_runs_only_on_the_default_branch_even_when_started_by_hand():
    condition = example_jobs()["scan_main"]["condition"]

    assert "ne(variables['Build.Reason'], 'PullRequest')" in condition
    assert "eq(variables['Build.SourceBranch'], 'refs/heads/main')" in condition
    assert condition.startswith("and(")


def test_azure_pull_request_sonar_step_is_serialized_per_project():
    example = load(AZURE_EXAMPLE)
    job = example_jobs()["scan_pull_request"]
    names = {p["name"] for p in example["parameters"]}

    assert example["lockBehavior"] == "sequential"
    assert "sonarLockEnvironment" in names
    assert job["environment"] == "${{ parameters.sonarLockEnvironment }}"
    steps = job["strategy"]["runOnce"]["deploy"]["steps"]
    assert steps[0]["template"].startswith("templates/azure/testcenter-steps.yml")
    # the secret group stays with the main job only
    assert "variables" not in job and "group" not in json.dumps(job)


def test_github_pull_request_sonar_step_is_serialized_per_project():
    job = load(GITHUB)["jobs"]["scan-pull-request"]

    assert job["concurrency"]["group"].startswith("testcenter-pr-")
    assert "github.repository" in job["concurrency"]["group"]
    assert job["concurrency"]["cancel-in-progress"] is False


def test_github_main_job_runs_only_on_the_default_branch():
    condition = load(GITHUB)["jobs"]["scan-main"]["if"]

    assert "github.event_name == 'push'" in condition
    assert "github.ref == 'refs/heads/main'" in condition


def test_azure_example_gives_only_the_main_job_the_secret_group():
    jobs = example_jobs()
    assert jobs["scan_main"]["variables"] == [{"group": "testcenter-main"}]
    pull_request = jobs["scan_pull_request"]
    assert "variables" not in pull_request
    assert "group" not in json.dumps(pull_request)
    assert not TRACKER_OR_NVD.search(json.dumps(pull_request))
    assert "PullRequest" in pull_request["condition"]
    assert load(AZURE_EXAMPLE)["resources"]["repositories"][0]["repository"] == (
        "testcenter"
    )


# ==========================================================================
# GitHub
# ==========================================================================


def github_steps(job: str) -> list[dict]:
    return load(GITHUB)["jobs"][job]["steps"]


def test_github_template_has_no_dangerous_trigger_and_minimal_permissions():
    workflow = load(GITHUB)
    triggers = workflow[True] if True in workflow else workflow["on"]  # YAML "on"
    assert set(triggers) == {"push", "pull_request"}
    assert "pull_request_target" not in GITHUB.read_text(encoding="utf-8").replace(
        "`pull_request_target`", ""
    )
    assert workflow["permissions"] == {}
    allowed = {"contents": "read", "security-events": "write", "actions": "read"}
    for job in workflow["jobs"].values():
        assert set(job["permissions"].items()) <= set(allowed.items())
        assert job["permissions"]["contents"] == "read"


def test_github_pull_request_job_skips_forks_and_has_no_secrets():
    job = load(GITHUB)["jobs"]["scan-pull-request"]
    assert "head.repo.full_name == github.repository" in job["if"]
    text = json.dumps(job["steps"])
    assert "secrets." not in text
    assert not TRACKER_OR_NVD.search(text)
    assert "--accepted-keys-file" in text and "--ci-pr" in text
    assert "actions" in job["permissions"]


@pytest.mark.parametrize("job", ["scan-main", "scan-pull-request"])
def test_github_scan_step_has_no_secret_in_its_environment(job):
    scan = scan_steps([{**s, "script": s.get("run", "")} for s in github_steps(job)])
    assert len(scan) == 1
    assert not SECRET_VARIABLES.search(json.dumps(scan[0].get("env", {})))
    assert not SECRET_VARIABLES.search(scan[0]["script"])
    if job == "scan-main":
        assert "--secrets-file" in scan[0]["script"]


def test_github_main_secrets_come_from_a_step_before_the_scan():
    steps = github_steps("scan-main")
    names = [step["name"] for step in steps]
    handover = steps[names.index("Hand over secrets as a file")]
    assert "umask 077" in handover["run"]
    assert names.index("Hand over secrets as a file") < names.index("Scan")


@pytest.mark.parametrize("job", ["scan-main", "scan-pull-request"])
def test_github_checkouts_keep_no_credentials(job):
    checkouts = [
        s for s in github_steps(job) if "actions/checkout" in s.get("uses", "")
    ]
    assert len(checkouts) == 2
    for step in checkouts:
        assert step["with"]["persist-credentials"] is False


def test_github_actions_are_pinned_to_a_commit():
    uses = [
        step["uses"]
        for job in load(GITHUB)["jobs"].values()
        for step in job["steps"]
        if "uses" in step
    ]
    assert any("codeql-action/upload-sarif" in u for u in uses)
    for reference in uses:
        assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", reference), reference


def test_github_template_documents_the_cost_and_is_not_active_here():
    assert "Actions minutes" in GITHUB.read_text(encoding="utf-8")
    assert not (ROOT / ".github" / "workflows" / GITHUB.name).exists()
    workflows = ROOT / ".github" / "workflows"
    assert "testcenter-scan" not in "".join(
        p.read_text(encoding="utf-8") for p in workflows.glob("*.yml")
    )
