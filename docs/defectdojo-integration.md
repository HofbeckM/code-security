# DefectDojo branches, pipelines and IDEs

Set `trackers.default: [defectdojo]` (or per repository) and provide the external
open-source DefectDojo URL and a scoped API key. The scanner does not activate a
paid service or provision a production DefectDojo instance.

```yaml
trackers:
  default: [defectdojo]
repositories:
  app_main:
    name: app-main
    url: https://github.com/example/app
    branch: main
    defectdojo_product: app
  app_release:
    name: app-release
    url: https://github.com/example/app
    branch: release/1.x
    defectdojo_product: app
```

A product groups the application. Each branch gets a deterministic, readable
engagement and test name with a branch hash to prevent truncation/slug collisions.
The engagement enables `deduplication_on_engagement`, so DefectDojo's own
product-wide deduplication cannot mark another branch's finding as its duplicate.
`branch_tag` is stored on the Test. Sync reads and closes only that branch's Test;
cache/accepted-risk keys are scoped to product and branch. MCP `add_branch`
inherits the original product while retaining separate local report directories.
This is lifecycle separation, not separate access control: product permissions
still cover its engagements/tests.

**Migration:** previous unscoped engagements/tests are preserved and are not
silently relabelled or closed. A first branch-scoped scan creates a new history.
Before rollout, explicitly transfer reviewed risk acceptances to the right branch
or start with a strict gate that counts them again; archive legacy findings only
after verification. Removing a configured branch never deletes its Dojo history.

## Pipelines

Use [the GitHub template](../templates/github/testcenter-scan.yml) or
[the Azure template](../templates/azure/testcenter-steps.yml). Main/default-branch
runs can sync with a writer key delivered through a private secrets file. The
Test metadata includes `SCAN_COMMIT_SHA` and `SCAN_BUILD_ID` when set; both
provided templates set them from their CI run. Scheduled/local operators may
set them explicitly; missing metadata is not invented.

`--ci` still enforces the configured branch. For another long-lived branch,
configure a separate project key/report directory and the same Dojo product,
then invoke `--project <that-key> --branch <configured-branch>`. Pull request jobs
use `--ci-pr`, receive no writer key, read accepted risks with a reader key or the
last main-run artifact and never update Dojo. Independent source branches do not
implicitly acquire tracker-write access. See [CI mode](ci-mode.md) and
[pipelines](pipelines.md) for offline caches and serialized Sonar analyses.

## IDEs

VS Code includes **DefectDojo: Branch findings (read only)** in Tasks. Provide
`DEFECTDOJO_URL` and `DEFECTDOJO_READ_API_KEY` in the launching environment,
select the configured project key and branch, then open the
Problems panel. It uses a process task with separate arguments; no key is stored
in tasks.json or passed in argv. Only relative file paths are emitted; traversal,
absolute paths and injected diagnostic lines are rejected. It reads stored
findings; it does not scan or change their state. The same command works as an
external tool in JetBrains or any editor with a GCC-style diagnostic parser:

```sh
uv run python -m scripts.ide_findings --project app_main --branch main
```

The Python reader refuses every non-GET request. This does **not** make its token
read-only on the server: the open-source edition may permit writes with any
account allowed to read that product. For an enforced boundary, use a server-side
GET-only gateway or edition/role that actually enforces read permissions. Never
supply this token to an untrusted pull request; use accepted-key artifacts there.

For fresh local results, run `scan.py --ci-pr` with native scanners and import
`reports/<project>/merged.sarif` using your editor's SARIF support. Existing MCP
ticket tools can query the configured branch through any authorized MCP client;
Sonar results remain excluded from AI clients by default. No commercial IDE
extension or AI subscription is required by these CLI integrations.

Official references: [DefectDojo tests and metadata](https://docs.defectdojo.com/asset_modelling/engagements_tests/os__tests/)
and [deduplication scope](https://docs.defectdojo.com/triage_findings/finding_deduplication/deduplication_across_tools/).
