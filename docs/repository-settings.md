# Repository and account settings

GitHub controls branch rules, collaborators, security features and account billing
outside this source tree. This guide is the central index for those settings.
It does not contain credentials or apply account changes from CI.

## Access and review

The repository is public: anyone can read and fork it. Pull request creation is
currently limited to collaborators in the repository's General settings.
Only explicitly authorized collaborators can push to its branches. Publishing a
commit in a fork does not change this repository. Protect the default branch
with pull requests, signed commits, a required review and restrictions against
deletion and force pushes. The guarded dependency automation is described in
[dependency-updates.md](dependency-updates.md#automatic-dependency-merges); enable
it only with its required checks and rules. CODEOWNERS routes
reviews to the owner; it grants no access and is not an approval by itself.

The maintainer requests a user-specific `HofbeckM` bypass in **For pull requests
only** mode. This lets the owner merge their own PR without another approval,
while direct command-line updates still follow the rules. Other actors keep the
required review and checks. Do not grant the Actions app a blanket bypass.
The dependency controller verifies all required checks itself and uses ordinary
server-enforced merges. An owner bypass can override failing checks as well;
the maintainer should still wait for successful validation.

## Actions and security

- Require approval for all external contributors' workflow runs.
- Keep the default workflow token read-only. Enable workflow-created/approved
  pull requests for the trusted dependency controller, whose job alone declares
  content/PR writes and Actions/check reads. Other jobs declare only their required rights,
  such as uploading CodeQL findings.
- For unattended dependency synchronization, configure the private, single-repo
  app described in [dependency updates](dependency-updates.md#automatic-dependency-merges).
  Its token handles normalization and branch updates; the separate workflow token
  reviews and merges. Neither identity gets a branch-rule bypass. The controller
  requires native PR tests and will not replace a pending approval with dispatched
  branch checks. Store the app key only as `DEPENDABOT_APP_PRIVATE_KEY` and its
  public Client ID as `DEPENDABOT_APP_CLIENT_ID`; no paid service or personal
  token is needed.
- Allow GitHub-owned actions and only the explicitly used `astral-sh/setup-uv`
  and Docker build actions. Workflow files pin every external action to a full
  commit SHA. Enable the account's SHA-only action policy after these workflows
  are merged, so older default-branch workflows are not broken prematurely.
- Retain logs and artifacts for seven days. Use standard `ubuntu-latest` runners,
  finite job timeouts and concurrency cancellation. Releases remain manual.
- Enable the dependency graph, Dependabot vulnerability/malware alerts, security
  updates, secret scanning, push protection and private vulnerability reporting.
  Keep automatic dismissal presets disabled, including low-impact development
  dependency alerts, so findings remain visible for review and remediation.
  Review findings; do not dismiss a real vulnerability to pass a gate.
- CodeQL configuration lives in `.github/workflows/codeql.yml`, with Python and
  Actions analysis. Keep CodeQL default setup disabled to avoid duplicate scans.
  The workflow skips private repositories so a visibility change requires an
  explicit cost review. It does not use Copilot or AI scan credits.
- Leave AI scans, Copilot Autofix and agentic autofix disabled for this setup.

Repository settings: <https://github.com/HofbeckM/code-security/settings>.
Security results: <https://github.com/HofbeckM/code-security/security>.

## Cost controls

The account's billing budgets were checked on 2026-12-08: Actions, Packages,
Codespaces, Git LFS and AI credits each had a zero-dollar limit with paid usage
blocked. Keep those controls in place, avoid larger paid runners and paid
subscriptions, and review billing after changing visibility or account plans.
Repository files cannot guarantee future account-wide spending or prevent an
account owner from changing those controls. Local hosting, electricity and
third-party services are outside GitHub's budgets.

Account budgets: <https://github.com/settings/billing/budgets>.
