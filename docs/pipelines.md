# Pipeline templates

Templates for running the Testcenter from a project pipeline. They live under
`templates/` and are **not active in this repository**: copy them into your project.
Neither template was run in a real Azure DevOps organisation or GitHub repository
yet; they are covered by parse/policy tests (`tests/test_templates.py`) and, for GitHub,
by `actionlint`.

| Template | For |
|---|---|
| `templates/azure/testcenter-steps.yml` | step template (`mode: main` or `mode: pr`) |
| `templates/azure/example-pipeline.yml` | example pipeline with a main job and a pull request job |
| `templates/github/testcenter-scan.yml` | workflow to copy to `.github/workflows/` |

## What the two runs do

- **Main run** (`--ci`): scans, syncs the findings with DefectDojo, writes
  `merged.sarif` and `accepted-keys.json` (the finding identities of the risks accepted in
  DefectDojo: no secrets, no descriptions) and publishes both.
- **Pull request run** (`--ci-pr`): scans the pull request and its merge base and fails only on
  **new** findings (see [baseline-gate.md](baseline-gate.md)). It reads the accepted risks
  from `accepted-keys.json` of the last main run (`--accepted-keys-file`). It has **no
  DefectDojo key (neither write nor read) and no `NVD_API_KEY`**.

Run the main job once before the first pull request run, and again whenever risks are
accepted in DefectDojo: pull requests see the state of the last main run. If that run
failed before it could export the file, the pull request job fails (it does not fall back
to "nothing accepted"). A damaged or foreign file also ends the run with exit code 1.

## Rules built into the templates

- **Secrets only as a file.** A step before the scan writes them to a private file (mode
  0600); the scan step gets it with `--secrets-file` and has no secret in its `env:`, because
  the build started by the scan could read the environment of its parent process.
- **Checkout without stored credentials** (`persistCredentials: false` on Azure,
  `persist-credentials: false` on GitHub) and the full history (`fetchDepth: 0`) for the merge
  base.
- **SARIF:** artifact `CodeAnalysisLogs` on Azure (picked up by the SARIF viewer extension),
  `github/codeql-action/upload-sarif` on GitHub. Results are published even when the gate is
  red.
- **No pull requests from forks** on a self-hosted agent: the Azure template refuses them
  (`System.PullRequest.IsFork`) in its first step, before anything is checked out, the
  GitHub workflow skips them and never uses `pull_request_target`. Both are only a second
  line of defence (the pipeline file of a pull request validation can come from the pull
  request itself); the first one is the repository setting described below.
- **Two pools, two agents.** Pull request jobs run foreign code. They run in their own pool
  (`agentPoolPr`, default `self-hosted-scanners-pr`) on their own agent container
  (`ci-agent`); the main job and Renovate (`agentPoolMain`, default
  `self-hosted-scanners-main`) run on another one (`ci-agent-main`) with its own cache
  directory. Never register both in one pool or on one agent: a pull request job could
  otherwise leave something behind for a later job that holds the DefectDojo key or the
  Renovate token (see [ci-agent.md](ci-agent.md)).

## Azure DevOps

1. Reference the Testcenter repository under `resources.repositories` (alias `testcenter`)
   and include the step template with `@testcenter`, see the example.
2. **Pools:** the example uses two self-hosted pools (parameters `agentPoolPr` and
   `agentPoolMain`, defaults `self-hosted-scanners-pr` and `self-hosted-scanners-main`);
   `templates/azure/renovate.yml` uses the main pool. The agent image is described in
   [ci-agent.md](ci-agent.md). The templates never request a Microsoft-hosted agent.
3. **Variable group** `testcenter-main` with the secret variables `SonarToken`,
   `DefectDojoApiKey` (optional `NvdApiKey`: the only place where the NVD key lives, the agent
   container has none). Reference it only from the main job and
   restrict the group to the main pipeline and to the default branch (branch control on the
   group), and use only the main pool for the main job. The main job runs on the default branch
   only, also when started by hand (condition on `Build.SourceBranch`), and `scan.py --ci`
   checks the branch again. The pull request job references no group.
4. **Pull requests:** for Azure Repos add the pipeline as *build validation* of the main
   branch and set it to **Optional**; a required check would block pull requests while the
   agent is offline. Pull requests from forks must not run on these agents: switch **off**
   "Build pull requests from forks" for a GitHub repository (there is no weaker option; fork
   code on a self-hosted agent is not supported). With Azure Repos, only people who can
   push to the repository can open pull requests.
5. **One pull request scan at a time per project.** The SonarQube projects of pull requests are
   shared, so the example runs the pull request job as a deployment job on an environment
   (parameter `sonarLockEnvironment`, one per project) and sets `lockBehavior: sequential`.
   Add the check **Exclusive lock** to that environment in the Azure DevOps UI; without the
   check nothing is serialized. The export still proves that it reads its own analysis (see
   [ci-mode.md](ci-mode.md)), so a missed lock fails a run instead of corrupting a result.
6. Set `mainPipelineId` of the pull request job to the definition id of the pipeline, so it can
   fetch the artifact `AcceptedKeys` of the last main run.

## GitHub

Copy `templates/github/testcenter-scan.yml`, replace the placeholders and store
`DEFECTDOJO_API_KEY` (and optionally `NVD_API_KEY`) as repository secrets. The workflow checks
out the Testcenter at a pinned commit, starts the scanner containers (Docker executor) and
needs Docker on the runner.

- **Cost:** a run uses the GitHub Actions minutes of the project that contains the copy (the
  Testcenter repository itself runs nothing of it). A self-hosted runner avoids that, but
  only for a private repository whose pull request authors are all trusted; never in a
  public repository, and set "Require approval for all outside collaborators". The `if:`
  that skips forks is part of the workflow file and not a barrier by itself.
- The main job runs for pushes to `main` only (`github.ref` condition); change both places if
  the default branch has another name. `scan.py --ci` checks the branch again.
- **One pull request scan at a time per project.** The pull request job uses a `concurrency`
  group of the repository (`cancel-in-progress: false`). GitHub keeps one running and one
  waiting run per group and cancels an older waiting run; start that pull request run again.
  Without the group the export would fail on overlapping runs (see [ci-mode.md](ci-mode.md)).
- Actions are pinned to a commit (Dependabot or Renovate keep them current).
- The job permissions are `contents: read` and `security-events: write` (SARIF upload); the
  pull request job also gets `actions: read` to download the artifact of the main run.
- The pull request job relies on the pull request being from the same repository; the secrets
  of the main job are not referenced there.
- **No DefectDojo key in pull request jobs.** The open source edition of DefectDojo has no
  real read-only role, so the pull request job reads the accepted risks from the file the main
  job exports (`--accepted-keys-file`), see [ci-mode.md](ci-mode.md). The `DEFECTDOJO_READ_API_KEY`
  option is meant for local use only.
- **Cost.** The templates run on the minutes of the project that uses them (GitHub-hosted
  runners or a Microsoft-hosted/self-hosted pool). The Azure templates are written for a
  self-hosted pool, which costs no pipeline minutes; the agent runs on your own hardware.

## Not covered

- A real run in Azure DevOps or GitHub (needs an organisation or repository).
- Trust: whoever can change the pipeline file of a branch can change these protections. The
  rules above assume only trusted people can push to the repository.
