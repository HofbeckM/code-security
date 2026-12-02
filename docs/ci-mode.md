# CI modes

`scripts/scan.py` can run inside a pipeline on an already checked-out workspace.
Two modes exist; without them the scan behaves exactly as before.

| Mode | Use | Scans | Tracker sync | `merged.sarif` | Gate |
|---|---|---|---|---|---|
| `--ci` | main branch | yes | yes | yes | yes |
| `--ci-pr` | pull request | yes | **never** | yes | yes |

```bash
python scripts/scan.py --ci    --source . --project my-app --max-critical 0 --max-high 5
python scripts/scan.py --ci-pr --source . --project my-app --quality-gate strict
```

## Options

- `--source <path>` (required): the checkout to scan; nothing is cloned. The scanners see it
  as `repos/<project>`, always a copy of it, in both modes and for both executors (see
  "Isolation" and "Source copy and empty scans"). A
  directory of that name that was not created by an earlier run is never touched and ends
  the run with exit code 1.
- `--project <name>` (required): the project. Only letters, digits, `.`, `_`, `-` are
  accepted because the name becomes a directory name. A project that exists in
  `config/repositories.yaml` uses its gate and tracker settings. The project is never taken
  from the scanned repository (see "Project file").
- `--branch <name>` (`--ci` only): the branch the run stands on. Default: `BUILD_SOURCEBRANCH`
  (Azure), then `GITHUB_REF`, then the branch of the checkout. A `--ci` run writes shared
  state (tracker sync, SonarQube analysis under the project key), so it refuses to run (exit
  code 1, nothing is scanned) unless this branch is the `branch` of the project in
  `config/repositories.yaml` (without an entry: `global.default_branch`, `main`). An unknown
  branch, a tag or a pull request ref is refused as well. Use `--ci-pr` for everything else.
- `--scanner` (may be given more than once) and `--skip-sonarqube` work as in normal runs. A scanner that is named here
  but not enabled in `global.scanners` fails the run with exit code 1 (it is not skipped
  quietly, the gate would then judge a smaller scan). `--import-only` is refused: a
  run only evaluates its own reports.
- `--image-scans`: also scan the container images referenced in the source tree with Trivy
  (this asks the registries). `--ci-pr` leaves them out unless this option is given; `--ci`
  follows `TRIVY_IMAGE_SCAN` as before. Tickets of image findings are never closed by a run
  that did not scan images.
- Gate: `--quality-gate <name>` selects a gate of the central configuration (an unknown name
  ends the run with exit code 1), `--max-critical|high|medium|low <n>` override single
  limits (the gate is then named `<name>+cli`). Both modes always enforce the gate. These
  options are rejected without `--ci` or `--ci-pr`.

- `--secrets-file <path>`: file with `NAME=value` lines (mode 0600, names: `SONAR_TOKEN`,
  `NVD_API_KEY`, `DEFECTDOJO_API_KEY`, `FARADAY_PASSWORD`, `FARADAY_API_KEY`,
  `GITHUB_ISSUES_TOKEN`, `GITHUB_TOKEN`). Alternatively `<NAME>_FILE=<path>` for one secret
  each. The files are read and deleted at start, the `*_FILE` variables are removed, and
  the process marks itself undumpable. Files that others can read, symlinks and unknown
  names end the run with exit code 1. A secret passed as a plain environment variable still
  works but triggers a warning: the build could read it from the process that started the
  scan. Hand secrets over from a step before the scan, never as environment of the scan
  step.

## Offline databases in pull request runs

A `--ci-pr` run never downloads or updates a scanner database and sends no package names to a
remote service, with or without `--baseline-ref`. Trivy is also told not to check for
new versions and not to send telemetry (`--skip-version-check --disable-telemetry`, in every
Trivy call and as `TRIVY_*` variables in the images). A build profile is the exception: its
build step contacts the package sources of the project (restore), see
[build-profile.md](build-profile.md).

| Scanner | Option in `--ci-pr` |
|---|---|
| Trivy | `--skip-db-update --offline-scan` |
| OSV-Scanner | `--offline-vulnerabilities --offline` (local copy of the database, no download, no resolution of transitive dependencies through a remote service) |
| Dependency-Check | `--noupdate` and the analyzers that ask a remote service are off (Central, OSS Index, Node, Yarn and Pnpm audit, known-exploited feed) |

The databases must therefore exist already (the cache of a `--ci` run, see
`docs/ci-agent.md`). A missing database ends the scan of that scanner and the run with exit
code 1 and a message; it is never fetched. A `--ci` run keeps the OSV copy fresh
(`--offline-vulnerabilities --download-offline-databases`).

## Dependencies that cannot be resolved

The scanners read lock files and restore artifacts. If a checkout holds manifests without
them (a .NET project file without `obj/project.assets.json` or `packages.lock.json`, a
`package.json` with dependencies but no lock file in its folder or a parent, a `Pipfile`,
`Cargo.toml`, `Gemfile` or `composer.json` without its lock file), the transitive packages
are not scanned and the run would still end green. The run therefore logs a warning per
ecosystem and repeats it in the summary (`WARNING: ...`). It does not change the exit code.
Run the restore or install step before the scan, or commit the lock file.

## Isolation

A pipeline run must not see the results, files or credentials of another run.

- Runs of one project are serialized with a lock (`CI_LOCK_TIMEOUT`, default 3600 s; a run
  that cannot get the lock in time ends with exit code 1).
- `reports/<project>/` is emptied before the scans. After the scans the reports of every
  scanner that did not run successfully are removed again, so only a scanner that really
  ran counts as complete and a failed scanner never closes a ticket.
- The copy `repos/<project>` is removed when the run ends, also after an error;
  the reports (and `merged.sarif`) stay for the upload.
- `--ci-pr`: the tracker write credentials (`DEFECTDOJO_API_KEY`, `FARADAY_PASSWORD`,
  `FARADAY_API_KEY`, `GITHUB_ISSUES_TOKEN`, `GITHUB_TOKEN`) and the `NVD_API_KEY` (a pull request run does not
  need it) are removed from the process
  environment before anything runs, so scanner and build programs do not inherit them.
- `--ci-pr`: the scanned copy leaves out scanner configuration and allow-list files of the
  repository (`.gitleaksignore`, `.gitleaks.toml`, `.trivyignore`, `trivy.yaml`,
  `osv-scanner.toml`, Dependency-Check suppressions, `sonar-project.properties`); each one is
  reported as a warning and only the central configuration applies. Not covered: inline
  markers in source files (e.g. `gitleaks:allow`). `--ci` keeps the files.
- `--ci-pr`: SonarQube analyses are uploaded to `<key>-pr-head`, never to the project key of
  the main branch (`<key>-pr-base` is added with the base comparison). These keys are shared
  by all pull requests of the project, so the export reads only the analysis of its own run:
  the task id in the scanner's `report-task.txt` leads (`api/ce/task`) to the analysis id,
  which must be the latest analysis of the project (`api/project_analyses/search`) before and
  after the issues are read. Otherwise the SonarQube step fails (exit code 1) and no
  SonarQube result is used. Runs of one project should still not overlap: see
  [pipelines.md](pipelines.md) (Azure: exclusive lock on an environment; GitHub: `concurrency`).
  `--skip-sonarqube` exports nothing for these keys, as there is no analysis of the run.
- The `native` executor runs the programs in an empty working directory, so a `trivy.yaml`
  or `.trivyignore` in the current directory is not read.

## Project file

An optional `.codeanalytics.yml` in the root of the scanned repository:

```yaml
project: my-app        # documentation only, ignored (warning if it differs from --project)
build_profile:         # optional, see build-profile.md
  type: dotnet
  command: [dotnet, build]
```

Neither the project (it selects the gate, the tracker product and the SonarQube key) nor
quality gate settings are read from the scanned repository, because whoever changes the code
under test must not be able to relax the gate or point the run at another project. A gate key in the file
(`quality_gate`, `*_max`, `max_*`, anything containing `gate`) is ignored and reported as a
warning; unknown keys are ignored with a warning too.

## Gate independent of the sync

The gate counts the findings parsed from the reports minus the risk-accepted ones. It does
not use the result of the tracker sync, so it is evaluated even when a tracker is down.

- `--ci`: the accepted risks come from the primary tracker during the sync. A failing sync
  still ends with exit code 1.
- `--ci-pr`: no tracker client is created. Accepted risks are read from DefectDojo with
  `DEFECTDOJO_READ_API_KEY` (a user with the Reader role); the client refuses every request
  that is not a GET. `DEFECTDOJO_API_KEY` is ignored with a warning and removed from the
  process. Without `DEFECTDOJO_URL` and the read key (or with another primary tracker), or
  if the store cannot be read, a warning is logged and every finding counts - the strict side.

## Output and exit codes

`reports/<project>/merged.sarif` (SARIF 2.1.0, see `scripts/sarif.py`) is written in both
modes.

| Exit code | Meaning |
|---|---|
| 0 | all scans and the evaluation succeeded, gate passed |
| 1 | a scanner failed, the checkout could not be staged, the lock timed out, the report parsing, the SARIF export or (`--ci`) the tracker sync failed |
| 2 | gate failed |

A scanner that had nothing to scan (ZAP without deployments, OSV without a package manifest,
`unused_deps` with the `native` executor) is shown as `SKIP`: it is not a failure, but it is not
a complete result either, so nothing is closed for it.

## Limits

- `SCAN_EXECUTOR=docker` needs the scanner containers (`docker compose up`); `native` runs the
  scanners from `PATH` (see `.env.example`).

## Accepted risks as a file

A pull request run does not have to ask a ticket store. A main run (`--ci`) writes the
risks that the primary tracker accepted to `reports/<project>/accepted-keys.json` (only after
a successful sync):

```json
{"version": 1, "project": "my-app", "keys": ["trivy|CVE-2030-0001|requirements.txt|0"]}
```

`--ci-pr --accepted-keys-file <path>` reads that file instead of DefectDojo, so the pull
request job needs neither `DEFECTDOJO_URL` nor a key. The file is validated before anything is
scanned: it must be valid JSON of exactly this shape, version 1, for the same `--project`
(at most 16 MiB). Anything else ends the run with exit code 1 - it is never read as "nothing
accepted". The option is refused with `--ci`. See [pipelines.md](pipelines.md) for how the
templates pass the file on.

## DefectDojo read access has a limit

The open source edition of DefectDojo has no role that can only read: a user that can read
risk acceptances can usually also write, and the "Reader" role is not enforced the same way
as in the commercial edition. `DEFECTDOJO_READ_API_KEY` is therefore a convenience for local
runs, not a security boundary. The client of `--ci-pr` only sends GET requests, but a key
that is exposed to a pull request job is still a key of a DefectDojo user. For pipelines use
the file route above (`--accepted-keys-file`): the main run exports the accepted risks and
the pull request job needs no DefectDojo key at all. Use `DEFECTDOJO_READ_API_KEY` only on a
machine you trust, with a dedicated user that has access to the one product it needs.

Other limits are collected in [known-limitations.md](known-limitations.md).

## Source copy and empty scans

Both modes and both executors scan a copy of the checkout as `repos/<project>`, never a link:
Trivy does not enter a link given as its root and would report no finding at all, which a `--ci` run would take as
"all fixed". A scanner that reads no package at all (Trivy report without any result, OSV exit
code 128) although the source holds manifests (`requirements*.txt`, lock files, `go.mod`,
`pom.xml`) does not count as complete: the scan fails, no ticket of that scanner is closed, and
the warning appears in the log and in the summary. The native OSV executor uses
`--no-ignore` so that a `.gitignore` above the staging directory cannot hide the
entire checkout. This also includes files ignored by the scanned repository.

A self-scan may use the installation itself as `--source`: its `repos/` directory
is excluded from the copy to prevent recursive staging and scanning other cloned
projects. A source inside the destination is rejected before deleting anything.
For standalone scans without a ticket server, set `trackers.default: []` in the
central configuration; the run still evaluates the gate and writes SARIF.

Only manifests that list at least one dependency count: an empty `requirements.txt`, a lock
file without packages or a `go.mod` without `require` is not expected to yield a package and
never fails a run. A file that cannot be parsed counts as listing packages.
