# Known limitations and follow-ups

Things that are known, deliberately left as they are, or not yet measured. They are listed
so that nobody has to rediscover them.

## Existing code base

- **Executable entry points.** CI invokes Python and shell scripts through their
  interpreter. Some helper files intentionally have no executable bit; use the
  documented `python ...`, `bash ...` and Make targets to run them.
- **Fixed container names.** The services in `docker-compose.yml` use fixed `container_name`
  values, so two copies of the stack on one Docker host collide. Remove the names (or make them
  depend on the project name) to run several stacks side by side.
- **Messages at exit code 1.** Some scanners exit with 1 when they found something, the same
  code as for a failure. The log message for that case reads like an error; a clearer text
  would help.
- **SARIF `tool.driver.version`.** The generated SARIF does not set the version of the
  scanners; consumers that group runs by version see none.

## Scanners

- **Trivy misconfiguration scanner.** `trivy fs` runs with Trivy's default scanner set and
  there is no option to choose it. An optional switch (for example to add the misconfiguration
  scanner for Dockerfiles and IaC files) would let a project widen or narrow the scan.
- **Broad Trivy exclusions.** Patterns such as `**/node_modules` and `**/build` in
  `TRIVY_SKIP_DIRS` in `scripts/executors/base.py` also hide a folder of that name that holds real source
  code. Narrow them if your repositories use these names for source.
- **Gitleaks rule `curl-auth-user`.** It produces false positives on documentation and test
  files that show `curl -u user:password` examples. Allow-list such paths in the central
  configuration.
- **Trivy result coverage.** Vulnerabilities, secrets and failed misconfiguration
  checks are normalized into tickets, SARIF and the quality gate. Secret match/code
  snippets are omitted from those exports. Misconfiguration scanning still needs
  to be enabled explicitly in Trivy; license and crypto results are not normalized.
- **Secret identity.** Identical Trivy secret rules in the same file are separated
  by line number without storing a secret or its hash. Removing an earlier
  occurrence without moving the remaining lines no longer changes their keys.
  Moving lines can still close/reopen a ticket; duplicate matches on the same
  line remain numbered. Old line-free Trivy secret keys are replaced once.

## Pipelines and SonarQube

- **Shared pull request projects.** All pull requests of a project upload to
  `<key>-pr-head` and `<key>-pr-base` (Community Edition has no pull request analysis). The
  export proves that it reads its own analysis and fails the SonarQube step otherwise, but
  parallel runs of one project therefore fail instead of both succeeding: serialize them
  (Azure exclusive lock, GitHub `concurrency` group, which cancels older waiting runs). A pull
  request token can still upload to these keys; give it rights on them only.
- **New ecosystem in a pull request.** A pull request that adds a first manifest of an
  ecosystem fails (OSV exit code 127, "no package read") until a main run has loaded the OSV
  database of that ecosystem.
- **Build output copies.** The folders `out`, `target`, `build`, `dist`, `publish`, `bin` and
  `obj` count as build output wherever they are: the same advisory in the same package in
  several of them is one finding, also for source folders that happen to carry these names or
  for different projects. Tickets of earlier versions are matched through alias keys.
- **Dependency-Check database in the pull request agent.** The agent copies the whole database
  to its memory-backed home at every start; it counts against the container's memory limit
  and a copy during an update of the main agent can be inconsistent (the scan then fails
  closed). Not measured with a real database.
- **Image scans with a read-only cache.** `trivy image` needs a writable cache directory; the
  pull request agent mounts it read-only and leaves image scans off. Do not combine
  `--image-scans` with it.

## Not measured yet

- **Agent registration.** The registration of the CI agent against a real Azure DevOps
  organisation was not run; the agent binary starts and reports its version, and the flow is
  tested with stubs.
- **Network capture of the offline guarantee.** Pull request runs are documented and tested
  to use only local databases. A packet capture that shows no outgoing traffic during such a
  run was not recorded.
- **Sonar integration scope.** Full-stack CI includes a real CLI analysis through
  the isolated broker, report-task verification and own-analysis export. A real
  .NET SonarScanner build/analysis remains unmeasured; its lookup/API contracts
  still use test doubles.
- **Real pipeline runs.** The Azure and GitHub templates are linted and expanded in tests,
  but no run on a real organisation or repository was done.
- **Renovate lookups of agent tool versions.** Lookups against GitHub need a token; the
  replacement of the double JDK version string is only proven in the first real Renovate run.

## Structure

- **Supervisor in `agent/start.sh`.** The supervisor process is a Python heredoc inside
  the start script. It should move to its own module (`agent/supervisor.py`) so that it can be
  unit-tested. Not done yet.
- **`scripts/scan.py` size.** The orchestration module is large and `scan_ci` takes nine
  arguments; an options object would simplify both.
