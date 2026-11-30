# Known limitations and follow-ups

Things that are known, deliberately left as they are, or not yet measured. They are listed
so that nobody has to rediscover them.

## Existing code base

- **ruff `EXE001`.** Eight existing scripts have a shebang line but no executable bit, so
  `ruff check` reports eight `EXE001` findings. Either set the bit or drop the shebang.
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
  `scanners/trivy/config/trivy.yaml` also hide a folder of that name that holds real source
  code. Narrow them if your repositories use these names for source.
- **Gitleaks rule `curl-auth-user`.** It produces false positives on documentation and test
  files that show `curl -u user:password` examples. Allow-list such paths in the central
  configuration.

## Not measured yet

- **Agent registration.** The registration of the CI agent against a real Azure DevOps
  organisation was not run; the agent binary starts and reports its version, and the flow is
  tested with stubs.
- **Network capture of the offline guarantee.** Pull request runs are documented and tested
  to use only local databases. A packet capture that shows no outgoing traffic during such a
  run was not recorded.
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
- **OSV and `.gitignore`.** OSV leaves out files that a `.gitignore` above `repos/` ignores,
  so a native run from a checkout that ignores `repos/` fails with a "no package read"
  error instead of reporting nothing. See "Source copy and empty scans" in
  [ci-mode.md](ci-mode.md).
