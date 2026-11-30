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
  as `repos/<project>` (a link that is replaced on every run; a real directory of that
  name is never touched and ends the run with exit code 1).
- `--project <name>`: project name; may also come from the project file (below). Only
  letters, digits, `.`, `_`, `-` are accepted because the name becomes a directory name.
  A project that exists in `config/repositories.yaml` uses its tracker settings.
- `--scanner`, `--skip-sonarqube`, `--import-only` work as in normal runs. With
  `--import-only` the existing reports are evaluated without scanning. Reports of earlier
  runs in `reports/<project>/` are evaluated too, so start from a clean workspace.
- Gate: `--quality-gate <name>` selects a gate of the central configuration,
  `--max-critical|high|medium|low <n>` override single limits (the gate is then named
  `<name>+cli`). Both modes always enforce the gate. These options are rejected without
  `--ci` or `--ci-pr`.

## Project file

An optional `.codeanalytics.yml` in the root of the scanned repository:

```yaml
project: my-app        # used if --project is not given
build_profile: python  # placeholder, recorded in the result, not interpreted yet
```

Quality gate settings are **never** read from the scanned repository, because whoever changes
the code under test must not be able to relax the gate. A gate key in the file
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
| 1 | a scanner, the checkout link, the report parsing, the SARIF export or (`--ci`) the tracker sync failed |
| 2 | gate failed |

## Limits

- The scanners still run through the Docker executor; the checkout must be readable by the
  Docker daemon under its resolved path. The agent image without Docker socket is a
  separate feature.
