# Baseline gate: "no new findings"

In a pull request the gate should turn red for what the pull request **adds**, not for
the findings the target branch already has. `--ci-pr --baseline-ref <ref>` does that
(see also [ci-mode.md](ci-mode.md)).

```bash
python scripts/scan.py --ci-pr --source . --project my-app --baseline-ref origin/main
```

## How it works

1. The merge base of `<ref>` and the checked out `HEAD` is determined (a full clone, or at
   least enough history, is needed; a shallow clone without the merge base counts as a
   missing baseline).
2. The head is scanned as in every `--ci-pr` run.
3. The merge base is exported with `git archive` (the checkout is not touched), scanned
   with the same scanners and reports are written to `reports/<project>-pr-base/`. The head
   reports stay in `reports/<project>/`. Like the head copy, the export contains no
   scanner configuration or allow-list files of the repository.
4. Both report sets are compared by finding identity (`scripts/finding_identity.py`).
   A finding is **new** if its key exists in the head but not in the base. Moved lines do
   not change a key. A finding that changed in place (same tool, rule and file; one
   disappeared, one appeared) is not counted as new.
5. Accepted risks of the primary DefectDojo product (read-only, `DEFECTDOJO_READ_API_KEY`)
   are taken off. `info` findings are listed but never fail the gate.

Output next to the reports of the head: `new-findings.json`, `new-findings.md`, and
`merged.sarif` as usual.

## Same databases on both sides

Pull request runs never update or download a database, so head and base see exactly the
databases of the cache:

| Scanner | Head and base |
|---|---|
| Trivy | `--skip-db-update --offline-scan` |
| Dependency-Check | `--noupdate` (`DC_NO_UPDATE=true` in the container) and no online analyzers (`DC_OFFLINE=true`) |
| OSV-Scanner | `--offline-vulnerabilities --offline` |

So an advisory that appears between the two scans cannot be blamed on the pull request.
The executors add the options to their own command lines
(`Executor.scanner_databases`, used through `baseline_gate.scanner_databases`). A missing
database fails the scan closed (exit code 1); the cache is filled by a `--ci` run.

A tool that has no report on one side is **not compared** and a warning names it
(`not_compared` in `new-findings.json`). A tool with nothing to scan on the base (for
example OSV, when the pull request adds the first dependency file) counts as having no
findings there.

## Inline allow markers

Scanners honour comments such as `gitleaks:allow`, `# nosec`, `NOSONAR`, `trivy:ignore`,
`nosemgrep`, `nolint:gosec`, `pragma: allowlist secret`. A pull request could add one to
hide its own finding. Every such marker in a line that the pull request adds or changes
(`git diff` against the merge base, plus files not yet committed) is therefore a finding
of its own: tool `inline-allow`, rule `inline-allow-marker`, severity high, always new.
Markers that already exist on the target branch are not blamed on the pull request.

## Missing baseline and policy

| Situation | Result |
|---|---|
| `--baseline-ref` given, merge base found | new-only gate; exit 0 or 2 |
| no `--baseline-ref` with `--gate-policy new-only`, ref unknown, no common ancestor | exit 1 |
| same, with `--allow-missing-baseline` | warning, nothing compared, exit 0 (still 1 if a scan fails) |

`--gate-policy new-only|severity` selects the policy. Without it, a run with
`--baseline-ref` uses `new-only` and a run without uses `severity` (the limits per severity
of the quality gate, as before). `--baseline-ref`, `--gate-policy new-only` and
`--allow-missing-baseline` are rejected in `--ci` (main) runs. Gate parameters never come
from the scanned repository.

## SonarQube

The head is uploaded as `<key>-pr-head`, the merge base as `<key>-pr-base` (Community
Edition has no pull request analysis). The token needs rights on these two projects only.
Compared like any other tool, by the identity key (rule, file, Sonar line hash).

Both keys are shared by all pull requests of the project. Each export therefore proves that it
reads the analysis of its own run (task id from `report-task.txt`, latest analysis of the
project before and after the export, see [ci-mode.md](ci-mode.md)); a mismatch fails the
SonarQube step instead of judging a foreign result. Overlapping runs of one project are
serialized by the pipeline templates, see [pipelines.md](pipelines.md).

## Limits

- Gitleaks reports the scanned path (`/scan/<project>/...` in the container, a host path
  natively). The parser keeps only the repository-relative part, so the key does not depend
  on the executor or the project folder. Keys of older tickets are kept as alias keys.
- Two findings of one tool with the same rule and file are paired as "changed", so
  swapping one finding for another of the same rule in the same file is not seen as new.
- Findings of tools that fail on the base are not compared (warning only).

## End-to-end test

```bash
.venv/bin/python -m pytest -m e2e tests/e2e/test_pr_gate.py
```

Starts Trivy, OSV-Scanner and Gitleaks containers (named as the Docker executor expects)
and runs the cases `base -> new_vuln_dep` (red), `base -> line_shift` (green), no
baseline (error), and a new secret with and without `gitleaks:allow`.
