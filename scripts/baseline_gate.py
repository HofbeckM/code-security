"""
Baseline gate: a pull request is only red for what it newly brings.

The merge base of the pull request is scanned like the head (same scanners,
same vulnerability databases, central scanner configuration only). A finding
is *new* if its identity key (``scripts/finding_identity.py``) exists in the
head but not in the base. Moved lines do not change a key, and a finding that
only changed in place (same tool, rule and file; one disappeared, one
appeared) is not counted as new either.

Two things keep the comparison honest:

* The scanner databases are frozen between the two scans (``scanner_databases``):
  the head scan may update them, the base scan must not, so that a newly
  published advisory is never mistaken for something the pull request added.
* Inline allow markers (``gitleaks:allow``, ``# nosec``, ``NOSONAR``, ...) in
  lines that the pull request adds or changes are findings of their own
  (rule ``inline-allow-marker``, severity high). A pull request could otherwise
  silence its own finding with a comment that the scanners honour.

The gate parameters never come from the scanned repository.
"""

import argparse
import contextlib
import dataclasses
import json
import os
import re
import shutil
import subprocess
from collections.abc import Callable, Iterator
from pathlib import Path

from scripts import ci_workspace, finding_identity
from scripts.findings import parse_reports
from scripts.trackers.base import norm_severity
from utils.helpers import setup_logging

logger = setup_logging("baseline-gate")

POLICY_NEW_ONLY = "new-only"
POLICY_SEVERITY = "severity"
POLICIES = (POLICY_NEW_ONLY, POLICY_SEVERITY)

GATE_NAME = "new-only"
# The merge base reports end up in reports/<project>-pr-base; SonarQube gets
# the project key <key>-pr-base for it.
BASELINE_SUFFIX = "-pr-base"
JSON_FILE = "new-findings.json"
MARKDOWN_FILE = "new-findings.md"

MARKER_TOOL = "inline-allow"
MARKER_RULE = "inline-allow-marker"

# Comments that make a scanner skip a line. A pull request must not be able to
# add one unnoticed.
INLINE_ALLOW_MARKER = re.compile(
    r"gitleaks:allow|#\s*nosec|nolint:\s*gosec|nosemgrep|\bNOSONAR\b|"
    r"trivy:ignore|pragma:\s*allowlist\s+secret",
    re.IGNORECASE,
)

_MAX_UNTRACKED_BYTES = 1_000_000
_HUNK_RE = re.compile(r"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


class BaselineError(RuntimeError):
    """The baseline (merge base) could not be determined."""


@dataclasses.dataclass(frozen=True)
class BaselineRequest:
    """What the command line asked for."""

    ref: str | None = None
    allow_missing: bool = False


@dataclasses.dataclass
class Side:
    """Parsed reports of one side (head or base)."""

    findings: list[dict]
    tools: set[str]
    skipped: set[str] = dataclasses.field(default_factory=set)


@dataclasses.dataclass
class Comparison:
    """Result of comparing head and base."""

    status: str = "compared"  # "compared" | "missing"
    merge_base: str = ""
    new: list[dict] = dataclasses.field(default_factory=list)
    changed: int = 0
    accepted: int = 0
    compared_tools: list[str] = dataclasses.field(default_factory=list)
    not_compared: dict[str, str] = dataclasses.field(default_factory=dict)
    warnings: list[str] = dataclasses.field(default_factory=list)

    @property
    def gating(self) -> list[dict]:
        """New findings that fail the gate (everything above info)."""
        return [f for f in self.new if norm_severity(f.get("severity")) != "info"]


# ==========================================================================
# Git: merge base and the lines a pull request touches
# ==========================================================================


def _git(source: Path, *args: str) -> str:
    try:
        result = subprocess.run(
            ["git", "-C", str(source), "-c", "core.quotepath=false", *args],
            capture_output=True,
            check=False,
            timeout=120,
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise BaselineError(f"git failed: {exc}") from exc
    if result.returncode != 0:
        stderr = result.stderr.decode("utf-8", errors="replace")
        detail = (stderr.strip().splitlines() or ["unknown error"])[0]
        raise BaselineError(f"git {args[0]} failed: {detail}")
    # No newline translation: a lone CR must stay inside its line.
    return result.stdout.decode("utf-8", errors="replace")


def resolve_merge_base(source: Path, ref: str | None) -> str:
    """Commit of the merge base of ``ref`` and the checked out HEAD."""
    if not ref or ref.startswith("-"):
        raise BaselineError("no usable --baseline-ref given")
    commit = _git(source, "merge-base", ref, "HEAD").strip()
    if not commit:
        raise BaselineError(f"no common ancestor of {ref} and HEAD")
    return commit


def _added_lines_of_diff(diff: str) -> dict[str, list[tuple[int, str]]]:
    """Added lines per file, read with the hunk lengths of the diff.

    A line is only a file header before the first hunk of a file, and inside a
    hunk exactly the announced number of lines is consumed. So an added line
    that itself starts with ``++ `` or ``-- `` cannot be mistaken for a header.
    """
    added: dict[str, list[tuple[int, str]]] = {}
    path: str | None = None
    in_header = False
    old_left = new_left = line_no = 0
    # Git ends lines at LF only; str.splitlines() would also cut at CR, FF, U+2028...
    for raw in diff.split("\n"):
        if old_left > 0 or new_left > 0:
            if raw.startswith("+") and new_left > 0:
                if path is not None:
                    added.setdefault(path, []).append((line_no, raw[1:]))
                line_no += 1
                new_left -= 1
            elif raw.startswith("-") and old_left > 0:
                old_left -= 1
            elif raw.startswith(" ") and old_left > 0 and new_left > 0:
                old_left -= 1
                new_left -= 1
                line_no += 1
            continue
        if raw.startswith("diff --git "):
            path, in_header = None, True
        elif in_header and raw.startswith("+++ "):
            target = raw[4:].rstrip("\t")
            path = None if target == "/dev/null" else target
        elif raw.startswith("@@"):
            in_header = False
            match = _HUNK_RE.match(raw)
            if match:
                old_left = int(match.group(1) or 1)
                line_no = int(match.group(2))
                new_left = int(match.group(3) or 1)
    return added


def _untracked_lines(source: Path) -> dict[str, list[tuple[int, str]]]:
    """Files that are not committed yet count as completely added."""
    names = _git(source, "ls-files", "--others", "--exclude-standard", "-z")
    added: dict[str, list[tuple[int, str]]] = {}
    for name in filter(None, names.split("\0")):
        path = source / name
        try:
            if not path.is_file() or path.stat().st_size > _MAX_UNTRACKED_BYTES:
                continue
            text = path.read_bytes().decode("utf-8", errors="replace")
        except OSError:
            continue
        lines = text.split("\n")
        if lines[-1] == "":
            lines.pop()
        added[name] = list(enumerate(lines, start=1))
    return added


def added_lines(source: Path, merge_base: str) -> dict[str, list[tuple[int, str]]]:
    """Lines the checkout adds or changes compared to the merge base."""
    diff = _git(
        source,
        "diff",
        "--unified=0",
        "--no-color",
        # Attributes of the pull request (``-diff``, ``binary``) and drivers
        # must not turn the diff into "Binary files differ".
        "--text",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
        "--no-prefix",
        merge_base,
        "--",
    )
    added = _added_lines_of_diff(diff)
    for name, lines in _untracked_lines(source).items():
        added.setdefault(name, []).extend(lines)
    return added


def find_inline_allow_findings(source: Path, merge_base: str) -> list[dict]:
    """One high finding for every allow marker in an added or changed line."""
    hits: list[tuple[str, int, str]] = []
    for path, lines in sorted(added_lines(source, merge_base).items()):
        for line_no, text in lines:
            for match in INLINE_ALLOW_MARKER.finditer(text):
                hits.append((path, line_no, " ".join(match.group(0).lower().split())))
    keys = [
        finding_identity.text_key(MARKER_TOOL, MARKER_RULE, path, marker)
        for path, _line, marker in hits
    ]
    keys = finding_identity.number_duplicates(keys, [line for _p, line, _m in hits])
    return [
        {
            "name": f"[Inline allow] '{marker}' added in {path}:{line_no}",
            "desc": (
                "The pull request adds a comment that makes a scanner skip this "
                "line. Remove it, or accept the risk centrally."
            ),
            "severity": "high",
            "external_id": MARKER_RULE,
            "_dedup_key": key,
            "_tool": MARKER_TOOL,
            "_rule": MARKER_RULE,
            "_file": path,
            "_line": line_no,
        }
        for (path, line_no, marker), key in zip(hits, keys, strict=True)
    ]


# ==========================================================================
# Comparison
# ==========================================================================


def _tools_of(finding: dict) -> list[str]:
    return str(finding.get("_tool", "")).split("+")


def _signature(finding: dict) -> tuple[str, str, str]:
    rule = finding.get("_rule") or finding.get("external_id") or ""
    return (str(finding.get("_tool", "")), str(rule), str(finding.get("_file", "")))


def _comparable(findings: list[dict], tools: set[str]) -> list[dict]:
    return [f for f in findings if any(t in tools for t in _tools_of(f))]


def _drop_changed(new: list[dict], gone: list[dict]) -> tuple[list[dict], int]:
    """A finding that vanished next to one that appeared in the same place
    (tool, rule, file) is a change, not something new."""
    vanished: dict[tuple, int] = {}
    for finding in gone:
        sig = _signature(finding)
        vanished[sig] = vanished.get(sig, 0) + 1
    kept: list[dict] = []
    changed = 0
    for finding in sorted(new, key=lambda f: f["_dedup_key"]):
        sig = _signature(finding)
        if vanished.get(sig):
            vanished[sig] -= 1
            changed += 1
        else:
            kept.append(finding)
    return kept, changed


def _compared_tools(head: Side, base: Side) -> tuple[set[str], dict[str, str]]:
    compared = head.tools & (base.tools | base.skipped)
    reasons = {
        tool: "no baseline report (scan failed or did not run on the merge base)"
        for tool in sorted(head.tools - compared)
    }
    return compared, reasons


def compare(
    head: Side,
    base: Side,
    accepted: frozenset[str] | set[str] = frozenset(),
    markers: list[dict] | None = None,
) -> Comparison:
    """New findings of the head against the base (see module docstring)."""
    compared, reasons = _compared_tools(head, base)
    result = Comparison(
        compared_tools=sorted(
            compared | ({MARKER_TOOL} if markers is not None else set())
        ),
        not_compared=reasons,
    )
    for tool, reason in reasons.items():
        result.warnings.append(f"{tool} not compared: {reason}")
    head_f = _comparable(head.findings, compared)
    base_f = _comparable(base.findings, compared)
    base_keys = {f["_dedup_key"] for f in base_f}
    head_keys = {f["_dedup_key"] for f in head_f}
    new = [f for f in head_f if f["_dedup_key"] not in base_keys]
    gone = [f for f in base_f if f["_dedup_key"] not in head_keys]
    new, result.changed = _drop_changed(new, gone)
    new.extend(markers or [])
    result.accepted = sum(1 for f in new if f["_dedup_key"] in accepted)
    result.new = [f for f in new if f["_dedup_key"] not in accepted]
    return result


def missing_baseline(reason: str) -> Comparison:
    """Comparison for a run that was allowed to go on without a baseline."""
    return Comparison(
        status="missing",
        warnings=[
            (
                f"No baseline ({reason}): nothing was compared, the new-only gate "
                "does not hold any finding against this pull request"
            )
        ],
    )


def gate_result(comparison: Comparison) -> dict:
    """Gate result in the shape of ``quality_gate.evaluate``."""
    violations: dict[str, dict] = {}
    for finding in comparison.gating:
        entry = violations.setdefault(
            norm_severity(finding.get("severity")), {"open": 0, "max": 0}
        )
        entry["open"] += 1
    return {
        "gate": GATE_NAME,
        "passed": not violations,
        "limits": {},
        "active": {sev: v["open"] for sev, v in violations.items()},
        "violations": violations,
    }


# ==========================================================================
# Output
# ==========================================================================


def _row(finding: dict) -> dict:
    return {
        "tool": finding.get("_tool", ""),
        "rule": finding.get("_rule") or finding.get("external_id") or "",
        "severity": norm_severity(finding.get("severity")),
        "file": finding.get("_file", ""),
        "line": finding.get("_line") or None,
        "name": finding.get("name", ""),
        "key": finding["_dedup_key"],
    }


def to_json(comparison: Comparison) -> dict:
    """Machine-readable result (``new-findings.json``)."""
    gate = gate_result(comparison)
    return {
        "policy": POLICY_NEW_ONLY,
        "passed": gate["passed"],
        "baseline": {
            "status": comparison.status,
            "merge_base": comparison.merge_base,
        },
        "counts": {
            "new": len(comparison.new),
            "gating": len(comparison.gating),
            "changed": comparison.changed,
            "accepted": comparison.accepted,
        },
        "compared_tools": comparison.compared_tools,
        "not_compared": comparison.not_compared,
        "warnings": comparison.warnings,
        "new": [_row(f) for f in comparison.new],
    }


def _cell(text: object) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def _base_note(comparison: Comparison) -> str:
    base = comparison.merge_base[:12]
    return f", merge base {base}" if base else ""


def to_markdown(comparison: Comparison) -> str:
    """Human-readable result (``new-findings.md``)."""
    data = to_json(comparison)
    counts = data["counts"]
    lines = [
        "# New findings",
        "",
        (
            f"Result: **{'passed' if data['passed'] else 'FAILED'}** "
            f"(policy {POLICY_NEW_ONLY}, baseline {comparison.status}"
            f"{_base_note(comparison)})"
        ),
        "",
        (
            f"New: {counts['new']} (gating {counts['gating']}), changed in place: "
            f"{counts['changed']}, accepted risks: {counts['accepted']}"
        ),
        "",
    ]
    if comparison.warnings:
        lines += ["## Warnings", ""] + [f"- {w}" for w in comparison.warnings] + [""]
    if comparison.new:
        lines += [
            "## New",
            "",
            "| Severity | Tool | Rule | Location | Finding |",
            "|---|---|---|---|---|",
        ]
        for row in data["new"]:
            where = row["file"] + (f":{row['line']}" if row["line"] else "")
            lines.append(
                f"| {row['severity']} | {_cell(row['tool'])} | {_cell(row['rule'])} "
                f"| {_cell(where)} | {_cell(row['name'])} |"
            )
        lines.append("")
    return "\n".join(lines)


def write_outputs(report_dir: Path, comparison: Comparison) -> list[Path]:
    """Writes ``new-findings.json`` and ``new-findings.md`` into the reports."""
    report_dir.mkdir(parents=True, exist_ok=True)
    json_path, md_path = report_dir / JSON_FILE, report_dir / MARKDOWN_FILE
    json_path.write_text(
        json.dumps(to_json(comparison), indent=2) + "\n", encoding="utf-8"
    )
    md_path.write_text(to_markdown(comparison), encoding="utf-8")
    return [json_path, md_path]


# ==========================================================================
# Frozen scanner databases
# ==========================================================================


def rewrite_command(cmd: list[str], frozen: bool) -> list[str]:
    """
    Adds the database options to a scanner command line.

    OSV always works from a local copy of its database (``--offline-
    vulnerabilities``) so that both sides see the same advisories; the head
    side downloads it, the frozen base side must not. Trivy and
    Dependency-Check skip their update only on the frozen side.
    """
    out = list(cmd)
    osv_flags = ["--offline-vulnerabilities"]
    if not frozen:
        osv_flags.append("--download-offline-databases")
    for index, token in enumerate(out):
        name = Path(token).name
        if (
            name == "trivy"
            and frozen
            and out[index + 1 : index + 2]
            in (
                ["fs"],
                ["image"],
            )
        ):
            out.insert(index + 2, "--skip-db-update")
            break
        if name == "osv-scanner":
            out[index + 1 : index + 1] = osv_flags
            break
        if "/osv-scanner " in token:  # sh -c "/osv-scanner --format json ..."
            out[index] = token.replace(
                "/osv-scanner ", "/osv-scanner " + " ".join(osv_flags) + " ", 1
            )
            break
        if frozen and token == "/scanner/run-scan.sh" and out[:2] == ["docker", "exec"]:
            out[2:2] = ["-e", "DC_NO_UPDATE=true"]
            break
        if frozen and name in ("dependency-check", "dependency-check.sh"):
            if "--noupdate" not in out:
                out.append("--noupdate")
            break
    return out


def _wrapped(run: Callable, frozen: bool) -> Callable:
    def run_with_databases(cmd, *args, **kwargs):
        return run(rewrite_command(cmd, frozen), *args, **kwargs)

    return run_with_databases


@contextlib.contextmanager
def scanner_databases(frozen: bool) -> Iterator[None]:
    """
    Scans inside this block use the database policy of the baseline gate.

    The executors build their command lines themselves; this adds the
    database options on the way to ``run_cmd`` without changing them.
    """
    # pylint: disable=import-outside-toplevel
    from scripts.executors import docker, native

    modules = (docker, native)
    originals = [module.run_cmd for module in modules]
    try:
        for module, original in zip(modules, originals, strict=True):
            module.run_cmd = _wrapped(original, frozen)
        yield
    finally:
        for module, original in zip(modules, originals, strict=True):
            module.run_cmd = original


# ==========================================================================
# Scanning the merge base
# ==========================================================================


@dataclasses.dataclass
class BaselineRun:
    """The merge base scan of a pull request (or why there is none)."""

    source: Path
    merge_base: str = ""
    report_dir: Path | None = None
    scans: dict[str, bool | None] = dataclasses.field(default_factory=dict)
    missing_reason: str = ""


def add_arguments(parser: argparse.ArgumentParser) -> None:
    """Command line options of the baseline gate (pull request runs)."""
    parser.add_argument(
        "--baseline-ref",
        default=None,
        help="Pull request only: branch or commit to compare with (the merge "
        "base is scanned as well; implies --gate-policy new-only)",
    )
    parser.add_argument(
        "--gate-policy",
        choices=POLICIES,
        default=None,
        help="new-only: fail only for findings the pull request adds (needs a "
        "baseline); severity: limits per severity of the quality gate "
        "(default: new-only with --baseline-ref, else severity)",
    )
    parser.add_argument(
        "--allow-missing-baseline",
        action="store_true",
        default=None,
        help="Go on without a baseline (warning, nothing is compared) instead "
        "of failing with exit code 1",
    )


def request_from_options(
    policy: str | None,
    ref: str | None,
    allow_missing: bool | None,
    pull_request: bool,
) -> BaselineRequest | None | bool:
    """
    Baseline request of the command line options.

    None = severity policy (no baseline), False = the options do not fit the
    mode (they belong to pull request runs).
    """
    policy = policy or (POLICY_NEW_ONLY if ref else POLICY_SEVERITY)
    if not pull_request:
        if ref or allow_missing or policy == POLICY_NEW_ONLY:
            logger.error(
                "--baseline-ref, --allow-missing-baseline and the new-only "
                "policy belong to pull request runs (--ci-pr)"
            )
            return False
        return None
    if policy == POLICY_SEVERITY:
        if ref:
            logger.warning("--baseline-ref is ignored with --gate-policy severity")
        return None
    return BaselineRequest(ref, bool(allow_missing))


def resolve_run(request: BaselineRequest, source: Path) -> BaselineRun | None:
    """
    Merge base of the pull request; None = no baseline and the run must fail.

    With ``allow_missing`` the run goes on with a warning and compares nothing.
    """
    run = BaselineRun(source=source)
    try:
        run.merge_base = resolve_merge_base(source, request.ref)
    except BaselineError as exc:
        if not request.allow_missing:
            logger.error(
                "No baseline for the new-only gate: %s (use --baseline-ref, a "
                "full clone or --allow-missing-baseline)",
                exc,
            )
            return None
        run.missing_reason = str(exc)
    return run


def _clear_folder(path: Path) -> bool:
    """Removes a report folder of an earlier run; False if something is left."""
    shutil.rmtree(path, ignore_errors=True)
    return not path.exists()


def scan_merge_base(
    run: BaselineRun,
    project: str,
    dirs: tuple[Path, Path],
    scan_steps: Callable[[Path], dict[str, bool | None]],
) -> None:
    """
    Scans the merge base like the head, with ``scan_steps(report_dir)``.

    dirs = (repos folder, reports folder). The base is scanned under the same
    project name as the head (the scanners tie their report folder and the
    paths in the reports to it), one after the other: the head reports are
    parked while the base runs and the base reports end up in
    ``reports/<project>-pr-base``. Databases are frozen for the base scan.
    """
    repos_dir, reports_dir = dirs
    head_dir = reports_dir / project
    base_dir = reports_dir / (project + BASELINE_SUFFIX)
    parked = reports_dir / (project + ".head-parked")
    if not (_clear_folder(base_dir) and _clear_folder(parked)):
        run.missing_reason = "the report folders of an earlier run cannot be removed"
        return
    try:
        head_dir.rename(parked)
        head_dir.mkdir()
        if not ci_workspace.stage_revision(
            repos_dir, project, run.source, run.merge_base
        ):
            run.missing_reason = f"revision {run.merge_base[:12]} cannot be exported"
            return
        run.scans = scan_steps(head_dir)
        head_dir.rename(base_dir)
        run.report_dir = base_dir
    except OSError as exc:
        logger.exception("The baseline scan could not be set up")
        run.missing_reason = f"{type(exc).__name__}: {exc}"
    finally:
        ci_workspace.unstage(repos_dir, project)
        if parked.exists():
            _clear_folder(head_dir)
            parked.rename(head_dir)


def parsed_side(report_dir: Path, scans: dict[str, bool | None]) -> Side:
    """Findings of one report folder; a tool that had nothing to scan counts
    as complete without findings."""
    findings, _counts, tools = parse_reports(report_dir)
    skipped = {key.removesuffix("_scan") for key, ok in scans.items() if ok is None}
    return Side(findings, set(tools), skipped)


def evaluate(
    report_dir: Path,
    head_scans: dict[str, bool | None],
    accepted: set[str],
    run: BaselineRun,
) -> tuple[dict, dict]:
    """
    Compares head and merge base and writes ``new-findings.json``/``.md``.

    Returns the gate result and the summary for the run results.
    """
    if run.report_dir is None:
        comparison = missing_baseline(run.missing_reason)
    else:
        markers = find_inline_allow_findings(run.source, run.merge_base)
        comparison = compare(
            parsed_side(report_dir, head_scans),
            parsed_side(run.report_dir, run.scans),
            accepted,
            markers,
        )
        comparison.merge_base = run.merge_base
    for warning in comparison.warnings:
        logger.warning("%s", warning)
    paths = write_outputs(report_dir, comparison)
    summary = {
        "status": comparison.status,
        "merge_base": comparison.merge_base,
        "scans": run.scans,
        "files": [str(path) for path in paths],
    }
    return gate_result(comparison), summary
