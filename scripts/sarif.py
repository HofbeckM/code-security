"""SARIF 2.1.0 export of the findings of a scan run.

Builds one SARIF run per tool from the parsed reports of a directory and
writes them into a single file, suitable for the SARIF tab of Azure DevOps
and for GitHub Code Scanning::

    python -m scripts.sarif --reports reports/<repo> --out merged.sarif

Tools listed in ``SARIF_EXCLUDED_TOOLS`` are left out. Without that variable
the list of ``MCP_EXCLUDED_TOOLS`` applies (default ``sonarqube``, because the
licence of the Sonar analyzers forbids processing by external AI services);
``SARIF_EXCLUDED_TOOLS=none`` makes every tool visible.
"""

import argparse
import hashlib
import json
import logging
import os
import sys
from pathlib import Path
from urllib.parse import quote

from scripts.findings import _repo_relative, parse_reports
from scripts.tool_filter import excluded_tools_from_env, parse_tool_list

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA_URL = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/"
    "sarif-schema-2.1.0.json"
)
FINGERPRINT_NAME = "findingKey/v1"
FALLBACK_TOOL = "codeanalytics"

logger = logging.getLogger("sarif")

# Finding severity -> SARIF result level.
_LEVELS = {
    "critical": "error",
    "high": "error",
    "med": "warning",
    "medium": "warning",
    "low": "note",
}
# GitHub Code Scanning ranks rules by this CVSS-like score.
_SECURITY_SEVERITY = {
    "critical": "9.5",
    "high": "8.0",
    "med": "5.5",
    "medium": "5.5",
    "low": "2.0",
}


def excluded_sarif_tools() -> set[str]:
    """Tools left out of the export.

    ``SARIF_EXCLUDED_TOOLS`` wins when set; otherwise the MCP list applies.
    """
    raw = os.getenv("SARIF_EXCLUDED_TOOLS")
    if raw is not None:
        return parse_tool_list(raw)
    return excluded_tools_from_env("MCP_EXCLUDED_TOOLS")


def finding_fingerprint(finding: dict) -> str:
    """Stable identity of a finding for ``partialFingerprints``.

    Single access point to the finding identity, so a change of the key
    scheme only has to be adopted here.
    """
    return str(finding.get("_dedup_key", ""))


def _tools_of(finding: dict) -> list[str]:
    """Tools behind a finding (merged CVE findings carry 'trivy+osv')."""
    raw = str(finding.get("_tool") or "")
    return [t for t in raw.split("+") if t] or ["unknown"]


def _rule_id(finding: dict) -> str:
    """Rule of the tool (stable); the per-finding external ID is the fallback.

    GitHub matches alerts by rule and fingerprint, so a rule ID that carries
    a line number or a per-finding hash would reopen alerts after a shift.
    """
    rule = str(finding.get("_rule") or finding.get("external_id") or "").strip()
    if rule:
        return rule
    name = str(finding.get("name") or "finding")
    return "finding-" + hashlib.sha256(name.encode()).hexdigest()[:12]


def level_for(severity: str) -> str:
    return _LEVELS.get(str(severity).lower(), "note")


def _rule(finding: dict) -> dict:
    severity = str(finding.get("severity", "")).lower()
    rule: dict = {
        "id": _rule_id(finding),
        "name": _rule_id(finding),
        "shortDescription": {"text": str(finding.get("name") or _rule_id(finding))},
        "defaultConfiguration": {"level": level_for(severity)},
    }
    refs = [str(r) for r in finding.get("refs") or [] if str(r).startswith("http")]
    if refs:
        rule["helpUri"] = refs[0]
    if severity in _SECURITY_SEVERITY:
        rule["properties"] = {
            "security-severity": _SECURITY_SEVERITY[severity],
            "tags": ["security"],
        }
    return rule


def _result(finding: dict) -> dict:
    severity = str(finding.get("severity", "")).lower()
    message: dict = {"text": str(finding.get("name") or _rule_id(finding))}
    if finding.get("desc"):
        message["markdown"] = str(finding["desc"])
    result: dict = {
        "ruleId": _rule_id(finding),
        "level": level_for(severity),
        "message": message,
        "partialFingerprints": {FINGERPRINT_NAME: finding_fingerprint(finding)},
        "properties": {"severity": severity or "unclassified"},
    }
    path = _repo_relative(finding.get("_file") or "")
    if path:
        result["locations"] = [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": quote(path, safe="/:@+~%")}
                }
            }
        ]
    return result


def _run(tool: str, findings: list[dict]) -> dict:
    """One SARIF run: rules deduplicated by id, results sorted by fingerprint."""
    rules: dict[str, dict] = {}
    for finding in findings:
        rules.setdefault(_rule_id(finding), _rule(finding))
    ordered = sorted(findings, key=lambda f: (finding_fingerprint(f), _rule_id(f)))
    return {
        "tool": {"driver": {"name": tool, "rules": list(rules.values())}},
        "results": [_result(f) for f in ordered],
    }


def build_sarif(
    findings: list[dict],
    tools: set[str],
    excluded: set[str] | None = None,
) -> dict:
    """Builds the SARIF log.

    Args:
        findings: parsed findings (``parse_reports``).
        tools: tools whose reports were parsed; they get a run even with 0
            findings, so a clean scan is distinguishable from a missing one.
        excluded: tools to leave out (default: ``excluded_sarif_tools()``).
    """
    hidden = excluded_sarif_tools() if excluded is None else excluded
    by_tool: dict[str, list[dict]] = {t: [] for t in tools if t not in hidden}
    for finding in findings:
        for tool in _tools_of(finding):
            if tool not in hidden:
                by_tool.setdefault(tool, []).append(finding)
    runs = [_run(tool, by_tool[tool]) for tool in sorted(by_tool)]
    if not runs:
        runs = [_run(FALLBACK_TOOL, [])]
    return {"$schema": SARIF_SCHEMA_URL, "version": SARIF_VERSION, "runs": runs}


def export_sarif(
    reports_dir: Path, out: Path, excluded: set[str] | None = None
) -> dict:
    """Parses the reports below ``reports_dir`` and writes the SARIF file."""
    findings, _counts, complete_tools = parse_reports(reports_dir)
    sarif = build_sarif(findings, complete_tools, excluded)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")
    return sarif


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    parser = argparse.ArgumentParser(description="Export findings as SARIF 2.1.0")
    parser.add_argument("--reports", required=True, type=Path, help="reports directory")
    parser.add_argument("--out", required=True, type=Path, help="output SARIF file")
    args = parser.parse_args(argv)
    if not args.reports.is_dir():
        logger.error("Reports directory not found: %s", args.reports)
        return 2
    sarif = export_sarif(args.reports, args.out)
    count = sum(len(run["results"]) for run in sarif["runs"])
    logger.info(
        "Wrote %d results in %d runs to %s", count, len(sarif["runs"]), args.out
    )
    return 0


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    sys.exit(main())
