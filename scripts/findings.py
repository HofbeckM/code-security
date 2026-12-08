"""
Scanner report parsing and finding normalization.

Parses the reports of all scanners into one common finding format (the
ticket fields name/desc/severity/data/refs/external_id/cve plus internal
"_"-prefixed metadata such as _tool and _dedup_key), merges CVE findings of
the SCA scanners per incident and provides helpers to read the markers that
CodeAnalytics writes into tickets. Used by every ticket tracker.
"""

# One parser per scanner - deliberately kept in one module.
# pylint: disable=too-many-lines

import hashlib
import json
import re
from pathlib import Path
from urllib.parse import unquote

from scripts.finding_identity import (
    alias_list,
    gitleaks_key,
    legacy_key,
    number_duplicates,
    sca_key,
    sonar_key,
    text_key,
)
from utils.helpers import osv_severity, setup_logging

logger = setup_logging("findings")

DEDUP_KEY_PREFIX = "dedup_key:"

# Resolution marker: only findings closed this way are reopened when they
# return - manually closed ones are left untouched.
AUTO_CLOSE_MARKER = "auto-closed: no longer reported by the scan"

# Hint for manually closed findings that the scan still reports.
RECHECK_HINT = "Recheck: finding is still reported by the scan"

# Key of the Trivy report that lists the scanned images. Only a report that has
# it covers the image findings; without it (no image scan, e.g. the native
# executor) the tickets of image findings must not be closed.
IMAGE_SUMMARY_KEY = "CodeAnalyticsImages"

# Pseudo tool: "the image results of the Trivy report are complete". Tickets of
# image findings need it in addition to "trivy" (see _vuln_tools).
TRIVY_IMAGES_TOOL = "trivy_images"
IMAGE_TARGET_MARKER = "**Target:** image:"

# Maps existing Faraday vulns to a tool via the parsers' name prefix.
NAME_PREFIX_TO_TOOL = {
    "[Trivy]": "trivy",
    "[OSV]": "osv",
    "[DependencyCheck]": "dependency_check",
    "[Gitleaks]": "gitleaks",
    "[SonarQube]": "sonarqube",
    "[UnusedDeps]": "unused_deps",
    "[ZAP]": "zap",
}

# Faraday uses "med" instead of "medium".
FARADAY_SEVERITY = {
    "critical": "critical",
    "high": "high",
    "medium": "med",
    "low": "low",
}


def generate_dedup_key(tool: str, vuln_id: str, file_path: str, line: int = 0) -> str:
    """
    Generates a unique deduplication key for a finding.

    The key is a SHA256 hash of tool + VulnID + FilePath + Line. It is the
    SCA key and the legacy key of all other tools (see finding_identity).
    """
    return legacy_key(tool, vuln_id, file_path, line)


def _short_hash(value: str) -> str:
    """
    Short hash for external IDs.

    Used solely to identify findings, not for security - hence
    explicitly usedforsecurity=False.
    """
    return hashlib.md5(value.encode(), usedforsecurity=False).hexdigest()[:12]


# ==============================================================================
# CVE merging: Trivy, OSV and Dependency-Check report the same vulnerability
# in the same package independently (partly under CVE, GHSA or PYSEC IDs).
# Each incident (advisory + lockfile + package + version) yields a single
# ticket with all reporting tools as name prefix.
# ==============================================================================

CVE_TOOLS = ("trivy", "osv", "dependency_check")
_TOOL_PREFIX = {tool: prefix for prefix, tool in NAME_PREFIX_TO_TOOL.items()}
_TOOL_TITLE = {
    "trivy": "Trivy",
    "osv": "OSV Scanner",
    "dependency_check": "OWASP Dependency-Check",
}
# Faraday only accepts this format in the cve field (models.CVE.CVE_PATTERN).
_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_CVE_IN_TEXT_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_SEVERITY_RANK = {"critical": 0, "high": 1, "med": 2, "medium": 2, "low": 3}

# Resolution for individual tickets that were absorbed into a merged ticket
# ("... #<id>").
MERGED_MARKER = "Duplicate: merged into"


def _repo_relative(path: str) -> str:
    """'/scan/<Repo>/web/package-lock.json?axios' -> 'web/package-lock.json'."""
    return re.sub(r"^/?scan/[^/]+/", "", str(path)).split("?")[0]


def _norm_package(name: str) -> str:
    # PEP 503: normalise aiohttp / AioHTTP / zope_interface vs. zope.interface.
    return re.sub(r"[-_.]+", "-", str(name).strip().lower())


def _parse_purl(purl: str) -> tuple[str, str]:
    """'pkg:npm/%40babel%2Fcore@7.29.0' -> ('@babel/core', '7.29.0')."""
    match = re.match(r"^pkg:[^/]+/(.+?)@([^?#]+)", unquote(purl or ""))
    return (match.group(1), match.group(2)) if match else ("", "")


def _norm_advisory(advisory: str) -> str:
    """CVE/PYSEC upper case, GHSA in canonical notation (GHSA-xxxx-xxxx-xxxx)."""
    advisory = str(advisory).strip()
    if advisory.upper().startswith("GHSA-"):
        return "GHSA-" + advisory[5:].lower()
    return advisory.upper()


def _advisory_fields(
    advisories: list[str],
    location: str,
    package: str,
    version: str,
    fixed: str = "",
    title: str = "",
    details: str = "",
) -> dict:
    """Internal fields for merge_cve_findings (removed before the import)."""
    return {
        "_advisories": sorted({_norm_advisory(a) for a in advisories if a}),
        "_location_file": _repo_relative(location),
        "_package": package or "",
        "_version": version or "",
        "_fixed": fixed or "",
        "_title": title or "",
        "_details": details or "",
    }


# Folders that hold build output. A package that a build copies into several of
# them (one dependency manifest per output folder) is one incident, not one per
# copy.
BUILD_OUTPUT_DIRS = frozenset(
    {"bin", "obj", "publish", "out", "dist", "build", "target"}
)
BUILD_OUTPUT_LOCATION = "<build-output>"


def _canonical_file(path: str) -> str:
    """The path of a finding, or one shared name for all build output copies."""
    if BUILD_OUTPUT_DIRS.intersection(path.replace("\\", "/").split("/")[:-1]):
        return BUILD_OUTPUT_LOCATION
    return path


def _incident_location(finding: dict) -> str:
    return _incident_location_of(
        finding["_location_file"], finding["_package"], finding["_version"]
    )


def _incident_location_of(file_path: str, package: str, version: str) -> str:
    return "|".join((_canonical_file(file_path), _norm_package(package), version))


def _own_path_location(member: dict) -> str:
    """The incident location a copy had before build output copies were merged."""
    return "|".join(
        (
            member["_location_file"],
            _norm_package(member["_package"]),
            member["_version"],
        )
    )


def _merge_group(members: list[dict]) -> dict:
    members = sorted(members, key=lambda m: CVE_TOOLS.index(m["_tool"]))
    tools = list(dict.fromkeys(m["_tool"] for m in members))
    ids = {a for m in members for a in m["_advisories"]}
    cves = sorted(i for i in ids if _CVE_ID_RE.match(i))
    others = sorted(ids - set(cves), key=lambda i: (not i.startswith("GHSA-"), i))
    primary = (cves or others)[0]
    # The first of several build output copies (by path) names the incident.
    anchor = min(members, key=lambda m: m["_location_file"])
    location = _incident_location(anchor)
    key = sca_key("cve", primary, location)

    file_path, package, version = (
        anchor["_location_file"],
        anchor["_package"],
        anchor["_version"],
    )
    copies = sorted({m["_location_file"] for m in members} - {file_path})
    fixed = next((m["_fixed"] for m in members if m["_fixed"]), "")
    title = next(
        (m["_title"] for m in members if m["_title"] and m["_title"] not in ids),
        primary,
    )
    details = next((m["_details"] for m in members if m["_details"]), "")
    severity = min(
        (m["severity"] for m in members), key=lambda s: _SEVERITY_RANK.get(s, 9)
    )
    refs = list(dict.fromkeys(r for m in members for r in m.get("refs", [])))

    desc_parts = [
        f"**Tools:** {', '.join(_TOOL_TITLE[t] for t in tools)}",
        f"**CVE:** {', '.join(cves) if cves else '-'}",
        f"**Advisories:** {', '.join(others) if others else '-'}",
        f"**Target:** {file_path}",
        f"**Package:** {package} {version}".rstrip(),
    ]
    if copies:
        desc_parts.append(f"**Also in:** {len(copies)} more copies in build output")
    if fixed:
        desc_parts.append(f"**Fixed in:** {fixed}")
    if details:
        desc_parts.append(f"\n{details[:1500]}")

    member_keys = sorted({m["_dedup_key"] for m in members})
    # Aliases: previous individual tickets of the tools and incident keys under
    # a different lead ID (e.g. GHSA before the CVE was assigned).
    alias_keys = set(member_keys) | {
        sca_key("cve", advisory, location) for advisory in ids
    }
    # Tickets and accepted risks of the time before build output copies were
    # merged are keyed by the real path of each copy.
    alias_keys |= {
        sca_key("cve", advisory, _own_path_location(m))
        for m in members
        for advisory in ids
    }
    alias_keys.discard(key)

    tags = "".join(_TOOL_PREFIX[t] for t in tools)
    return {
        "name": f"{tags} {primary}: {package} {version} ({file_path}) - {title[:100]}",
        "desc": "\n".join(desc_parts),
        "severity": severity,
        "data": (
            f"Package: {package}\nInstalled: {version}\nFixed: {fixed}\n"
            f"Target: {file_path}"
        ),
        "refs": refs[:10],
        "external_id": primary,
        "cve": cves,
        "_dedup_key": key,
        "_tool": "+".join(tools),
        "_file": file_path,
        "_member_keys": member_keys,
        "_alias_keys": sorted(alias_keys),
    }


def merge_cve_findings(findings: list[dict]) -> list[dict]:
    """
    Merges Trivy/OSV/Dependency-Check findings per incident.

    Two findings belong together if they concern the same location (lockfile,
    package, version) and share at least one advisory ID (incl. aliases) -
    transitively, so that CVE <-> GHSA <-> PYSEC are linked cleanly.
    All other findings stay unchanged.
    """
    passthrough: list[dict] = []
    candidates: list[dict] = []
    for finding in findings:
        if finding.get("_tool") in CVE_TOOLS and finding.get("_advisories"):
            candidates.append(finding)
        else:
            passthrough.append(finding)

    parent = list(range(len(candidates)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    seen: dict[tuple[str, str], int] = {}
    for i, finding in enumerate(candidates):
        location = _incident_location(finding)
        for advisory in finding["_advisories"]:
            other = seen.setdefault((location, advisory), i)
            parent[find(i)] = find(other)

    groups: dict[int, list[dict]] = {}
    for i, finding in enumerate(candidates):
        groups.setdefault(find(i), []).append(finding)
    return passthrough + [_merge_group(members) for members in groups.values()]


def _ticket_incident_keys(vuln: dict) -> set[str]:
    """
    Incident keys of an existing merged ticket - one for each of its advisory
    IDs. This way it is recognised even if the lead ID changes (e.g. GHSA
    instead of CVE because a tool is missing from the run).
    """
    desc = str(vuln.get("desc") or vuln.get("description") or "")
    if "**Advisories:**" not in desc:
        return set()
    data = {
        key: value
        for key, _, value in (
            line.partition(": ")
            for line in str(vuln.get("data") or "").splitlines()
            if ": " in line
        )
    }
    location = _incident_location_of(
        data.get("Target", ""), data.get("Package", ""), data.get("Installed", "")
    )
    ids: set[str] = set()
    for label in ("CVE", "Advisories"):
        match = re.search(rf"^\*\*{label}:\*\* (.+)$", desc, re.MULTILINE)
        if match:
            ids |= {
                _norm_advisory(part)
                for part in match.group(1).split(",")
                if part.strip() not in ("", "-")
            }
    return {sca_key("cve", advisory, location) for advisory in ids}


# ==============================================================================
# Parser functions: each scanner -> list of Faraday vulnerability dicts
# ==============================================================================


def _trivy_code_findings(result: dict, severity_map: dict) -> list[dict]:
    """Normalize secrets/IaC findings without copying secret values or snippets."""
    target = _gitleaks_repo_relative(str(result.get("Target") or "unknown"))
    findings = []
    for category, key in (("secret", "Secrets"), ("misconfig", "Misconfigurations")):
        for item in result.get(key) or []:
            if category == "misconfig" and item.get("Status", "FAIL") != "FAIL":
                continue
            rule = f"{category}/{item.get('RuleID') or item.get('ID') or 'unknown'}"
            line = int(
                item.get("StartLine")
                or (item.get("CauseMetadata") or {}).get("StartLine")
                or 0
            )
            # Trivy's Match/Code fields can carry the actual credential. Neither
            # they nor a hash of the secret belong in tickets, SARIF or MCP.
            message = (
                "Secret detected; value omitted"
                if category == "secret"
                else str(
                    item.get("Message")
                    or item.get("Title")
                    or "Misconfiguration detected"
                )
            )
            dedup = text_key(
                "trivy",
                rule,
                target,
                f"line:{line}" if category == "secret" else message,
            )
            findings.append(
                {
                    "name": f"[Trivy] {rule} in {Path(target).name}:{line}",
                    "desc": f"**Tool:** Trivy\n**Rule:** {rule}\n**File:** {target}\n"
                    f"**Line:** {line}\n\n{message}",
                    "severity": severity_map.get(
                        str(item.get("Severity", "HIGH")).upper(), "info"
                    ),
                    "data": f"Rule: {rule}\nFile: {target}\nLine: {line}",
                    "refs": (
                        []
                        if category == "secret"
                        else list(item.get("References") or [])
                    ),
                    "external_id": rule,
                    "_rule": rule,
                    "_dedup_key": dedup,
                    "_tool": "trivy",
                    "_file": target,
                    "_line": line,
                }
            )
    return findings


def parse_trivy_findings(report_path: Path) -> list[dict]:
    """Parses a Trivy JSON report and returns Faraday vuln dicts."""
    with open(report_path, encoding="utf-8") as f:
        data = json.load(f)

    findings, code_findings = [], []
    results = data.get("Results", data.get("results", []))
    if isinstance(results, dict):
        results = results.get("Results", [])

    severity_map = {
        "CRITICAL": "critical",
        "HIGH": "high",
        "MEDIUM": "med",
        "LOW": "low",
        "UNKNOWN": "info",
    }

    for result in results:
        code_findings.extend(_trivy_code_findings(result, severity_map))
        target = result.get("Target", "unknown")
        for vuln in result.get("Vulnerabilities") or []:
            vuln_id = vuln.get("VulnerabilityID", "UNKNOWN")
            sev_raw = vuln.get("Severity", "UNKNOWN").upper()
            severity = severity_map.get(sev_raw, "info")
            pkg = vuln.get("PkgName", "")
            installed = vuln.get("InstalledVersion", "")
            fixed = vuln.get("FixedVersion", "")
            title = vuln.get("Title", vuln_id)

            dedup = sca_key("trivy", vuln_id, target)

            desc_parts = [
                "**Tool:** Trivy",
                f"**Target:** {target}",
                f"**Package:** {pkg} {installed}",
            ]
            if fixed:
                desc_parts.append(f"**Fixed in:** {fixed}")
            if vuln.get("Description"):
                desc_parts.append(f"\n{vuln['Description']}")

            refs = []
            if vuln.get("PrimaryURL"):
                refs.append(vuln["PrimaryURL"])

            findings.append(
                {
                    "name": f"[Trivy] {vuln_id}: {title[:120]}",
                    "desc": "\n".join(desc_parts),
                    "severity": severity,
                    "data": f"Package: {pkg}\nInstalled: {installed}\nFixed: {fixed}",
                    "refs": refs,
                    "external_id": vuln_id,
                    "_dedup_key": dedup,
                    "_tool": "trivy",
                    "_file": target,
                    **_advisory_fields(
                        [vuln_id, *(vuln.get("VendorIDs") or [])],
                        target,
                        pkg,
                        installed,
                        fixed=fixed,
                        title=title,
                        details=vuln.get("Description", ""),
                    ),
                }
            )
    return findings + _number_duplicate_findings(code_findings)


def parse_osv_findings(report_path: Path) -> list[dict]:
    """Parses an OSV Scanner JSON report."""
    with open(report_path, encoding="utf-8") as f:
        data = json.load(f)
    findings = []
    results = data.get("results", [])
    for result in results:
        source_path = result.get("source", {}).get("path", "unknown")
        for pkg_info in result.get("packages", []):
            pkg = pkg_info.get("package", {})
            pkg_name = pkg.get("name", "unknown")
            pkg_version = pkg.get("version", "")

            for vuln in pkg_info.get("vulnerabilities", []):
                vuln_id = vuln.get("id", "UNKNOWN")
                summary = vuln.get("summary", vuln_id)
                aliases = vuln.get("aliases", [])

                dedup = sca_key("osv", vuln_id, source_path)

                desc_parts = [
                    "**Tool:** OSV Scanner",
                    f"**Source:** {source_path}",
                    f"**Package:** {pkg_name} {pkg_version}",
                    f"**Aliases:** {', '.join(aliases) if aliases else 'none'}",
                ]
                if vuln.get("details"):
                    desc_parts.append(f"\n{vuln['details'][:500]}")

                refs = [
                    r.get("url", "") for r in vuln.get("references", []) if r.get("url")
                ]

                findings.append(
                    {
                        "name": f"[OSV] {vuln_id}: {summary[:120]}",
                        "desc": "\n".join(desc_parts),
                        "severity": FARADAY_SEVERITY[osv_severity(vuln)],
                        "data": f"Package: {pkg_name}\nVersion: {pkg_version}",
                        "refs": refs[:5],
                        "external_id": vuln_id,
                        "_dedup_key": dedup,
                        "_tool": "osv",
                        "_file": source_path,
                        **_advisory_fields(
                            [vuln_id, *aliases],
                            source_path,
                            pkg_name,
                            pkg_version,
                            title=summary,
                            details=vuln.get("details", ""),
                        ),
                    }
                )
    return findings


DEPENDENCY_CHECK_SEVERITY_MAP = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "med",
    "MODERATE": "med",
    "LOW": "low",
    "INFO": "info",
}


def _dependency_check_vuln_to_finding(
    vuln: dict, file_path: str, package_id: str, purl: str = "", location: str = ""
) -> dict:
    """Converts a single Dependency-Check vulnerability into a finding."""
    vuln_id = vuln.get("name", "UNKNOWN")
    source = vuln.get("source", "NVD")

    # cvssv3.baseSeverity is more accurate than the severity field (partly
    # supplied by other sources) - so evaluate it first.
    cvss3 = vuln.get("cvssv3") or {}
    sev_raw = (cvss3.get("baseSeverity") or vuln.get("severity") or "MEDIUM").upper()
    severity = DEPENDENCY_CHECK_SEVERITY_MAP.get(sev_raw, "med")

    score = cvss3.get("baseScore", (vuln.get("cvssv2") or {}).get("score", ""))
    cwes = vuln.get("cwes", [])

    desc_parts = [
        "**Tool:** OWASP Dependency-Check",
        f"**Source:** {source}",
        f"**File:** {file_path}",
        f"**Package:** {package_id}",
        f"**Severity:** {sev_raw}" + (f" (CVSS {score})" if score else ""),
    ]
    if cwes:
        desc_parts.append(f"**CWE:** {', '.join(cwes)}")
    if vuln.get("description"):
        desc_parts.append(f"\n{vuln['description'][:500]}")

    refs = [r.get("url", "") for r in vuln.get("references", []) if r.get("url")]

    # Dependency-Check reports npm/PyPI advisories under their GHSA ID; the CVE
    # only appears in the reference URLs. Only a unique CVE is taken as an
    # alias - several indicate "see also" references.
    ref_cves = {c.upper() for url in refs for c in _CVE_IN_TEXT_RE.findall(url)}
    aliases = list(ref_cves) if len(ref_cves) == 1 else []
    pkg_name, pkg_version = _parse_purl(purl)
    description = vuln.get("description") or ""

    return {
        "name": f"[DependencyCheck] {vuln_id} in {Path(file_path).name}",
        "desc": "\n".join(desc_parts),
        "severity": severity,
        "data": f"Package: {package_id}\nFile: {file_path}\nCVSS: {score}",
        "refs": refs[:5],
        "external_id": vuln_id,
        "_dedup_key": sca_key("dependency_check", vuln_id, file_path),
        "_tool": "dependency_check",
        "_file": file_path,
        **_advisory_fields(
            [vuln_id, *aliases],
            location or file_path,
            pkg_name or package_id,
            pkg_version,
            title=description.strip().split("\n")[0][:120],
            details=description,
        ),
    }


def parse_dependency_check_findings(report_path: Path) -> list[dict]:
    """Parses an OWASP Dependency-Check JSON report."""
    with open(report_path, encoding="utf-8") as f:
        data = json.load(f)

    findings = []
    for dependency in data.get("dependencies", []):
        vulns = dependency.get("vulnerabilities", [])
        if not vulns:
            continue

        # Paths in the container start with /scan/<project>/ - the report only
        # needs the repo-relative part.
        file_path = dependency.get("filePath", dependency.get("fileName", "unknown"))
        location = file_path
        file_path = file_path.removeprefix("/scan/")

        packages = [
            p.get("id", "") for p in dependency.get("packages", []) if p.get("id")
        ]
        package_id = packages[0] if packages else dependency.get("fileName", "unknown")
        purl = next((p for p in packages if p.startswith("pkg:")), "")

        findings.extend(
            _dependency_check_vuln_to_finding(
                vuln, file_path, package_id, purl, location
            )
            for vuln in vulns
        )
    return findings


_REDACTED = "<redacted>"


def redact_secret(item: dict) -> str:
    """
    Gitleaks match with the secret itself masked.

    Tickets end up in trackers, AI clients and possibly GitHub issues - the
    secret must never be part of them. Only the surrounding context (e.g.
    'password = <redacted>') stays visible for triage.
    """
    match = str(item.get("Match") or "")
    secret = str(item.get("Secret") or "")
    if secret and secret != "REDACTED":
        match = match.replace(secret, _REDACTED)
    elif not secret:
        match = _REDACTED
    match = match.replace("REDACTED", _REDACTED)
    return match[:80] + "..." if len(match) > 80 else match


def _number_duplicate_findings(findings: list[dict]) -> list[dict]:
    """Gives identical keys within one report distinct keys (see identity)."""
    keys = number_duplicates(
        [f["_dedup_key"] for f in findings], [f.pop("_line", 0) for f in findings]
    )
    for finding, key in zip(findings, keys):
        finding["_alias_keys"] = alias_list(key, *finding.get("_alias_keys", []))
        finding["_dedup_key"] = key
    return findings


def _entropy_of(item: dict) -> float | None:
    """Entropy reported by Gitleaks for the secret (None if missing)."""
    try:
        return float(item["Entropy"])
    except (KeyError, TypeError, ValueError):
        return None


_NATIVE_REPOS_DIR = Path(__file__).resolve().parent.parent / "repos"


def _gitleaks_repo_relative(path: str) -> str:
    """Repo-relative file of a Gitleaks finding.

    Gitleaks reports the scanned path as given: ``/scan/<project>/<file>`` in
    the scanner container, ``<repos dir>/<project>/<file>`` for the native
    executor. The identity of a finding must not depend on the executor or on
    the project folder, so only the part inside the repository is kept.
    """
    text = str(path)
    docker_style = re.match(r"^/?scan/[^/]+/(.+)$", text)
    if docker_style:
        return docker_style.group(1)
    native_style = re.match(rf"^{re.escape(str(_NATIVE_REPOS_DIR))}/[^/]+/(.+)$", text)
    return native_style.group(1) if native_style else text


def parse_gitleaks_findings(report_path: Path) -> list[dict]:
    """Parses a Gitleaks JSON report."""
    with open(report_path, encoding="utf-8") as f:
        data = json.load(f)

    if not isinstance(data, list):
        data = data.get("findings", data.get("results", []))

    findings = []
    for item in data:
        rule_id = item.get("RuleID", "secret")
        reported_path = item.get("File", "unknown")
        file_path = _gitleaks_repo_relative(reported_path)
        line = item.get("StartLine", 0)
        fingerprint = item.get("Fingerprint", "")

        # Severity: secrets are always high/critical
        severity = "high"
        if "password" in rule_id.lower() or "api-key" in rule_id.lower():
            severity = "critical"

        dedup = gitleaks_key(
            rule_id,
            file_path,
            _entropy_of(item),
            redact_secret(item),
        )
        legacy = legacy_key("gitleaks", fingerprint or rule_id, reported_path, line)
        # Keys of tickets created while the container path was part of the key
        path_alias = gitleaks_key(
            rule_id, reported_path, _entropy_of(item), redact_secret(item)
        )

        desc_parts = [
            "**Tool:** Gitleaks",
            f"**Rule:** {rule_id}",
            f"**Description:** {item.get('Description', 'Secret detected')}",
            f"**File:** {file_path}",
            f"**Line:** {line}",
            f"**Match:** `{redact_secret(item)}`",
            f"**Entropy:** {item.get('Entropy', 0):.2f}",
        ]

        findings.append(
            {
                "name": f"[Gitleaks] {rule_id} in {Path(file_path).name}:{line}",
                "desc": "\n".join(desc_parts),
                "severity": severity,
                "data": f"Rule: {rule_id}\nFile: {file_path}\nLine: {line}",
                "refs": ["https://cwe.mitre.org/data/definitions/798.html"],
                "external_id": fingerprint or f"gitleaks-{rule_id}-{line}",
                "_rule": rule_id,
                "_dedup_key": dedup,
                "_alias_keys": alias_list(dedup, legacy, path_alias),
                "_tool": "gitleaks",
                "_file": file_path,
                "_line": int(line or 0),
            }
        )
    return _number_duplicate_findings(findings)


def parse_sonarqube_findings(report_path: Path) -> list[dict]:
    """Parses a SonarQube JSON export (Generic Findings Format or raw issues)."""
    with open(report_path, encoding="utf-8") as f:
        data = json.load(f)

    severity_map = {
        "BLOCKER": "critical",
        "CRITICAL": "high",
        "MAJOR": "med",
        "MINOR": "low",
        "INFO": "info",
    }

    # Format: either {"findings": [...]} or {"issues": [...]}
    issues = data.get("findings", data.get("issues", []))

    findings = []
    for issue in issues:
        # Generic Findings Format
        if "vuln_id_from_tool" in issue:
            vuln_id = issue.get("vuln_id_from_tool", "")
            file_path = issue.get("file_path", "")
            line = issue.get("line", 0)
            sev = issue.get("severity", "Medium").lower()
            sev_map = {
                "critical": "critical",
                "high": "high",
                "medium": "med",
                "low": "low",
                "info": "info",
            }
            severity = sev_map.get(sev, "med")
            title = issue.get("title", vuln_id)
            description = issue.get("description", "")
            rule = issue.get("rule") or vuln_id
            message = title
        else:
            # Raw SonarQube issue format
            vuln_id = issue.get("key", issue.get("rule", ""))
            component = issue.get("component", "")
            file_path = component.split(":")[-1] if ":" in component else component
            line = issue.get("line", issue.get("textRange", {}).get("startLine", 0))
            raw_sev = issue.get("severity", "MAJOR")
            severity = severity_map.get(raw_sev, "med")
            title = issue.get("message", vuln_id)[:120]
            rule = issue.get("rule") or vuln_id
            message = issue.get("message", "")
            description = (
                f"**Rule:** {issue.get('rule', '')}\n"
                f"**Type:** {issue.get('type', '')}\n"
                f"**Message:** {issue.get('message', '')}\n"
                f"**Status:** {issue.get('status', '')}\n"
                f"**Effort:** {issue.get('effort', 'N/A')}"
            )

        dedup = sonar_key(rule, file_path, str(issue.get("hash") or ""), message)
        legacy = legacy_key("sonarqube", vuln_id, file_path, line)

        desc_full = (
            f"**Tool:** SonarQube\n**File:** {file_path}"
            f"\n**Line:** {line}\n\n{description}"
        )

        findings.append(
            {
                "name": f"[SonarQube] {title}",
                "desc": desc_full,
                "severity": severity,
                "data": f"Rule: {vuln_id}\nFile: {file_path}\nLine: {line}",
                "refs": [],
                "external_id": vuln_id,
                "_dedup_key": dedup,
                "_alias_keys": alias_list(dedup, legacy),
                "_tool": "sonarqube",
                "_file": file_path,
                "_line": int(line or 0),
            }
        )
    return _number_duplicate_findings(findings)


def _text_identity(rule: str, file_path: str, text: str, legacy_item: str) -> dict:
    """Identity fields (key + legacy alias) of a tool without stable IDs."""
    key = text_key("unused_deps", rule, file_path, text)
    legacy = legacy_key("unused_deps", rule, legacy_item)
    return {"_dedup_key": key, "_alias_keys": alias_list(key, legacy)}


def parse_depcheck_findings(data: dict) -> list[dict]:
    """Parses depcheck results (Node.js unused/missing dependencies)."""
    findings = []

    depcheck_data = data.get("depcheck", {})
    for project_dir, project_result in depcheck_data.get("projects", {}).items():
        for dep in project_result.get("dependencies", []) + project_result.get(
            "devDependencies", []
        ):
            item = f"{project_dir}: {dep}"
            identity = _text_identity("depcheck-unused", project_dir, dep, item)
            findings.append(
                {
                    "name": f"[UnusedDeps] Unused npm dependency: {dep}",
                    "desc": (
                        "**Tool:** depcheck\n"
                        "**Category:** Unused Dependency\n"
                        f"**Project:** {project_dir}\n"
                        f"**Package:** {dep}"
                    ),
                    "severity": "med",
                    "data": (
                        f"Category: unused_dep\nProject: {project_dir}\n"
                        f"Package: {dep}"
                    ),
                    "refs": [],
                    "external_id": f"depcheck-unused-{_short_hash(item)}",
                    "_rule": "depcheck-unused",
                    **identity,
                    "_tool": "unused_deps",
                    "_file": project_dir,
                }
            )

        for dep in project_result.get("missing", []):
            item = f"{project_dir}: {dep}"
            identity = _text_identity("depcheck-missing", project_dir, dep, item)
            findings.append(
                {
                    "name": f"[UnusedDeps] Missing npm dependency: {dep}",
                    "desc": (
                        "**Tool:** depcheck\n"
                        "**Category:** Missing Dependency\n"
                        f"**Project:** {project_dir}\n"
                        f"**Package:** {dep}"
                    ),
                    "severity": "high",
                    "data": (
                        f"Category: missing_dep\nProject: {project_dir}\n"
                        f"Package: {dep}"
                    ),
                    "refs": [],
                    "external_id": f"depcheck-missing-{_short_hash(item)}",
                    "_rule": "depcheck-missing",
                    **identity,
                    "_tool": "unused_deps",
                    "_file": project_dir,
                }
            )

    return findings


def parse_unused_deps_findings(report_path: Path) -> list[dict]:
    """Parses an unused-dependencies report (pip-check-reqs + vulture)."""
    with open(report_path, encoding="utf-8") as f:
        data = json.load(f)

    # scan.py writes the payload flat, whereas the standalone CLI wraps it via
    # save_report() in {"scanner", "timestamp", "data"}. Without unwrapping, the
    # parser silently returns 0 findings for CLI reports.
    if "pip_check_reqs" not in data and isinstance(data.get("data"), dict):
        data = data["data"]

    findings = []

    # Severity mapping per category
    category_severity = {
        "missing": "high",  # Missing dependencies are critical
        "unused": "med",  # Unused dependencies = medium priority
        "unused_imports": "low",
        "unused_variables": "info",
        "unused_functions": "low",
        "unused_classes": "low",
        "unused_code": "info",
    }

    # pip-check-reqs: missing / unused dependencies
    pip_data = data.get("pip_check_reqs", {})
    for item in pip_data.get("missing", []):
        # pip-check-reqs: "app/main.py:3 dist=requests module=requests"
        source_file = item.partition(":")[0] if ":" in item else ""
        identity = _text_identity("missing-dep", source_file, item, item)
        findings.append(
            {
                "name": f"[UnusedDeps] Missing dependency: {item[:100]}",
                "desc": (
                    "**Tool:** pip-check-reqs\n"
                    "**Category:** Missing Dependency\n"
                    f"**Detail:** {item}"
                ),
                "severity": category_severity["missing"],
                "data": f"Category: missing_dep\nDetail: {item}",
                "refs": [],
                "external_id": f"unused-deps-missing-{_short_hash(item)}",
                "_rule": "unused-deps-missing",
                **identity,
                "_tool": "unused_deps",
                "_file": item,
            }
        )

    for item in pip_data.get("unused", []):
        identity = _text_identity("unused-dep", "", item, item)
        findings.append(
            {
                "name": f"[UnusedDeps] Unused dependency: {item[:100]}",
                "desc": (
                    "**Tool:** pip-check-reqs\n"
                    "**Category:** Unused Dependency\n"
                    f"**Detail:** {item}"
                ),
                "severity": category_severity["unused"],
                "data": f"Category: unused_dep\nDetail: {item}",
                "refs": [],
                "external_id": f"unused-deps-unused-{_short_hash(item)}",
                "_rule": "unused-deps-unused",
                **identity,
                "_tool": "unused_deps",
                "_file": item,
            }
        )

    # vulture: unused code / imports / variables / functions / classes
    vulture_data = data.get("vulture", {})
    vulture_categories = [
        "unused_imports",
        "unused_variables",
        "unused_functions",
        "unused_classes",
        "unused_code",
    ]

    for category in vulture_categories:
        severity = category_severity.get(category, "info")
        for item in vulture_data.get(category, []):
            # vulture output: "path/file.py:42: unused import 'foo' (90% confidence)"
            # Extract file and line if possible
            file_path = item
            line = 0
            if ":" in item:
                parts = item.split(":", 2)
                if len(parts) >= 2 and parts[1].strip().isdigit():
                    file_path = parts[0]
                    line = int(parts[1].strip())

            identity = _text_identity(f"vulture-{category}", file_path, item, item)
            label = category.replace("_", " ").title()
            findings.append(
                {
                    "name": f"[UnusedDeps] {label}: {item[:100]}",
                    "desc": (
                        "**Tool:** vulture\n"
                        f"**Category:** {label}\n"
                        f"**File:** {file_path}\n"
                        f"**Line:** {line}\n"
                        f"**Detail:** {item}"
                    ),
                    "severity": severity,
                    "data": f"Category: {category}\nFile: {file_path}\nLine: {line}",
                    "refs": [],
                    "external_id": f"vulture-{category}-{_short_hash(item)}",
                    "_rule": f"vulture-{category}",
                    **identity,
                    "_tool": "unused_deps",
                    "_file": file_path,
                    "_line": line,
                }
            )

    # depcheck: unused/missing npm dependencies (Node.js)
    findings.extend(parse_depcheck_findings(data))

    return _number_duplicate_findings(findings)


# ==============================================================================
# Import logic with deduplication
# ==============================================================================


def _vuln_dedup_key(vuln: dict) -> str:
    """Reads the dedup_key of an existing Faraday vuln (empty: none)."""
    # dedup_key is stored as a tag in the description
    desc = vuln.get("desc", vuln.get("description", ""))
    for field_val in [desc, vuln.get("data", "")]:
        text = str(field_val)
        if DEDUP_KEY_PREFIX not in text:
            continue
        key_start = text.find(DEDUP_KEY_PREFIX) + len(DEDUP_KEY_PREFIX)
        key_val = text[key_start : key_start + 64].strip()
        if key_val:
            return key_val
    return ""


def _extract_dedup_keys(existing_vulns: list[dict]) -> set[str]:
    """Reads the dedup_keys from existing Faraday vulns."""
    return {key for v in existing_vulns if (key := _vuln_dedup_key(v))}


def _vuln_tool(vuln: dict) -> str:
    """Maps an existing Faraday vuln to a tool via its name prefix."""
    name = str(vuln.get("name", ""))
    for prefix, tool in NAME_PREFIX_TO_TOOL.items():
        if name.startswith(prefix):
            return tool
    return ""


def _vuln_tools(vuln: dict) -> set[str]:
    """
    All tools from the name prefixes ('[Trivy][OSV] ...' -> trivy, osv).

    A ticket of a Trivy image finding (its description names an ``image:``
    target) also needs the pseudo tool ``trivy_images``.
    """
    match = re.match(r"^((?:\[[A-Za-z]+\])+)", str(vuln.get("name", "")))
    if not match:
        return set()
    prefixes = re.findall(r"\[[A-Za-z]+\]", match.group(1))
    tools = {NAME_PREFIX_TO_TOOL[p] for p in prefixes if p in NAME_PREFIX_TO_TOOL}
    desc = str(vuln.get("desc") or vuln.get("description") or "")
    if "trivy" in tools and IMAGE_TARGET_MARKER in desc:
        tools.add(TRIVY_IMAGES_TOOL)
    return tools


def _tools_complete(vuln: dict, complete_tools: set[str]) -> bool:
    """Only tickets whose reporting tools were all parsed completely."""
    tools = _vuln_tools(vuln)
    return bool(tools) and tools <= complete_tools


def _tool_label(tools: set[str]) -> str:
    """Stable label for statistics, e.g. 'trivy+osv'."""
    return "+".join(t for t in NAME_PREFIX_TO_TOOL.values() if t in tools) or "unknown"


def find_latest_report(
    scanner_dir: Path, exclude_patterns: list[str] | None = None
) -> Path | None:
    """Finds the latest JSON report in a scanner directory."""
    exclude = exclude_patterns or ["converted", ".imported"]
    json_files = [
        f
        for f in scanner_dir.glob("*.json")
        if not any(pat in f.name for pat in exclude)
    ]
    if not json_files:
        return None
    return max(json_files, key=lambda f: f.stat().st_mtime)


_ZAP_SEVERITY = {"3": "high", "2": "med", "1": "low", "0": "info"}
_ZAP_MAX_URLS = 20


def _zap_alert_key(target: str, alert: dict) -> tuple[str, str]:
    return target, str(alert.get("pluginId") or alert.get("alertRef") or "")


def _zap_finding(target: str, alerts: list[dict]) -> dict:
    """One finding per ZAP rule and deployment, listing the affected URLs."""
    first = alerts[0]
    plugin = str(first.get("pluginId") or first.get("alertRef") or "zap")
    name = first.get("alert") or first.get("name") or f"ZAP rule {plugin}"
    severity = _ZAP_SEVERITY.get(str(first.get("riskcode", "")), "")
    if not severity:
        severity = {"high": "high", "medium": "med", "low": "low"}.get(
            str(first.get("risk", "")).lower(), "info"
        )
    urls = sorted({str(a.get("url") or "") for a in alerts if a.get("url")})
    url_lines = [f"- {u}" for u in urls[:_ZAP_MAX_URLS]]
    if len(urls) > _ZAP_MAX_URLS:
        url_lines.append(f"- ... and {len(urls) - _ZAP_MAX_URLS} more")
    cwe = str(first.get("cweid") or "")
    desc_parts = [
        "**Tool:** OWASP ZAP",
        f"**Target:** {target}",
        f"**Rule:** {plugin}",
        f"**Confidence:** {first.get('confidence', '-')}",
        f"**CWE:** {cwe if cwe not in ('', '-1', '0') else '-'}",
        f"**Description:** {str(first.get('description') or '').strip()[:2000]}",
        f"**Solution:** {str(first.get('solution') or '').strip()[:1000]}",
        "**Affected URLs:**",
        *url_lines,
    ]
    refs = [r.strip() for r in str(first.get("reference") or "").split() if r.strip()]
    zap_key = text_key("zap", plugin, target, str(name))
    return {
        "name": f"[ZAP] {name} ({target})",
        "desc": "\n".join(desc_parts),
        "severity": severity,
        "data": f"Rule: {plugin}\nTarget: {target}",
        "refs": refs[:10],
        "external_id": f"ZAP-{plugin}",
        "_dedup_key": zap_key,
        "_alias_keys": alias_list(zap_key, legacy_key("zap", plugin, target)),
        "_tool": "zap",
        "_file": target,
    }


def parse_zap_findings(report_path: Path) -> list[dict]:
    """
    Parses a ZAP report written by scan.py ({"targets": [{"target", "alerts"}]}
    or the single-target format of scanners/zap/scripts/zap_scan.py).
    """
    with open(report_path, encoding="utf-8") as f:
        data = json.load(f)
    targets = data.get("targets") if isinstance(data, dict) else None
    if targets is None:
        targets = [data]
    grouped: dict[tuple[str, str], list[dict]] = {}
    for entry in targets:
        target = str(entry.get("target") or "unknown")
        for alert in entry.get("alerts") or []:
            grouped.setdefault(_zap_alert_key(target, alert), []).append(alert)
    return [_zap_finding(target, alerts) for (target, _), alerts in grouped.items()]


# Report parser per scanner (directory name under reports/<repo>/)
PARSERS = {
    "trivy": parse_trivy_findings,
    "osv": parse_osv_findings,
    "dependency_check": parse_dependency_check_findings,
    "gitleaks": parse_gitleaks_findings,
    "sonarqube": parse_sonarqube_findings,
    "unused_deps": parse_unused_deps_findings,
    "zap": parse_zap_findings,
}


def _covers_images(trivy_report: Path) -> bool:
    """True if the Trivy report includes the result of an image scan."""
    try:
        data = json.loads(trivy_report.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(data, dict) and IMAGE_SUMMARY_KEY in data


def _parse_reports(reports_path: Path) -> tuple[list[dict], dict[str, int], set[str]]:
    """Parses the latest reports of all scanners.

    Returns:
        Findings, count per tool and the tools parsed without errors.
    """
    all_findings: list[dict] = []
    tool_counts: dict[str, int] = {}
    complete_tools: set[str] = set()

    # Scanner-to-parser mapping
    for scanner_name, parser_fn in PARSERS.items():
        scanner_dir = reports_path / scanner_name
        if not scanner_dir.exists():
            continue

        report = find_latest_report(scanner_dir)
        if not report:
            logger.warning("No report found for: %s", scanner_name)
            continue

        logger.info("Parsing %s: %s", scanner_name, report.name)
        try:
            findings = parser_fn(report)
            tool_counts[scanner_name] = len(findings)
            all_findings.extend(findings)
            complete_tools.add(scanner_name)
            if scanner_name == "trivy" and _covers_images(report):
                complete_tools.add(TRIVY_IMAGES_TOOL)
            logger.info("  -> %d findings from %s", len(findings), scanner_name)
        # A broken report must not block the other scanners
        # pylint: disable-next=broad-exception-caught
        except Exception:
            logger.exception("Parse error for %s", scanner_name)
            tool_counts[scanner_name] = 0

    merged = merge_cve_findings(all_findings)
    if len(merged) != len(all_findings):
        logger.info(
            "CVE merging: %d findings -> %d tickets",
            len(all_findings),
            len(merged),
        )
    return merged, tool_counts, complete_tools


parse_reports = _parse_reports
