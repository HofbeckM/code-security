"""
Finding identity: one stable key per finding, independent of line numbers.

The key is what trackers and the quality gate use to recognize a finding
across scans. It is built per tool family:

* SCA (trivy, osv, dependency_check, merged CVE incidents): the historical
  key ``tool|vuln_id|location|0`` - unchanged, so existing tickets match.
* SonarQube: rule + file + Sonar's line hash. Without a hash (older exports):
  rule + file + normalized message.
* Gitleaks: rule + file + the report's secret-derived but non-reversible
  features, never the secret or a hash of it (reports are redacted, and a
  plain hash of a weak secret could be guessed offline): the entropy of the
  secret and the redacted match context (e.g. ``api_key = <redacted>``).
  Two secrets of the same rule in the same file are told apart by these
  features, not by their position, so removing one does not hand its ticket
  to the other. Limit: two secrets with identical rule, file, entropy and
  context (e.g. equal-length keys whose characters are all distinct, which
  share one entropy value) are only separated by their order (see
  `number_duplicates`); removing the earlier one then moves its key to the
  remaining one. A rotated secret
  changes the entropy and therefore counts as a new finding.
* Everything else (unused dependencies, vulture, ZAP): rule + file +
  normalized text.

Line-dependent keys of earlier versions are returned by `legacy_key` and
stored by the parsers as alias keys, so the tracker sync finds existing
tickets and rewrites them to the new key (migration without duplicates).
Known limit: a finding whose line moved between the last scan with the old
version and the first scan with this one is created once more and the old
ticket is closed automatically.
"""

import hashlib
import re

# Version tag: keeps the new keys apart from the legacy formula.
_VERSION = "identity-v2"

_CONFIDENCE_RE = re.compile(r"\(\d+% confidence\)")
_LINE_REF_RE = re.compile(r"\bline \d+\b")
# "path:12: text" (vulture, ZAP) and "path:12 text" (pip-missing-reqs)
_LOCATION_PREFIX_RE = re.compile(r"^[^:\s][^:]*:\d+(?::\d+)?(?::\s*|\s+)")
_SPACE_RE = re.compile(r"\s+")


def _sha256(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def legacy_key(tool: str, vuln_id: str, file_path: str, line: int = 0) -> str:
    """Key formula used before this module: tool, ID, file and line."""
    return _sha256(f"{tool}|{vuln_id}|{file_path}|{line}")


def sca_key(tool: str, vuln_id: str, location: str) -> str:
    """SCA key (trivy/osv/dependency_check/CVE incident) - unchanged."""
    return legacy_key(tool, vuln_id, location)


def normalize_text(text: str) -> str:
    """Case-folded text without location prefix, line references, confidence."""
    text = _LOCATION_PREFIX_RE.sub("", str(text or "").strip())
    text = _CONFIDENCE_RE.sub("", text)
    text = _LINE_REF_RE.sub("", text)
    return _SPACE_RE.sub(" ", text).strip().casefold()


def _build(tool: str, rule: str, file_path: str, discriminator: str) -> str:
    return _sha256(f"{_VERSION}|{tool}|{rule}|{file_path}|{discriminator}")


def text_key(tool: str, rule: str, file_path: str, text: str = "") -> str:
    """Generic key: rule + file + normalized text."""
    return _build(tool, rule, file_path, f"text:{normalize_text(text)}")


def sonar_key(rule: str, file_path: str, line_hash: str = "", message: str = "") -> str:
    """Sonar key: rule + file + line hash; without hash the normalized message."""
    if line_hash:
        return _build("sonarqube", rule, file_path, f"hash:{line_hash}")
    return _build("sonarqube", rule, file_path, f"text:{normalize_text(message)}")


def gitleaks_key(
    rule: str, file_path: str, entropy: float | None = None, context: str = ""
) -> str:
    """
    Gitleaks key: rule + file + entropy of the secret + redacted match context.

    `context` must not contain the secret; the secret itself never enters
    the key.
    """
    shown = "" if entropy is None else f"{float(entropy):.4f}"
    return _build(
        "gitleaks",
        rule,
        file_path,
        f"entropy:{shown}|context:{normalize_text(context)}",
    )


def number_duplicates(keys: list[str], lines: list[int]) -> list[str]:
    """
    Separates findings with an identical key within one report.

    The n-th identical key (ordered by line, then report order) becomes a new
    key derived from the first. The first one keeps its key, so the common
    case is unaffected and the numbering survives shifted lines as long as
    the order of the duplicates stays the same. This is the last resort for
    findings that are indistinguishable by their own features.
    """
    order = sorted(range(len(keys)), key=lambda i: (keys[i], lines[i], i))
    result = list(keys)
    previous, count = None, 0
    for index in order:
        count = count + 1 if keys[index] == previous else 0
        previous = keys[index]
        if count:
            result[index] = _sha256(f"{keys[index]}|#{count}")
    return result


def alias_list(key: str, *legacy: str) -> list[str]:
    """Alias keys (old keys) of a finding, without the current key."""
    return sorted({k for k in legacy if k and k != key})
