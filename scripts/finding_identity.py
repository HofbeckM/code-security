"""
Finding identity: one stable key per finding, independent of line numbers.

The key is what trackers and the quality gate use to recognize a finding
across scans. It is built per tool family:

* SCA (trivy, osv, dependency_check, merged CVE incidents): the historical
  key ``tool|vuln_id|location|0`` - unchanged, so existing tickets match.
* SonarQube: rule + file + Sonar's line hash. Without a hash (older exports):
  rule + file + normalized message.
* Gitleaks: rule + file + SHA-256 of the secret. The secret itself is never
  stored, logged or returned. If the report only contains a redacted secret,
  the key falls back to rule + file + the normalized match context (which must
  already be redacted by the caller).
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


def secret_hash(secret: str) -> str:
    """SHA-256 of a secret; empty for empty or redacted secrets."""
    if not secret or secret == "REDACTED":
        return ""
    return _sha256(secret)


def gitleaks_key(rule: str, file_path: str, secret: str = "", context: str = "") -> str:
    """
    Gitleaks key: rule + file + hash of the secret.

    Without a usable secret (redacted report) `context` is used instead; it
    must not contain the secret.
    """
    digest = secret_hash(secret)
    if digest:
        return _build("gitleaks", rule, file_path, f"secret:{digest}")
    return _build("gitleaks", rule, file_path, f"context:{normalize_text(context)}")


def number_duplicates(keys: list[str], lines: list[int]) -> list[str]:
    """
    Separates findings with an identical key within one report.

    The n-th identical key (ordered by line, then report order) becomes a new
    key derived from the first. The first one keeps its key, so the common
    case is unaffected and the numbering survives shifted lines as long as
    the order of the duplicates stays the same.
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
