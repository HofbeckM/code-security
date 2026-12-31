"""Generate the dependency update tool configuration from one control file.

``config/dependency-updates.yaml`` chooses the tool (``renovate``,
``dependabot``, ``both`` or ``none``). This script writes ``renovate.json``
and/or ``.github/dependabot.yml`` from it and removes the file of a tool that
is not chosen::

    python -m scripts.dependency_updates            # generate (make deps-config)
    python -m scripts.dependency_updates --check    # exit 1 when out of sync

With ``both`` every area has exactly one owner, so no dependency receives two
pull requests. With ``dependabot`` the areas Dependabot cannot update are
reported. Every ``ARG *_VERSION`` of the agent Dockerfile must be covered by
exactly one regex manager and keep a checksum argument (checked on every run).
``agent/versions.lock`` records each verified version with its checksum; a
version in the Dockerfile that is not recorded with its checksum (what a
Renovate pull request leaves behind) fails the check::

    python -m scripts.dependency_updates --update-lock   # record the current pairs
"""

import argparse
import json
import logging
import re
import sys
from pathlib import Path

import yaml

logger = logging.getLogger(__name__)

CONFIG_PATH = Path("config/dependency-updates.yaml")
RENOVATE_PATH = Path("renovate.json")
DEPENDABOT_PATH = Path(".github/dependabot.yml")
TOOLS = ("renovate", "dependabot", "both", "none")
SCHEDULES = ("daily", "weekly", "monthly")
UPDATE_TYPES = ("major", "minor", "patch")
HEADER = "generated - edit config/dependency-updates.yaml, then run `make deps-config`"
RENOVATE_SCHEMA = "https://docs.renovatebot.com/renovate-schema.json"
RENOVATE_MANAGERS = {
    "pep621": "pep621",
    "pip_requirements": "pip_requirements",
    "npm": "npm",
    "dockerfile": "dockerfile",
    "github-actions": "github-actions",
    "docker-compose": "docker-compose",
    "regex": "custom.regex",
}
CHECKSUM_NOTE = (
    "The checksum next to this version is NOT updated. Replace it with the "
    "vendor's value, then run `python -m scripts.dependency_updates "
    "--update-lock`; the lint job fails until then and the image build fails "
    "on a mismatch."
)
ARG_RE = re.compile(r"^ARG\s+([A-Z0-9_]+)(?:=|\s|$)", re.MULTILINE)
ARG_VALUE_RE = re.compile(r"^ARG\s+([A-Z0-9_]+)=(\S+)$", re.MULTILINE)
LOCK_PATH = Path("agent/versions.lock")
LOCK_HEADER = (
    "# Verified tool versions of agent/Dockerfile: <ARG> <version> <checksum>.\n"
    "# Append a line when a version and its vendor checksum change together; never\n"
    "# edit or remove one (`python -m scripts.dependency_updates --update-lock`).\n"
    "# The check fails for a Dockerfile version that is not listed with its checksum,\n"
    "# and for one checksum listed under two versions of the same tool.\n"
)
CHECKSUM_RE = re.compile(r"^([0-9a-f]{64}|[0-9a-f]{128})$")


class ConfigError(ValueError):
    """The control file or the agent Dockerfile is inconsistent."""


def load_config(path: Path) -> dict:
    """Read and validate the control file."""
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: top level must be a mapping")
    data.setdefault("tool", "both")
    data.setdefault("schedule", "weekly")
    data.setdefault("open_pull_requests_limit", 5)
    data.setdefault("groups", [])
    data.setdefault("areas", [])
    _validate(data)
    return data


def _validate(data: dict) -> None:
    """Raise ConfigError for values the generator cannot translate."""
    if data["tool"] not in TOOLS:
        raise ConfigError(f"tool must be one of {', '.join(TOOLS)}")
    if data["schedule"] not in SCHEDULES:
        raise ConfigError(f"schedule must be one of {', '.join(SCHEDULES)}")
    limit = data["open_pull_requests_limit"]
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
        raise ConfigError("open_pull_requests_limit must be a positive integer")
    ids = [area.get("id") for area in data["areas"]]
    if len(set(ids)) != len(ids) or not all(ids):
        raise ConfigError("areas need unique ids")
    for area in data["areas"]:
        _validate_area(area)
    for group in data["groups"]:
        if group.get("area") not in ids or not group.get("name"):
            raise ConfigError(f"group {group!r} needs a name and a known area")
        types = group.get("update_types") or []
        if not types or any(t not in UPDATE_TYPES for t in types):
            raise ConfigError(f"group {group['name']}: update_types out of range")


def _validate_area(area: dict) -> None:
    """Validate one entry of ``areas``."""
    area_id = area["id"]
    if area.get("owner") not in ("dependabot", "renovate"):
        raise ConfigError(f"area {area_id}: owner must be dependabot or renovate")
    if area["owner"] == "dependabot" and "dependabot" not in area:
        raise ConfigError(f"area {area_id}: Dependabot cannot own this area")
    if area.get("renovate", {}).get("manager") not in RENOVATE_MANAGERS:
        raise ConfigError(f"area {area_id}: unknown renovate manager")
    for pin in area["renovate"].get("pins", []):
        pattern = pin.get("pattern", "")
        if not pin.get("file") or "(?<depName>" not in pattern:
            raise ConfigError(f"area {area_id}: a pin needs a file and a depName group")
        if "(?<currentDigest>" not in pattern:
            raise ConfigError(f"area {area_id}: a pin needs a currentDigest group")


def active_areas(config: dict) -> tuple[list[dict], list[dict], list[dict]]:
    """Split the areas into (Renovate-owned, Dependabot-owned, unmanaged)."""
    tool = config["tool"]
    renovate, dependabot, unmanaged = [], [], []
    for area in config["areas"]:
        if tool in ("renovate", "none"):
            owner = "renovate" if tool == "renovate" else None
        elif tool == "dependabot":
            owner = "dependabot" if "dependabot" in area else None
        else:
            owner = area["owner"]
        if owner == "renovate":
            renovate.append(area)
        elif owner == "dependabot":
            dependabot.append(area)
        elif tool == "dependabot":
            unmanaged.append(area)
    return renovate, dependabot, unmanaged


def glob_pattern(glob: str) -> str:
    """Turn a path glob (``*`` = within one segment) into a Renovate regex string."""
    pieces = [re.sub(r"([.+?^${}()|\[\]\\])", r"\\\1", p) for p in glob.split("*")]
    return "/^" + "[^/]*".join(pieces) + "$/"


def _area_files(area: dict) -> list[str]:
    """Return the repository path globs an area covers for Renovate."""
    conf = area["renovate"]
    if "files" in conf:
        return list(conf["files"])
    if "file" in conf:
        return [conf["file"]]
    return [f"{d}/Dockerfile" for d in conf.get("directories", [])]


def pin_managers(area: dict) -> list[dict]:
    """Build one Renovate regex manager per embedded image pin of an area.

    A pin is an image reference (name, tag, digest) in a file no built-in
    manager reads, for example a Python constant or a shell default.
    """
    return [
        {
            "customType": "regex",
            "description": [f"image pin in {pin['file']}"],
            "managerFilePatterns": [glob_pattern(pin["file"])],
            "matchStrings": [pin["pattern"]],
            "datasourceTemplate": "docker",
        }
        for pin in area["renovate"].get("pins", [])
    ]


def regex_managers(area: dict) -> list[dict]:
    """Build the Renovate regex managers of an area (tool versions, pins)."""
    managers = pin_managers(area)
    for tool in area["renovate"].get("tools", []):
        match = f"ARG {tool['arg']}=(?<currentValue>\\S+)"
        manager = {
            "customType": "regex",
            "description": [f"{tool['arg']} in {area['renovate']['file']}"],
            "managerFilePatterns": [glob_pattern(area["renovate"]["file"])],
            "datasourceTemplate": tool["datasource"],
            "depNameTemplate": tool["package"],
            "depTypeTemplate": "agent-tool",
        }
        if "release_arg" in tool:
            match += f"\\nARG {tool['release_arg']}=\\S+"
            manager["autoReplaceStringTemplate"] = (
                f"ARG {tool['arg']}={{{{{{replace '[+]' '_' newValue}}}}}}\n"
                f"ARG {tool['release_arg']}=jdk-"
                f"{{{{{{replace '[+]' '%2B' newValue}}}}}}"
            )
        manager["matchStrings"] = [match]
        for key, name in (
            ("extract_version", "extractVersionTemplate"),
            ("versioning", "versioningTemplate"),
        ):
            if key in tool:
                manager[name] = tool[key]
        managers.append(manager)
    return managers


def _renovate_rules(config: dict, owned: list[dict]) -> list[dict]:
    """Build the packageRules (checksum note, version limits, groups)."""
    rules = []
    if any(area["renovate"].get("tools") for area in owned):
        rules.append(
            {
                "matchManagers": ["custom.regex"],
                "automerge": False,
                "labels": ["checksum-update-required"],
                "prBodyNotes": [CHECKSUM_NOTE],
            }
        )
    for area in owned:
        for tool in area["renovate"].get("tools", []):
            if "allowed_versions" in tool:
                rules.append(
                    {
                        "matchManagers": ["custom.regex"],
                        "matchDepNames": [tool["package"]],
                        "allowedVersions": tool["allowed_versions"],
                    }
                )
    by_id = {area["id"]: area for area in owned}
    for group in config["groups"]:
        area = by_id.get(group["area"])
        if area:
            manager = RENOVATE_MANAGERS[area["renovate"]["manager"]]
            rules.append(
                {
                    "matchManagers": [manager],
                    "matchUpdateTypes": list(group["update_types"]),
                    "groupName": group["name"],
                }
            )
    return rules


def _cede_rules(owned: list[dict], ceded: list[dict]) -> list[dict]:
    """Disable, for a manager Renovate shares, the files Dependabot owns."""
    enabled = {a["renovate"]["manager"] for a in owned}
    rules = []
    for area in ceded:
        manager = area["renovate"]["manager"]
        if manager in enabled:
            rules.append(
                {
                    "description": [f"{area['id']} is updated by Dependabot"],
                    "matchManagers": [RENOVATE_MANAGERS[manager]],
                    "matchFileNames": _area_files(area),
                    "enabled": False,
                }
            )
    return rules


def _manager_file_patterns(owned: list[dict]) -> dict:
    """Extra file patterns of built-in managers (added to their defaults)."""
    patterns: dict[str, list[str]] = {}
    for area in owned:
        conf = area["renovate"]
        if "extra_files" in conf:
            patterns.setdefault(RENOVATE_MANAGERS[conf["manager"]], []).extend(
                glob_pattern(glob) for glob in conf["extra_files"]
            )
    return {
        manager: {"managerFilePatterns": sorted(set(globs))}
        for manager, globs in sorted(patterns.items())
    }


def render_renovate(config: dict, owned: list[dict], ceded: list[dict]) -> str:
    """Return the text of ``renovate.json`` for the Renovate-owned areas."""
    result: dict = {
        "$schema": RENOVATE_SCHEMA,
        "description": [HEADER],
        "extends": ["config:recommended", f"schedule:{config['schedule']}"],
        "prConcurrentLimit": config["open_pull_requests_limit"],
        # The default also ignores tests/, which would hide the end-to-end
        # Compose file; managerFilePatterns cannot narrow a built-in manager.
        "ignorePaths": ["**/node_modules/**", "**/bower_components/**"],
        "enabledManagers": sorted(
            {RENOVATE_MANAGERS[a["renovate"]["manager"]] for a in owned}
        ),
    }
    patterns = _manager_file_patterns(owned)
    result.update(patterns)
    managers = [m for area in owned for m in regex_managers(area)]
    if managers:
        result["customManagers"] = managers
    rules = _renovate_rules(config, owned) + _cede_rules(owned, ceded)
    if rules:
        result["packageRules"] = rules
    return json.dumps(result, indent=2, ensure_ascii=True) + "\n"


def render_dependabot(config: dict, owned: list[dict]) -> str:
    """Return the text of ``.github/dependabot.yml`` for the owned areas."""
    lines = [f"# {HEADER}", "version: 2", "updates:"]
    for area in owned:
        conf = area["dependabot"]
        dirs = conf["directories"]
        lines.append(f"  - package-ecosystem: {conf['ecosystem']}")
        if len(dirs) == 1 and "*" not in dirs[0]:
            lines.append(f"    directory: {dirs[0]}")
        else:
            lines.append("    directories:")
            lines.extend(f"      - {d}" for d in dirs)
        lines.append("    schedule:")
        lines.append(f"      interval: {config['schedule']}")
        lines.append(
            f"    open-pull-requests-limit: {config['open_pull_requests_limit']}"
        )
        groups = [g for g in config["groups"] if g["area"] == area["id"]]
        if groups:
            lines.append("    groups:")
            for group in groups:
                lines.append(f"      {group['name']}:")
                lines.append("        update-types:")
                lines.extend(f"          - {t}" for t in group["update_types"])
    return "\n".join(lines) + "\n"


def expected_files(config: dict) -> dict[Path, str | None]:
    """Map each generated path to its content, or None when it must not exist."""
    renovate, dependabot, _ = active_areas(config)
    use_renovate = config["tool"] in ("renovate", "both")
    use_dependabot = config["tool"] in ("dependabot", "both")
    return {
        RENOVATE_PATH: (
            render_renovate(config, renovate, dependabot) if use_renovate else None
        ),
        DEPENDABOT_PATH: (
            render_dependabot(config, dependabot) if use_dependabot else None
        ),
    }


def unmanaged_report(config: dict) -> list[str]:
    """Describe the areas that no tool updates (``dependabot`` mode only)."""
    lines = []
    for area in active_areas(config)[2]:
        detail = ", ".join(t["arg"] for t in area["renovate"].get("tools", []))
        lines.append(
            f"not updated automatically: {area['id']} - {area['description']}"
            + (f" ({detail})" if detail else "")
        )
    return lines


def check_agent_args(config: dict, dockerfile: Path) -> list[str]:
    """Return problems between the agent Dockerfile ARGs and the regex managers."""
    if not dockerfile.is_file():
        return []
    args = ARG_RE.findall(dockerfile.read_text(encoding="utf-8"))
    tools = [t for a in config["areas"] for t in a["renovate"].get("tools", [])]
    problems = []
    names = [t["arg"] for t in tools]
    for arg in (a for a in args if a.endswith("_VERSION")):
        count = names.count(arg)
        if count != 1:
            problems.append(f"{arg}: {count} regex managers, expected exactly 1")
    for tool in tools:
        for key in ("arg", "checksum", "release_arg"):
            if key in tool and tool[key] not in args:
                problems.append(f"{tool[key]}: named in the control file, not an ARG")
    checksums = {t["checksum"] for t in tools}
    for arg in args:
        if arg.endswith(("_SHA256", "_SHA512")) and arg not in checksums:
            problems.append(f"{arg}: checksum without a version manager")
    return problems


def dockerfile_pairs(config: dict, dockerfile: Path) -> dict[str, tuple[str, str]]:
    """Map each tool's version ARG to its (version, checksum) in the Dockerfile."""
    values = dict(ARG_VALUE_RE.findall(dockerfile.read_text(encoding="utf-8")))
    tools = [t for a in config["areas"] for t in a["renovate"].get("tools", [])]
    return {
        t["arg"]: (values[t["arg"]], values[t["checksum"]])
        for t in tools
        if t["arg"] in values and t["checksum"] in values
    }


def read_lock(path: Path) -> tuple[list[tuple[str, str, str]], list[str]]:
    """Return the entries of the lock file and the problems found while reading."""
    entries, problems = [], []
    lines = path.read_text(encoding="utf-8").splitlines() if path.is_file() else []
    for number, line in enumerate(lines, start=1):
        if not line.strip() or line.startswith("#"):
            continue
        fields = line.split()
        if len(fields) != 3 or not CHECKSUM_RE.match(fields[2]):
            problems.append(f"{path}:{number}: expected '<ARG> <version> <checksum>'")
        else:
            entries.append((fields[0], fields[1], fields[2]))
    return entries, problems


def check_version_lock(config: dict, root: Path) -> list[str]:
    """Return the version/checksum pairs of the Dockerfile the lock does not back."""
    dockerfile = root / "agent" / "Dockerfile"
    if not dockerfile.is_file():
        return []
    entries, problems = read_lock(root / LOCK_PATH)
    known = set(entries)
    for arg, (version, checksum) in sorted(
        dockerfile_pairs(config, dockerfile).items()
    ):
        if (arg, version, checksum) in known:
            continue
        if any(a == arg and v == version for a, v, _ in entries):
            problems.append(f"{arg}={version}: the checksum differs from the lock")
        else:
            problems.append(
                f"{arg}={version}: version changed without a new checksum "
                f"entry in {LOCK_PATH} (take the checksum from the vendor)"
            )
    owners: dict[tuple[str, str], str] = {}
    for arg, version, checksum in entries:
        other = owners.setdefault((arg, checksum), version)
        if other != version:
            problems.append(f"{arg}: versions {other} and {version} share one checksum")
    return problems


def update_lock(config: dict, root: Path) -> None:
    """Append the pairs of the Dockerfile that the lock does not list yet."""
    path = root / LOCK_PATH
    entries, _ = read_lock(path)
    known = set(entries)
    lines = []
    pairs = dockerfile_pairs(config, root / "agent" / "Dockerfile")
    for arg, (version, checksum) in pairs.items():
        if (arg, version, checksum) not in known:
            lines.append(f"{arg} {version} {checksum}\n")
    text = path.read_text(encoding="utf-8") if path.is_file() else LOCK_HEADER
    path.write_text(text + "".join(lines), encoding="utf-8")


def check_files(root: Path, config: dict) -> list[str]:
    """Return the generated files that differ from the control file."""
    diffs = []
    for rel, content in expected_files(config).items():
        path = root / rel
        if content is None:
            if path.exists():
                diffs.append(f"{rel}: must not exist for tool={config['tool']}")
        elif not path.is_file():
            diffs.append(f"{rel}: missing")
        elif path.read_text(encoding="utf-8") != content:
            diffs.append(f"{rel}: differs from the control file")
    return diffs


def write_files(root: Path, config: dict) -> None:
    """Write the generated files and delete those of a tool that is not chosen."""
    for rel, content in expected_files(config).items():
        path = root / rel
        if content is None:
            path.unlink(missing_ok=True)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    """CLI entry point; returns the process exit code."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n", maxsplit=1)[0])
    parser.add_argument("--root", type=Path, default=Path("."), help="repository root")
    parser.add_argument("--config", type=Path, help="control file (default: in root)")
    parser.add_argument(
        "--check", action="store_true", help="exit 1 when generated files differ"
    )
    parser.add_argument(
        "--update-lock",
        action="store_true",
        help="append the current agent tool versions and checksums to the lock file",
    )
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config or args.root / CONFIG_PATH)
        problems = check_agent_args(config, args.root / "agent" / "Dockerfile")
    except ConfigError as exc:
        logger.error("%s", exc)
        return 2
    if args.update_lock:
        update_lock(config, args.root)
        problems = []
    problems += check_version_lock(config, args.root)
    for problem in problems:
        logger.error("agent/Dockerfile: %s", problem)
    for line in unmanaged_report(config):
        logger.warning("%s", line)
    if problems:
        return 1
    if args.check:
        diffs = check_files(args.root, config)
        for diff in diffs:
            logger.error("%s", diff)
        return 1 if diffs else 0
    write_files(args.root, config)
    logger.info("dependency update tool: %s", config["tool"])
    return 0


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    sys.exit(main())
