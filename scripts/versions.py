"""Render explicit, bot-readable version pins from config/versions.yaml.

No registry lookup or code execution happens here. Import an already reviewed
Dependabot Dockerfile change with --import-file, then commit all generated pins.
Python packages remain managed by pyproject.toml and uv.lock.
"""

import argparse
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = Path("config/versions.yaml")
PIN = re.compile(r"[\w./:-]+:[\w.-]+@sha256:[a-f0-9]{64}\Z")


def repository(ref: str) -> str:
    """Return the repository of a fully qualified tag-and-digest reference."""
    if not PIN.fullmatch(ref):
        raise ValueError(f"Expected a concrete tag and SHA256 digest: {ref}")
    return ref.rsplit(":", 2)[0].split("@")[0]


def load_manifest(root: Path) -> dict:
    data = yaml.safe_load((root / MANIFEST).read_text(encoding="utf-8"))
    refs = list(data["images"].values())
    names = [repository(ref) for ref in refs]
    if len(set(names)) != len(names):
        raise ValueError("An image repository must have one central pin")
    for action, pin in data["actions"].items():
        if not re.fullmatch(r"[a-f0-9]{40}", pin["sha"]):
            raise ValueError(f"Invalid full action commit SHA: {action}")
    return data


def _safe_path(root: Path, relative: str) -> Path:
    path = (root / relative).resolve()
    if not path.is_relative_to(root.resolve()):
        raise ValueError(f"Path escapes the repository: {relative}")
    return path


def _replace_image(text: str, ref: str) -> str:
    name = repository(ref)
    # Also preserve the split string literals used by the Python executors.
    pattern = re.compile(
        rf"(?<![\w./-]){re.escape(name)}(?::[\w.-]+)?"
        r'(?P<split>"\s*\n\s*")?@sha256:[a-f0-9]{64}'
    )
    tag, digest = ref.split("@", 1)
    return pattern.sub(lambda m: tag + (m["split"] or "") + "@" + digest, text)


def managed_paths(root: Path, data: dict) -> set[Path]:
    """Source files governed by the version inventory (never runtime checkouts)."""
    paths = {
        root / "Dockerfile",
        *root.glob("deployment/**/Dockerfile"),
        *root.glob("scanners/**/Dockerfile"),
        *root.glob("agent/**/Dockerfile"),
        *root.glob("docker-compose*.yml"),
        *root.glob("docker-compose*.yaml"),
        *root.glob(".github/workflows/*.yml"),
        *root.glob(".github/workflows/*.yaml"),
        *root.glob("templates/github/*.yml"),
        *root.glob("templates/github/*.yaml"),
        root / "scripts/executors/docker.py",
        root / "tests/dotnet_smoke.sh",
        *root.glob("tests/e2e/*.py"),
        *root.glob("tests/e2e/docker-compose*.yml"),
        root / ".mise.toml",
        root / ".tool-versions",
    }
    paths.update(_safe_path(root, p) for p in data.get("arguments", {}))
    return {path for path in paths if path.is_file()}


def _check_image(ref: str, data: dict, path: Path) -> None:
    if repository(ref) not in {repository(image) for image in data["images"].values()}:
        raise ValueError(
            f"Unmanaged image in {path}: {ref}; add its reviewed pin to the manifest"
        )


def _check_dockerfile(text: str, data: dict, path: Path) -> None:
    stages = {"scratch"}
    for line in text.replace("\\\n", " ").splitlines():
        parts = line.split()
        if not parts or parts[0].upper() != "FROM":
            continue
        parts = [part for part in parts[1:] if not part.startswith("--platform=")]
        if not parts:
            raise ValueError(f"Missing FROM image in {path}")
        if parts[0].lower() not in stages:
            _check_image(parts[0], data, path)
        if len(parts) >= 3 and parts[1].upper() == "AS":
            stages.add(parts[2].lower())


def validate_references(root: Path, data: dict, rendered: dict[Path, str]) -> None:
    """Reject new unmanaged dependencies, not just drift of known references."""
    for path in managed_paths(root, data):
        text = rendered.get(path, path.read_text(encoding="utf-8"))
        if path.name == "Dockerfile":
            _check_dockerfile(text, data, path.relative_to(root))
        if path.suffix not in (".yml", ".yaml"):
            continue
        for action in re.findall(r"(?m)^\s*-?\s*uses:\s*([^\s#]+)", text):
            action = action.strip("\"'")
            if action.startswith("./"):
                continue
            if action.startswith("docker://"):
                _check_image(
                    action.removeprefix("docker://"), data, path.relative_to(root)
                )
                continue
            name, _, sha = action.rpartition("@")
            if name not in data["actions"] or sha != data["actions"][name]["sha"]:
                raise ValueError(
                    f"Unmanaged or unpinned action in {path.relative_to(root)}: "
                    f"{action}"
                )
        if "compose" in path.name:
            for image in re.findall(r"(?m)^\s*image:\s*([^\s#]+)", text):
                image = image.strip("\"'")
                # Locally built images have no registry digest before publishing.
                if image.startswith("${IMAGE_PREFIX:-codeanalytics}/"):
                    continue
                _check_image(image, data, path.relative_to(root))


def render(root: Path, data: dict) -> dict[Path, str]:
    """Return changed files without writing them; all references stay explicit."""
    changes = {}
    for path in sorted(managed_paths(root, data)):
        original = path.read_text(encoding="utf-8")
        text = original
        for ref in data["images"].values():
            text = _replace_image(text, ref)
        for action, pin in data["actions"].items():
            text = re.sub(
                rf"(?m)^(\s*-?\s*uses:\s*){re.escape(action)}@\S+[^\n]*$",
                lambda m, a=action, p=pin: (f"{m[1]}{a}@{p['sha']} # {p['version']}"),
                text,
            )
        for name, value in (
            data.get("arguments", {}).get(str(path.relative_to(root)), {}).items()
        ):
            text, count = re.subn(
                rf"(?m)^ARG {re.escape(name)}=\S+$",
                lambda _m, n=name, v=value: f"ARG {n}={v}",
                text,
            )
            if count != 1:
                raise ValueError(f"Expected one ARG {name} in {path}")
        for image in ("faraday", "sonarqube"):
            if image not in data["images"]:
                continue
            tag = data["images"][image].split("@", 1)[0].rsplit(":", 1)[1]
            text = re.sub(
                rf"(\$\{{IMAGE_PREFIX:-codeanalytics\}}/{image}:)[\w.-]+",
                lambda m, t=tag: m[1] + t,
                text,
            )
        if path.name == ".tool-versions":
            text = "".join(
                f"{name} {value}\n" for name, value in data["development"].items()
            )
        if path.name == ".mise.toml":
            for name, value in data["development"].items():
                text, count = re.subn(
                    rf'(?m)^{re.escape(name)}\s*=\s*"[^"]+"$',
                    lambda _m, n=name, v=value: f'{n} = "{v}"',
                    text,
                )
                if count != 1:
                    raise ValueError(f"Expected one mise tool {name}")
        if text != original:
            changes[path] = text
    return changes


def import_file(root: Path, data: dict, relative: str) -> None:
    """Adopt explicit image pins from one reviewed bot-modified Dockerfile."""
    path = _safe_path(root, relative)
    refs = re.findall(r"(?m)^FROM\s+(\S+@sha256:[a-f0-9]{64})", path.read_text())
    if not refs:
        raise ValueError("The import file contains no pinned FROM reference")
    by_name = {repository(ref): key for key, ref in data["images"].items()}
    for ref in refs:
        name = repository(ref)
        if name not in by_name:
            raise ValueError(f"Add the new image to the manifest first: {name}")
        data["images"][by_name[name]] = ref
    (root / MANIFEST).write_text(
        yaml.safe_dump(data, sort_keys=False), encoding="utf-8"
    )


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Fail on generated drift")
    parser.add_argument(
        "--import-file", help="Import reviewed FROM pins before rendering"
    )
    args = parser.parse_args(argv)
    if args.check and args.import_file:
        parser.error("--check cannot import or write pins")
    try:
        data = load_manifest(ROOT)
        if args.import_file:
            import_file(ROOT, data, args.import_file)
        changes = render(ROOT, data)
        validate_references(ROOT, data, changes)
    except (OSError, ValueError, KeyError, yaml.YAMLError) as exc:
        parser.exit(1, f"Version configuration error: {exc}\n")
    for path, text in changes.items():
        print(f"{'out of sync' if args.check else 'updated'}: {path.relative_to(ROOT)}")
        if not args.check:
            path.write_text(text, encoding="utf-8")
    if changes and args.check:
        print("Run make versions (or make versions-import FILE=<reviewed Dockerfile>).")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
