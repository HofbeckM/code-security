"""
Determines the container images a repository references.

Sources:
  - Dockerfiles / Containerfiles: all FROM lines (base images incl.
    multi-stage), global ARG defaults are resolved, stage names and
    "scratch" are skipped.
  - Docker Compose files: services.*.image. Services with "build" only count
    if the image is pushed to a registry (first path segment is a host,
    e.g. registry.example.com/...) - that is the deployed artifact. Purely
    local build names do not exist in any registry; their base images are
    covered by the FROM lines.
    ${VAR:-default} is resolved via the default or a .env next to the file
    (like docker compose itself).
  - Kubernetes manifests: containers[].image / initContainers[].image.

Unresolvable references (variable without default) are reported with their
location but not scanned - a guessed tag would check a different image than
the one actually deployed.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import yaml

SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "vendor",
    "dist",
    "build",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    "site-packages",
}
MAX_FILE_SIZE = 1_000_000

# registry/path:tag@digest - deliberately lenient, only obvious garbage
# (whitespace, template leftovers, uppercase letters in the path) is rejected.
_IMAGE_RE = re.compile(
    r"^(?:[a-zA-Z0-9.-]+(?::\d+)?/)?[a-z0-9]+(?:[._/-][a-z0-9]+)*"
    r"(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(?:@sha256:[a-f0-9]{64})?$"
)
_VAR_RE = re.compile(
    r"\$(?:\{([A-Za-z_]\w*)(?:(:?[-?])([^}]*))?\}|([A-Za-z_]\w*))", re.ASCII
)
_FROM_RE = re.compile(
    r"^FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?\s*$", re.IGNORECASE
)
_ARG_RE = re.compile(r"^ARG\s+([a-z_]\w*)(?:=(.*))?$", re.IGNORECASE | re.ASCII)
_COMPOSE_NAME_RE = re.compile(
    r"(^|[._-])compose[^/]*\.ya?ml$|^docker-compose[^/]*\.ya?ml$"
)


@dataclass
class ImageRefs:
    """Found images (reference -> locations) and unresolvable entries."""

    images: dict[str, list[str]] = field(default_factory=dict)
    unresolved: list[dict] = field(default_factory=list)

    def add_unresolved(self, ref: str, source: str, variable: str) -> None:
        entry = {"ref": ref, "source": source, "variable": variable}
        if entry not in self.unresolved:
            self.unresolved.append(entry)

    def add(self, ref: str, source: str) -> None:
        sources = self.images.setdefault(ref, [])
        if source not in sources:
            sources.append(source)


class _Unresolved(ValueError):
    pass


def _substitute(value: str, env: dict[str, str]) -> str:
    """Resolve Compose/Dockerfile variables; no value and no default -> _Unresolved."""

    def repl(match: re.Match) -> str:
        name = match.group(1) or match.group(4)
        op, default = match.group(2), match.group(3)
        current = env.get(name)
        if op in (":-", ":?"):
            if current:
                return current
        elif op in ("-", "?"):
            if current is not None:
                return current
        elif current is not None:
            return current
        if op in (":-", "-"):
            return _substitute(default or "", env)
        raise _Unresolved(name)

    return _VAR_RE.sub(repl, value)


def normalize(ref: str) -> str | None:
    """Cleans up a reference; None if it is not a valid image."""
    ref = (ref or "").strip().strip("'\"")
    if not ref or ref.lower() == "scratch" or not _IMAGE_RE.match(ref):
        return None
    return ref


def _is_dockerfile(name: str) -> bool:
    low = name.lower()
    return (
        low in ("dockerfile", "containerfile")
        or low.startswith(("dockerfile.", "containerfile."))
        or low.endswith((".dockerfile", ".containerfile"))
    )


def _is_compose(name: str) -> bool:
    return bool(_COMPOSE_NAME_RE.search(name.lower()))


def _walk(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            path = Path(dirpath) / name
            try:
                if path.is_symlink() or path.stat().st_size > MAX_FILE_SIZE:
                    continue
            except OSError:
                continue
            yield path


def _read(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _logical_lines(text: str) -> list[str]:
    """Dockerfile lines with resolved continuations, without comments."""
    lines: list[str] = []
    buf = ""
    for raw in text.splitlines():
        stripped = raw.strip()
        if not buf and stripped.startswith("#"):
            continue
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
            continue
        buf += stripped
        if buf:
            lines.append(buf)
        buf = ""
    if buf:
        lines.append(buf)
    return lines


def _add_ref(
    raw: str,
    env: dict[str, str],
    source: str,
    refs: ImageRefs,
    accept: Callable[[str, str], bool],
) -> None:
    """Resolves variables in raw and adds the image if accept agrees."""
    try:
        resolved = _substitute(raw, env)
    except _Unresolved as exc:
        refs.add_unresolved(raw, source, str(exc))
        return
    image = normalize(resolved)
    if image and accept(resolved, image):
        refs.add(image, source)


def parse_dockerfile(text: str, source: str, refs: ImageRefs) -> None:
    global_args: dict[str, str] = {}
    stages: set[str] = set()

    def not_a_stage(resolved: str, _image: str) -> bool:
        return resolved.lower() not in stages

    for line in _logical_lines(text):
        arg = _ARG_RE.match(line)
        # Only ARGs before the first FROM apply to FROM lines.
        if arg and not stages and arg.group(2) is not None:
            global_args[arg.group(1)] = arg.group(2).strip().strip("'\"")
        match = _FROM_RE.match(line)
        if not match:
            continue
        raw, alias = match.group(1), match.group(2)
        # Remember stages without alias too, so that later ARGs no longer count.
        stages.add(alias.lower() if alias else f"#{len(stages)}")
        if raw.lower() not in stages:
            _add_ref(raw, global_args, source, refs, not_a_stage)


def _dotenv(directory: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    text = _read(directory / ".env") if (directory / ".env").is_file() else None
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.removeprefix("export ").split("=", 1)
        env[key.strip()] = value.strip().strip("'\"")
    return env


class _TolerantLoader(yaml.SafeLoader):  # pylint: disable=too-many-ancestors
    """SafeLoader ignoring unknown tags (Compose: !override, !reset, CFN: !Ref ...)."""


def _construct_unknown(loader: yaml.SafeLoader, _suffix: str, node: yaml.Node):
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    return loader.construct_scalar(node)


_TolerantLoader.add_multi_constructor("!", _construct_unknown)


def _load_yaml_docs(text: str) -> list:
    try:
        return [d for d in yaml.load_all(text, Loader=_TolerantLoader) if d is not None]
    except yaml.YAMLError:
        return []


def parse_compose(text: str, source: str, refs: ImageRefs, env: dict[str, str]) -> None:
    for service in _compose_services(text):
        raw = service.get("image")
        if isinstance(raw, str):
            # Locally built images without a registry cannot be pulled for scanning.
            _add_ref(
                raw,
                env,
                source,
                refs,
                lambda _r, image, svc=service: "build" not in svc
                or has_registry(image),
            )


def _compose_services(text: str) -> list[dict]:
    services = []
    for doc in _load_yaml_docs(text):
        block = doc.get("services") if isinstance(doc, dict) else None
        if isinstance(block, dict):
            services += [s for s in block.values() if isinstance(s, dict)]
    return services


def has_registry(ref: str) -> bool:
    """'registry.example.com/app:1' -> True, 'app:1' / 'library/redis' -> False."""
    first, sep, _rest = ref.partition("/")
    return bool(sep) and ("." in first or ":" in first or first == "localhost")


def _k8s_images(node) -> list[str]:
    found: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key in (
                "containers",
                "initContainers",
                "ephemeralContainers",
            ) and isinstance(value, list):
                found += [
                    c["image"]
                    for c in value
                    if isinstance(c, dict) and isinstance(c.get("image"), str)
                ]
            else:
                found += _k8s_images(value)
    elif isinstance(node, list):
        for item in node:
            found += _k8s_images(item)
    return found


def parse_k8s(text: str, source: str, refs: ImageRefs) -> None:
    if "apiVersion" not in text or "kind" not in text:
        return
    for doc in _load_yaml_docs(text):
        if not isinstance(doc, dict) or "apiVersion" not in doc or "kind" not in doc:
            continue
        for raw in _k8s_images(doc):
            image = normalize(raw)
            if image:
                refs.add(image, source)


def find_image_refs(repo_path: Path) -> ImageRefs:
    """All images referenced by a checked-out repository."""
    refs = ImageRefs()
    for path in sorted(_walk(repo_path)):
        source = path.relative_to(repo_path).as_posix()
        name = path.name
        if _is_dockerfile(name):
            text = _read(path)
            if text:
                parse_dockerfile(text, source, refs)
        elif name.lower().endswith((".yml", ".yaml")):
            text = _read(path)
            if not text:
                continue
            if _is_compose(name):
                parse_compose(text, source, refs, _dotenv(path.parent))
            else:
                parse_k8s(text, source, refs)
    return refs
