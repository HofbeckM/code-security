"""Tests for scripts/image_refs.py (detection of referenced container images)."""

from pathlib import Path

from scripts.image_refs import find_image_refs, has_registry, normalize


def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_dockerfile_multistage_args_and_aliases(tmp_path):
    _write(
        tmp_path,
        "app/Dockerfile",
        "ARG BASE=python:3.12-slim\n"
        "FROM --platform=linux/amd64 ${BASE} AS builder\n"
        "FROM builder AS test\n"
        "FROM \\\n  nginx:1.27-alpine AS runtime\n"
        "FROM scratch\n",
    )
    refs = find_image_refs(tmp_path)
    assert refs.images == {
        "python:3.12-slim": ["app/Dockerfile"],
        "nginx:1.27-alpine": ["app/Dockerfile"],
    }
    assert not refs.unresolved


def test_dockerfile_unresolved_variable(tmp_path):
    _write(tmp_path, "Dockerfile", "ARG BASE\nFROM ${BASE}\n")
    refs = find_image_refs(tmp_path)
    assert not refs.images
    assert refs.unresolved == [
        {"ref": "${BASE}", "source": "Dockerfile", "variable": "BASE"}
    ]


def test_compose_defaults_dotenv_build_and_custom_tags(tmp_path):
    _write(tmp_path, "docker/.env", "TAG=1.4.2\n")
    _write(
        tmp_path,
        "docker/docker-compose.prod.yml",
        "services:\n"
        "  api:\n"
        "    image: ${REGISTRY:-registry.example.com}/api:${TAG}\n"
        "    build: .\n"
        "    ports: !override\n"
        "      - 80:80\n"
        "  local:\n"
        "    image: local-only:${TAG:-latest}\n"
        "    build: .\n"
        "  cache:\n"
        "    image: redis:7-alpine\n"
        "  broken:\n"
        "    image: corp/app:${MISSING}\n",
    )
    refs = find_image_refs(tmp_path)
    assert set(refs.images) == {"registry.example.com/api:1.4.2", "redis:7-alpine"}
    assert [u["variable"] for u in refs.unresolved] == ["MISSING"]


def test_kubernetes_manifest_and_skipped_dirs(tmp_path):
    _write(
        tmp_path,
        "k8s/deploy.yaml",
        "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n"
        "      initContainers:\n        - name: init\n          image: busybox:1.36\n"
        "      containers:\n        - name: app\n"
        "          image: ghcr.io/org/app:2.0\n",
    )
    _write(tmp_path, "node_modules/x/Dockerfile", "FROM evil:latest\n")
    _write(tmp_path, "pipeline.yml", "steps:\n  - image: ignored:1\n")
    refs = find_image_refs(tmp_path)
    assert set(refs.images) == {"busybox:1.36", "ghcr.io/org/app:2.0"}


def test_normalize_and_registry():
    assert normalize(" 'nginx:alpine' ") == "nginx:alpine"
    assert normalize("{{ .Values.image }}") is None
    assert normalize("scratch") is None
    assert has_registry("registry.example.com/app:1")
    assert has_registry("localhost:5000/app")
    assert not has_registry("library/redis:7")
    assert not has_registry("app:1")
