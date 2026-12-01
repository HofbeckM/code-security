"""Cross-file drift, explicit pins and safe import of reviewed bot changes."""

import copy
from pathlib import Path

import pytest
import yaml

from scripts import versions

ROOT = Path(__file__).resolve().parents[1]


def test_repository_pins_match_the_central_manifest():
    data = versions.load_manifest(ROOT)
    assert not versions.render(ROOT, data)
    versions.validate_references(ROOT, data, {})


def test_a_changed_image_updates_both_dockerfile_and_split_python_reference(tmp_path):
    root = tmp_path
    dockerfile = root / "deployment/sonarqube/Dockerfile"
    dockerfile.parent.mkdir(parents=True)
    source = root / "scripts/executors/docker.py"
    source.parent.mkdir(parents=True)
    old = "sonarqube:26.7@sha256:" + "a" * 64
    new = "sonarqube:26.11@sha256:" + "b" * 64
    dockerfile.write_text(f"FROM {old}\n")
    source.write_text('IMAGE = "sonarqube:26.7"\n    "@sha256:' + "a" * 64 + '"\n')
    data = {"images": {"sonarqube": new}, "actions": {}}
    changes = versions.render(root, data)
    assert changes[dockerfile] == f"FROM {new}\n"
    assert '"sonarqube:26.11"\n    "@sha256:' + "b" * 64 in changes[source]
    # A check has no write side effects.
    assert dockerfile.read_text() == f"FROM {old}\n"


def test_import_updates_the_central_pin_and_leaves_other_images_unchanged(tmp_path):
    data = copy.deepcopy(versions.load_manifest(ROOT))
    path = tmp_path / "deployment/trivy/Dockerfile"
    path.parent.mkdir(parents=True)
    replacement = "aquasec/trivy:99.1.0@sha256:" + "c" * 64
    path.write_text(f"FROM {replacement}\n")
    (tmp_path / "config").mkdir()
    original = copy.deepcopy(data["images"])
    versions.import_file(tmp_path, data, "deployment/trivy/Dockerfile")
    assert data["images"].pop("trivy") == replacement
    original.pop("trivy")
    assert data["images"] == original
    saved = yaml.safe_load((tmp_path / versions.MANIFEST).read_text())
    assert saved["images"]["trivy"] == replacement


@pytest.mark.parametrize("relative", ["../outside/Dockerfile", "/etc/passwd"])
def test_import_cannot_leave_the_repository(tmp_path, relative):
    with pytest.raises(ValueError, match="escapes"):
        versions.import_file(tmp_path, versions.load_manifest(ROOT), relative)


@pytest.mark.parametrize("ref", ["python:latest", "python@sha256:" + "a" * 64])
def test_manifest_rejects_missing_concrete_tags_or_digests(ref):
    with pytest.raises(ValueError, match="concrete tag"):
        versions.repository(ref)


@pytest.mark.parametrize(
    "reference", ["python:latest", "unknown:1@sha256:" + "a" * 64, "${BASE}"]
)
def test_new_unpinned_or_unmanaged_docker_images_fail(tmp_path, reference):
    path = tmp_path / "Dockerfile"
    path.write_text(f"FROM {reference}\n")
    with pytest.raises(ValueError):
        versions.validate_references(tmp_path, {"images": {}, "actions": {}}, {})


@pytest.mark.parametrize(
    "action", ["unknown/action@" + "a" * 40, "actions/checkout@v7"]
)
def test_new_unmanaged_actions_and_floating_tags_fail(tmp_path, action):
    path = tmp_path / ".github/workflows/test.yaml"
    path.parent.mkdir(parents=True)
    path.write_text(f"steps:\n  - uses: {action}\n")
    with pytest.raises(ValueError, match="action"):
        versions.validate_references(tmp_path, {"images": {}, "actions": {}}, {})


def test_local_stages_scratch_and_local_actions_need_no_remote_pin(tmp_path):
    image = "localhost:5000/reviewed:1.0@sha256:" + "a" * 64
    (tmp_path / "Dockerfile").write_text(
        f"FROM {image} AS base\nFROM base AS final\nFROM scratch\n"
    )
    path = tmp_path / ".github/workflows/test.yml"
    path.parent.mkdir(parents=True)
    path.write_text("steps:\n  - uses: ./.github/actions/local\n")
    versions.validate_references(
        tmp_path, {"images": {"base": image}, "actions": {}}, {}
    )


def test_unpinned_upstream_compose_image_is_rejected(tmp_path):
    (tmp_path / "docker-compose.yml").write_text(
        "services:\n  cache:\n    image: redis:latest\n"
    )
    with pytest.raises(ValueError, match="concrete tag"):
        versions.validate_references(tmp_path, {"images": {}, "actions": {}}, {})
