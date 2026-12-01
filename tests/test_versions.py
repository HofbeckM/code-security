"""Cross-file drift, explicit pins and safe import of reviewed bot changes."""

import copy
from pathlib import Path

import pytest
import yaml

from scripts import versions

ROOT = Path(__file__).resolve().parents[1]


def test_repository_pins_match_the_central_manifest():
    assert not versions.render(ROOT, versions.load_manifest(ROOT))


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
