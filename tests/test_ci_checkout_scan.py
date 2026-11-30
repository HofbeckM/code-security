"""A scanner that read nothing from a checkout with manifests is not a clean scan.

The scanner programs are small stubs on PATH (native executor). Like the real
Trivy, the Trivy stub scans nothing when its target is a link.
"""

# pylint: disable=redefined-outer-name

import os
import stat
from pathlib import Path

import pytest

from scripts import dependency_coverage, scan
from tests import ci_modes_support
from tests.ci_modes_support import (
    RELAXED,
    build_env,
    use_tracker,
)
from tests.scan_support import clear_tracker_environment

TRIVY_STUB = """\
#!/bin/sh
out=""; prev=""; target=""
for arg in "$@"; do
  if [ "$prev" = "--output" ]; then out="$arg"; fi
  prev="$arg"; target="$arg"
done
mode=$(cat "$(dirname "$0")/trivy-mode")
if [ -L "$target" ] || [ "$mode" = "empty" ]; then
  printf '{"SchemaVersion": 2, "ArtifactType": "repository"}' > "$out"
else
  printf '%s' '{"Results": [{"Target": "requirements.txt", "Vulnerabilities": [
    {"VulnerabilityID": "CVE-2030-0001", "Severity": "HIGH", "PkgName": "lib",
     "InstalledVersion": "1.0.0", "FixedVersion": "1.0.1", "Title": "Synthetic"}]}]}' > "$out"
fi
"""

OSV_STUB = """\
#!/bin/sh
mode=$(cat "$(dirname "$0")/osv-mode")
if [ "$mode" = "nopackages" ]; then
  echo "No package sources found, --help for usage information." >&2
  exit 128
fi
printf '%s' '{"results": [{"source": {"path": "requirements.txt"}, "packages": [
  {"package": {"name": "lib", "version": "1.0.0"}, "vulnerabilities": [
    {"id": "GHSA-aaaa-bbbb-cccc", "summary": "Synthetic"}]}]}]}'
exit 1
"""


def _write_program(directory: Path, name: str, text: str) -> None:
    program = directory / name
    program.write_text(text, encoding="utf-8")
    program.chmod(program.stat().st_mode | stat.S_IXUSR)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    clear_tracker_environment(monkeypatch)


@pytest.fixture(name="stubs")
def stubs_fixture(tmp_path, monkeypatch):
    """Directory with the scanner stubs; the tests set the mode files."""
    directory = tmp_path / "bin"
    directory.mkdir()
    _write_program(directory, "trivy", TRIVY_STUB)
    _write_program(directory, "osv-scanner", OSV_STUB)
    (directory / "trivy-mode").write_text("normal", encoding="utf-8")
    (directory / "osv-mode").write_text("normal", encoding="utf-8")
    monkeypatch.setenv("PATH", f"{directory}{os.pathsep}/usr/bin:/bin")
    monkeypatch.setenv("SCAN_EXECUTOR", "native")
    return directory


@pytest.fixture(name="env")
def env_fixture(tmp_path, monkeypatch, stubs):  # pylint: disable=unused-argument
    monkeypatch.setenv("TRIVY_IMAGE_SCAN", "false")
    monkeypatch.setattr(
        ci_modes_support,
        "CONFIG",
        ci_modes_support.CONFIG.replace("[trivy, gitleaks]", "[trivy, osv]"),
    )
    env = build_env(tmp_path, monkeypatch)
    from scripts import scanners  # pylint: disable=import-outside-toplevel

    monkeypatch.setattr(
        scan,
        "SCANNER_MAP",
        {"trivy": scanners.run_trivy, "osv": scanners.run_osv},
    )
    monkeypatch.setattr(scanners, "REPOS_DIR", scan.REPOS_DIR)
    use_tracker(monkeypatch, env.calls)
    return env


def linked_checkout(tmp_path) -> Path:
    """A checkout with a vulnerable pin, reached through a link (as --source)."""
    real = tmp_path / "real-checkout"
    real.mkdir()
    (real / "requirements.txt").write_text("lib==1.0.0\n", encoding="utf-8")
    link = tmp_path / "linked-checkout"
    link.symlink_to(real, target_is_directory=True)
    return link


def syncs(env) -> list:
    return [call for call in env.calls if call[0] == "sync"]


def run_main(env, source):
    return scan.scan_ci(env.repo, env.config, scan.CI_MAIN, source, RELAXED)


def reports(name):
    return list((scan.REPORTS_DIR / "demo" / name).glob(f"{name}-*.json"))


def test_a_linked_checkout_is_scanned_by_trivy_and_osv(env):
    results = run_main(env, linked_checkout(env.tmp))

    assert results["scans"] == {"trivy": True, "osv": True}
    assert "CVE-2030-0001" in reports("trivy")[0].read_text(encoding="utf-8")
    assert "GHSA-aaaa-bbbb-cccc" in reports("osv")[0].read_text(encoding="utf-8")
    assert syncs(env)[0][2] == ["osv", "trivy"]


def test_the_scanners_never_get_a_link_as_root(env, stubs):
    (stubs / "trivy").write_text(
        "#!/bin/sh\n"
        'for arg in "$@"; do target="$arg"; done\n'
        '[ -L "$target" ] && echo "link root" > "$(dirname "$0")/seen-link"\n'
        "exec /bin/true\n",
        encoding="utf-8",
    )

    run_main(env, linked_checkout(env.tmp))

    assert not (stubs / "seen-link").exists()


def test_trivy_with_zero_targets_is_not_complete_and_closes_nothing(env, stubs, caplog):
    (stubs / "trivy-mode").write_text("empty", encoding="utf-8")

    results = run_main(env, linked_checkout(env.tmp))

    assert results["scans"]["trivy"] is False
    assert "trivy" not in syncs(env)[0][2]
    assert reports("trivy") == []
    assert any("trivy scanned no package" in w for w in results["warnings"])
    assert "0 targets" in caplog.text
    assert scan._ci_exit_code(results) == 1  # pylint: disable=protected-access


def test_osv_without_packages_but_with_manifests_is_not_complete(env, stubs, caplog):
    (stubs / "osv-mode").write_text("nopackages", encoding="utf-8")

    results = run_main(env, linked_checkout(env.tmp))

    assert results["scans"]["osv"] is False
    assert results["scans"]["trivy"] is True
    assert syncs(env)[0][2] == ["trivy"]
    assert any("osv scanned no package" in w for w in results["warnings"])
    assert ".gitignore" in caplog.text
    assert scan._ci_exit_code(results) == 1  # pylint: disable=protected-access


def test_osv_without_packages_in_a_source_without_manifests_is_only_skipped(env, stubs):
    (stubs / "osv-mode").write_text("nopackages", encoding="utf-8")
    source = env.tmp / "plain"
    source.mkdir()
    (source / "main.py").write_text("print('x')\n", encoding="utf-8")

    results = run_main(env, source)

    assert results["scans"]["osv"] is None
    assert not [w for w in results["warnings"] if "scanned no package" in w]


def test_a_pull_request_with_an_empty_scan_is_not_complete_either(env, stubs):
    (stubs / "trivy-mode").write_text("empty", encoding="utf-8")

    results = scan.scan_ci(
        env.repo, env.config, scan.CI_PR, linked_checkout(env.tmp), RELAXED
    )

    assert results["scans"]["trivy"] is False
    assert not syncs(env)  # a pull request never syncs


# --- which files count as manifests --------------------------------------


def test_manifests_are_the_files_the_scanners_read(tmp_path):
    for name in (
        "requirements.txt",
        "svc/requirements-dev.txt",
        "web/package-lock.json",
        "app.csproj",
        "package.json",
        "node_modules/x/package-lock.json",
        "dist/pom.xml",
    ):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x", encoding="utf-8")

    assert dependency_coverage.scannable_manifests(tmp_path) == [
        "requirements.txt",
        "svc/requirements-dev.txt",
        "web/package-lock.json",
    ]


def test_a_tree_without_manifests_has_none(tmp_path):
    (tmp_path / "main.py").write_text("x", encoding="utf-8")

    assert dependency_coverage.scannable_manifests(tmp_path) == []
