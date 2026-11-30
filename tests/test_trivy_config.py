"""The Trivy configuration must put its options where Trivy reads them."""

from pathlib import Path

import yaml

CONFIG = Path(__file__).resolve().parents[1] / "scanners/trivy/config/trivy.yaml"


def test_skip_dirs_sit_in_the_scan_section_where_trivy_reads_them():
    config = yaml.safe_load(CONFIG.read_text(encoding="utf-8"))

    assert "node_modules" in " ".join(config["scan"]["skip-dirs"])
    # under "fs" the option is ignored without any message
    assert "skip-dirs" not in config["scan"].get("fs", {})
