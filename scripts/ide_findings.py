"""Read branch-scoped DefectDojo findings as IDE diagnostics, without write access."""

import argparse
import dataclasses
import re
from pathlib import PurePosixPath

from scripts.config_manager import get_config
from scripts.trackers.readonly import ReadOnlyDefectDojoTracker


def diagnostics(items: list[dict]):
    """Only emit relative file locations; strip controls from untrusted titles."""
    for item in items:
        data = str(item.get("data") or "")
        match = re.search(r"^File: (.+)$", data, re.MULTILINE)
        line = re.search(r"^Line: (\d+)$", data, re.MULTILINE)
        if not match:
            continue
        path = match[1].replace("\\", "/")
        if (
            any(ord(c) < 32 for c in path)
            or ":" in path
            or PurePosixPath(path).is_absolute()
            or ".." in PurePosixPath(path).parts
        ):
            continue
        title = re.sub(r"[\x00-\x1f\x7f]", " ", str(item.get("name") or "Finding"))
        yield f"{path}:{max(1, int(line[1]) if line else 1)}:1: warning: {title}"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True)
    parser.add_argument("--branch")
    args = parser.parse_args()
    config = get_config()
    repo = config.get_repository(args.project)
    if repo is None:
        raise ValueError("Unknown project")
    repo = dataclasses.replace(repo, branch=args.branch or repo.branch)
    tracker = ReadOnlyDefectDojoTracker(
        repo.defectdojo_product or repo.name, config.trackers.defectdojo, repo.branch
    )
    for diagnostic in diagnostics(tracker.download()):
        print(diagnostic)


if __name__ == "__main__":
    main()
