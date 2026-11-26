#!/usr/bin/env python3
"""
Interactive scan CLI - guides through repository and scanner selection via menus.

Alternative to the single-line invocation (scripts/scan.py) for users who prefer
choosing interactively over memorizing CLI flags.

Usage:
  python scripts/interactive_scan.py
  mise exec -- python scripts/interactive_scan.py
  make scan-interactive
"""

# The project imports deliberately follow the sys.path bootstrap below so the
# script stays executable directly (not only as a module).
# pylint: disable=wrong-import-position

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from dotenv import load_dotenv

load_dotenv()

from rich.console import Console
from rich.prompt import Confirm, Prompt
from rich.table import Table

from scripts.config_manager import ConfigManager, RepositoryConfig
from scripts.scan import SCANNER_MAP, scan_project

console = Console()

ALL_SCANNERS = [*SCANNER_MAP.keys(), "sonarqube"]


def select_repositories(config: ConfigManager) -> list[RepositoryConfig]:
    """Shows a table of all configured repos and lets the user choose."""
    repos = list(config.repositories.values())
    if not repos:
        console.print("[red]No repositories found in config/repositories.yaml.[/red]")
        sys.exit(1)

    table = Table(title="Available repositories")
    table.add_column("#", justify="right")
    table.add_column("Key")
    table.add_column("Name")
    table.add_column("Branch")
    table.add_column("Scanners (default)")
    table.add_column("Enabled")
    for i, repo in enumerate(repos, start=1):
        table.add_row(
            str(i),
            repo.key,
            repo.name,
            repo.branch,
            ", ".join(repo.scan_types) or "-",
            "yes" if repo.enabled else "no",
        )
    console.print(table)

    console.print("\nWhich repository/repositories do you want to scan?")
    console.print("  [bold]a[/bold] = all enabled repositories")
    console.print("  or comma-separated numbers, e.g. '1,3'")
    choice = Prompt.ask("Selection", default="a").strip().lower()

    if choice == "a":
        return [r for r in repos if r.enabled]

    selected = []
    for part in choice.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            selected.append(repos[int(part) - 1])
        except (ValueError, IndexError):
            console.print(f"[yellow]Invalid selection ignored: {part}[/yellow]")
    return selected


def select_scanners(default_scanners: list[str]) -> list[str]:
    """Lets the user choose scanners for a repository."""
    console.print("\nAvailable scanners:")
    for i, name in enumerate(ALL_SCANNERS, start=1):
        console.print(f"  {i}. {name}")

    console.print("\nWhich scanners should run?")
    console.print("  [bold]a[/bold] = all scanners")
    console.print("  [bold]d[/bold] = use the repo's default scanners")
    console.print("  or comma-separated numbers, e.g. '1,3'")
    choice = Prompt.ask("Selection", default="d").strip().lower()

    if choice == "d":
        return default_scanners or ALL_SCANNERS
    if choice == "a":
        return list(ALL_SCANNERS)

    selected = []
    for part in choice.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            selected.append(ALL_SCANNERS[int(part) - 1])
        except (ValueError, IndexError):
            console.print(f"[yellow]Invalid selection ignored: {part}[/yellow]")
    return selected or default_scanners or ALL_SCANNERS


def main() -> None:
    console.print("[bold cyan]CodeAnalytics - Interactive Scan[/bold cyan]\n")

    config = ConfigManager()
    repos = select_repositories(config)
    if not repos:
        console.print("[red]No repositories selected - aborting.[/red]")
        sys.exit(1)

    skip_clone = Confirm.ask("Skip git clone/pull?", default=False)
    import_only = Confirm.ask(
        "Only sync existing reports to the ticket trackers (no new scan)?",
        default=False,
    )

    for repo in repos:
        scanners = None if import_only else select_scanners(repo.scan_types)
        console.print(f"\n[bold green]=== {repo.name} ({repo.key}) ===[/bold green]")
        if scanners:
            console.print(f"Scanners: {', '.join(scanners)}")

        if not Confirm.ask(f"Start scan for '{repo.name}' now?", default=True):
            console.print("[yellow]Skipped.[/yellow]")
            continue

        result = scan_project(
            repo,
            scanners=scanners,
            skip_clone=skip_clone,
            import_only=import_only,
        )
        console.print(f"[bold]Result:[/bold] {result}")

    console.print("\n[bold cyan]Done.[/bold cyan]")


if __name__ == "__main__":
    main()
