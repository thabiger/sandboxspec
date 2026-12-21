"""`make plan` and `sandboxspec plan`: host baseline or project plan."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from pathlib import Path

from sandboxspec import cli
from sandboxspec.adapters import catalog_repository
from sandboxspec.commands import platform, provision


@cli.settings_bound
def main(argv: Sequence[str] | None = None) -> int:
    """Print the reviewed host or project plan."""
    parser = argparse.ArgumentParser(prog="plan.py")
    parser.add_argument("--project", default=cli.project_from_environment())
    parser.add_argument(
        "--host", action="store_true", help="plan the host baseline even inside a project"
    )
    args = parser.parse_args(argv)
    if args.host:
        return platform.main_plan([])
    workspace = catalog_repository.discover_workspace_project(Path.cwd())
    if args.project or workspace is not None:
        return provision.main_plan(args.project)
    return platform.main_plan([])


if __name__ == "__main__":
    raise SystemExit(cli.run_cli(main))
