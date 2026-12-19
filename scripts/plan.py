"""`make plan` and `ai-workspace plan`: host baseline or project plan."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import argparse
from collections.abc import Sequence

from lib import cli, config
from scripts import platform, provision


def main(argv: Sequence[str] | None = None) -> int:
    """Print the reviewed host or project plan."""
    parser = argparse.ArgumentParser(prog="plan.py")
    parser.add_argument("--project", default=cli.project_from_environment())
    parser.add_argument("--host", action="store_true", help="plan the host baseline even inside a project")
    args = parser.parse_args(argv)
    if args.host:
        return platform.main_plan([])
    workspace = config.discover_workspace_project(Path.cwd())
    if args.project or workspace is not None:
        return provision.main_plan(args.project)
    return platform.main_plan([])


if __name__ == "__main__":
    raise SystemExit(cli.run_cli(main))
