"""`make apply` and `ai-workspace apply`: host baseline or project reconciliation."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import argparse
from collections.abc import Sequence

from lib import cli, config
from scripts import platform, reconcile


def main(argv: Sequence[str] | None = None) -> int:
    """Apply the reviewed host or project plan."""
    parser = argparse.ArgumentParser(prog="apply.py")
    parser.add_argument("--project", default=cli.project_from_environment())
    parser.add_argument("--host", action="store_true", help="apply the host baseline even inside a project")
    parser.add_argument("--confirm-hash")
    args = parser.parse_args(argv)
    if not args.host:
        workspace = config.discover_workspace_project(Path.cwd())
        if args.project or workspace is not None:
            return reconcile.main_apply(args.project, confirm_hash=args.confirm_hash)
    return platform.main_apply(["--confirm-hash", args.confirm_hash] if args.confirm_hash else [])


if __name__ == "__main__":
    raise SystemExit(cli.run_cli(main))
