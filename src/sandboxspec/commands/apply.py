"""`make apply` and `sandboxspec apply`: host baseline or project reconciliation."""

from __future__ import annotations

import argparse
import logging
from collections.abc import Sequence
from pathlib import Path

from sandboxspec import cli
from sandboxspec.adapters import catalog_repository
from sandboxspec.commands import platform, reconcile

logger = logging.getLogger(__name__)


@cli.settings_bound
def main(argv: Sequence[str] | None = None) -> int:
    """Apply the reviewed host or project plan."""
    parser = argparse.ArgumentParser(prog="apply.py")
    parser.add_argument("--project", default=cli.project_from_environment())
    parser.add_argument(
        "--host", action="store_true", help="apply the host baseline even inside a project"
    )
    parser.add_argument("--confirm-hash")
    args = parser.parse_args(argv)
    if not args.host:
        workspace = catalog_repository.discover_workspace_project(Path.cwd())
        if args.project or workspace is not None:
            logger.info("applying project reconciliation: project=%s", args.project)
            return reconcile.main_apply(args.project, confirm_hash=args.confirm_hash)
    logger.info("applying host baseline")
    return platform.main_apply(["--confirm-hash", args.confirm_hash] if args.confirm_hash else [])


if __name__ == "__main__":
    raise SystemExit(cli.run_cli(main))
