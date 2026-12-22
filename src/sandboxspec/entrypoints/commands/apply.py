"""`make apply` and `sandboxspec apply`: host baseline or project reconciliation."""

from __future__ import annotations

import argparse
import logging
from collections.abc import Sequence

from sandboxspec import bootstrap
from sandboxspec.entrypoints.cli import run_cli, settings_bound
from sandboxspec.entrypoints.commands import host, reconcile

logger = logging.getLogger(__name__)


@settings_bound
def main(argv: Sequence[str] | None = None) -> int:
    """Apply the reviewed host or project plan."""
    app = bootstrap.current_app()
    parser = argparse.ArgumentParser(prog="apply.py")
    parser.add_argument("--project", default=app.project_from_environment())
    parser.add_argument(
        "--host", action="store_true", help="apply the host baseline even inside a project"
    )
    parser.add_argument("--confirm-hash")
    args = parser.parse_args(argv)
    if not args.host:
        workspace = app.discover_workspace_project()
        if args.project or workspace is not None:
            logger.info("applying project reconciliation: project=%s", args.project)
            return reconcile.main_apply(args.project, confirm_hash=args.confirm_hash)
    logger.info("applying host baseline")
    return host.main_apply(["--confirm-hash", args.confirm_hash] if args.confirm_hash else [])


if __name__ == "__main__":
    raise SystemExit(run_cli(main))
