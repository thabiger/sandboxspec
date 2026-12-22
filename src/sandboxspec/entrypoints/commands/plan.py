"""`make plan` and `sandboxspec plan`: host baseline or project plan."""

from __future__ import annotations

import argparse
from collections.abc import Sequence

from sandboxspec import bootstrap
from sandboxspec.entrypoints.cli import run_cli, settings_bound
from sandboxspec.entrypoints.commands import host, provision


@settings_bound
def main(argv: Sequence[str] | None = None) -> int:
    """Print the reviewed host or project plan."""
    app = bootstrap.current_app()
    parser = argparse.ArgumentParser(prog="plan.py")
    parser.add_argument("--project", default=app.project_from_environment())
    parser.add_argument(
        "--host", action="store_true", help="plan the host baseline even inside a project"
    )
    args = parser.parse_args(argv)
    if args.host:
        return host.main_plan([])
    workspace = app.discover_workspace_project()
    if args.project or workspace is not None:
        return provision.main_plan(args.project)
    return host.main_plan([])


if __name__ == "__main__":
    raise SystemExit(run_cli(main))
