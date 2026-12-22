"""Seed and locate user host configuration overrides."""

from __future__ import annotations

import argparse
from collections.abc import Sequence

from sandboxspec import bootstrap
from sandboxspec.entrypoints import presentation
from sandboxspec.entrypoints.cli import run_cli, settings_bound


@settings_bound
def main(argv: Sequence[str] | None = None) -> int:
    """Run the ``sandboxspec config`` subcommands."""
    app = bootstrap.current_app()
    parser = argparse.ArgumentParser(prog="sandboxspec config")
    commands = parser.add_subparsers(dest="command", required=True)
    init_parser = commands.add_parser(
        "init", help="seed user host configuration files from the catalog"
    )
    init_parser.add_argument(
        "--force", action="store_true", help="overwrite existing user configuration files"
    )
    commands.add_parser("path", help="print the user configuration directory")
    args = parser.parse_args(argv)
    if args.command == "path":
        service = bootstrap.build_manage_user_config_service(settings=app.settings)
        location = service.locate()
        for line in presentation.format_config_path_output(location.root, exists=location.exists):
            print(line)
        return 0
    catalog_root = app.catalog_root()
    service = bootstrap.build_manage_user_config_service(catalog_root, settings=app.settings)
    created = service.seed(force=args.force)
    for line in presentation.format_config_seed_output(service.user_config_root, created):
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(run_cli(main))
