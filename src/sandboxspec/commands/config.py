"""Seed and locate user host configuration overrides."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from pathlib import Path

from sandboxspec import cli, config
from sandboxspec.domain.errors import ConfigError, ConflictError

_USER_FILES = ("platform.yaml",)


def _seed_user_config(catalog: Path, *, force: bool) -> list[Path]:
    user_root = config.user_config_root()
    targets = [
        (relative, user_root / relative, catalog / "config" / relative) for relative in _USER_FILES
    ]
    for _relative, target, _source in targets:
        if target.exists() and not force:
            raise ConflictError(
                f"user configuration file already exists: {target} (use --force to overwrite)"
            )
    created: list[Path] = []
    for _relative, target, source in targets:
        if not source.is_file():
            raise ConfigError(f"shipped catalog file is missing: {source}")
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        target.write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
        target.chmod(0o600)
        created.append(target)
    return created


@cli.settings_bound
def main(argv: Sequence[str] | None = None) -> int:
    """Run the ``sandboxspec config`` subcommands."""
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
        root = config.user_config_root()
        print(root)
        print(f"exists: {'yes' if root.is_dir() else 'no'}")
        return 0
    created = _seed_user_config(cli.catalog_root(), force=args.force)
    print(f"Seeded user configuration in {config.user_config_root()}:")
    for path in created:
        print(f"  - {path}")
    print(
        "Review and edit the files, then run `sandboxspec host plan` or "
        "`sandboxspec plan` in a project."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(cli.run_cli(main))
