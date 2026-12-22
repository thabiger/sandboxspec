"""Confirm and restore a backup into a new project environment."""

from __future__ import annotations

import argparse
from collections.abc import Sequence

from sandboxspec import bootstrap, cli
from sandboxspec.domain.errors import Cancelled
from sandboxspec.entrypoints import presentation
from sandboxspec.services.restore_project import RestoreTarget


@cli.settings_bound
def main(argv: Sequence[str] | None = None) -> int:
    """Confirm and restore a backup into a new project."""
    parser = argparse.ArgumentParser(prog="restore.py")
    parser.add_argument("--project", default=cli.project_from_environment())
    parser.add_argument("--backup", default=cli.backup_from_environment())
    parser.add_argument("--confirm-hash")
    args = parser.parse_args(argv)
    if not args.backup:
        raise Cancelled("BACKUP is required")
    platform = cli.load_platform()
    state = cli.build_state()
    service = bootstrap.build_restore_project_service(
        platform=platform,
        state=state,
        runner_factory=cli.build_runner,
    )
    source = service.prepare_backup(args.backup)
    target = cli.resolve_project_target(args.project)
    data = service.plan(
        source,
        RestoreTarget(
            name=target.name,
            catalog_root=target.catalog_root,
            project_root=target.project_root,
        ),
    )
    reviewed = presentation.build_restore_plan(data)
    cli.print_plan(reviewed.title, reviewed.body, digest=reviewed.digest)
    cli.require_confirmation(
        digest=reviewed.digest,
        provided_hash=args.confirm_hash,
        prompt="Create the target sandbox and restore this backup?",
        typed_value=data.target_name,
    )
    result = service.restore(data)
    print(f"\nRestored {result.backup_id} into {result.target_name} ({result.sandbox_id}).")
    print("Restore is not verified until tests, hashes and application checks pass.")
    return 0


if __name__ == "__main__":
    raise SystemExit(cli.run_cli(main))
