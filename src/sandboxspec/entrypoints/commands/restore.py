"""Confirm and restore a backup into a new project environment."""

from __future__ import annotations

import argparse
from collections.abc import Sequence

from sandboxspec import bootstrap
from sandboxspec.domain.errors import Cancelled
from sandboxspec.entrypoints import presentation
from sandboxspec.entrypoints.cli import run_cli, settings_bound
from sandboxspec.services.restore_project import RestoreTarget


@settings_bound
def main(argv: Sequence[str] | None = None) -> int:
    """Confirm and restore a backup into a new project."""
    app = bootstrap.current_app()
    parser = argparse.ArgumentParser(prog="restore.py")
    parser.add_argument("--project", default=app.project_from_environment())
    parser.add_argument("--backup", default=app.backup_from_environment())
    parser.add_argument("--confirm-hash")
    args = parser.parse_args(argv)
    if not args.backup:
        raise Cancelled("BACKUP is required")
    service = bootstrap.build_restore_project_service(
        platform=app.load_platform(),
        state=app.build_state(),
        runner_factory=app.runner_factory,
    )
    source = service.prepare_backup(args.backup)
    target = app.resolve_project_target(args.project)
    data = service.plan(
        source,
        RestoreTarget(
            name=target.name,
            catalog_root=target.catalog_root,
            project_root=target.project_root,
        ),
    )
    reviewed = presentation.build_restore_plan(data)
    presentation.print_plan(reviewed.title, reviewed.body, digest=reviewed.digest)
    presentation.require_confirmation(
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
    raise SystemExit(run_cli(main))
