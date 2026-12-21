"""Backup-gated, explicitly confirmed native project removal."""

from __future__ import annotations

import argparse
import logging
from collections.abc import Sequence

from sandboxspec import cli, recovery
from sandboxspec.adapters.sbx_environment import SbxEnvironmentGateway
from sandboxspec.adapters.state_store import utc_now
from sandboxspec.domain import plan as plan_model
from sandboxspec.domain.environment import assert_project_identity
from sandboxspec.domain.errors import BackupError, ConflictError, SecurityBlock
from sandboxspec.domain.project import Receipt

logger = logging.getLogger(__name__)


@cli.settings_bound
def main(argv: Sequence[str] | None = None) -> int:
    """Confirm and execute backup-gated project removal."""
    parser = argparse.ArgumentParser(prog="remove.py")
    parser.add_argument("--project", default=cli.project_from_environment())
    parser.add_argument("--acknowledge-unverified", action="store_true")
    parser.add_argument("--confirm-hash")
    args = parser.parse_args(argv)
    context = cli.project_context(args.project)
    name = context.project.name
    environment_gateway = SbxEnvironmentGateway(context.runner)
    if environment_gateway.find_sandbox(name) is None:
        raise ConflictError(f"sandbox {name!r} does not exist")
    info = environment_gateway.inspect_sandbox(name)
    inspection_warnings = assert_project_identity(info, context.project, mode=context.mode)
    for finding in inspection_warnings:
        print(f"WARNING: {finding.display()}")
    latest = recovery.latest_backup_for_project(context.state, name)
    warnings: list[str] = []
    if latest is None:
        warnings.append("no complete backup is registered for this project")
    else:
        try:
            recovery.validate_backup(
                latest.path,
                max_uncompressed_gib=int(context.platform.backup.max_archive_gib),
            )
        except (BackupError, OSError) as exc:
            logger.warning(
                "latest backup validation failed: project=%s error=%s",
                name,
                cli.redact_text(str(exc)),
            )
            warnings.append(f"latest backup failed validation: {exc}")
        if latest.restore_test_status != "passed":
            warnings.append("latest backup has not passed a restore test")
    if warnings and not args.acknowledge_unverified:
        raise SecurityBlock(
            "removal is blocked by backup safety:\n"
            + "\n".join(f"- {warning}" for warning in warnings)
        )
    lines = [
        f"Removal plan for {name}",
        f"  Native identity: {info.name} ({info.id}), state {info.state}",
        f"  Latest backup: {latest.backup_id if latest else 'NONE'}",
        *(
            [f"  Override: {warning}" for warning in warnings]
            if warnings
            else ["  Backup: complete manifest present; restore-test status must still be reviewed"]
        ),
        *(
            [f"  Host workspace: {context.project.workspace.directory} (not modified or deleted)"]
            if context.project.workspace.mount == "host"
            else []
        ),
        "  Native commands: sbx stop NAME; sbx env rm --name NAME <explicit files>",
        "  Global credential bindings are not pruned automatically.",
    ]
    reviewed = plan_model.Plan.build(
        "Removal plan",
        lines,
        name,
        info.id,
        str(latest),
    )
    cli.print_plan(reviewed.title, reviewed.body, digest=reviewed.digest)
    cli.require_confirmation(
        digest=reviewed.digest,
        provided_hash=args.confirm_hash,
        prompt="Destroy this sandbox? This cannot be undone without the backup.",
        typed_value=f"{name}:{info.id}",
    )
    environment_gateway.remove_environment(context.files, name, confirmed=True)
    base_receipt = context.receipt if context.receipt is not None else Receipt.from_dict({})
    receipt = base_receipt.with_updates(
        status="removed",
        removed_at=utc_now(context.state.clock),
        sandbox={"name": name, "id": info.id},
    )
    context.state.write_receipt(name, receipt)
    context.state.journal("remove.complete", {"project": name, "sandbox_id": info.id})
    logger.info("removed project sandbox: project=%s sandbox_id=%s", name, info.id)
    print(f"\nRemoved {name}. Backups and audit evidence were retained.")
    return 0


if __name__ == "__main__":
    raise SystemExit(cli.run_cli(main))
