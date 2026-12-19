"""Backup-gated, explicitly confirmed native project removal."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import argparse
from collections.abc import Sequence

from lib import cli, environment, recovery
from lib import plan as plan_model
from lib import project as project_model
from lib.errors import Cancelled, ConflictError, SecurityBlock
from lib.state import utc_now


def main(argv: Sequence[str] | None = None) -> int:
    """Confirm and execute backup-gated project removal."""
    parser = argparse.ArgumentParser(prog="remove.py")
    parser.add_argument("--project", default=cli.project_from_environment())
    parser.add_argument("--acknowledge-unverified", action="store_true")
    parser.add_argument("--confirm-hash")
    args = parser.parse_args(argv)
    if not args.project:
        raise Cancelled("PROJECT is required")
    context = project_model.load_context(
        args.project,
        root=cli.repo_root(),
        state=cli.build_state(),
        runner=cli.build_runner(),
    )
    if environment.find_sandbox(context.runner, args.project) is None:
        raise ConflictError(f"sandbox {args.project!r} does not exist")
    info = environment.inspect_sandbox(context.runner, args.project)
    inspection_warnings = environment.assert_project_identity(info, context.project, mode=context.mode)
    for finding in inspection_warnings:
        print(f"WARNING: {finding.display()}")
    latest = recovery.latest_backup_for_project(context.state, args.project)
    warnings: list[str] = []
    if latest is None:
        warnings.append("no complete backup is registered for this project")
    else:
        try:
            recovery.validate_backup(
                latest["path"],
                max_uncompressed_gib=int(context.platform["backup"]["max_archive_gib"]),
            )
        except Exception as exc:  # noqa: BLE001
            warnings.append(f"latest backup failed validation: {exc}")
        if latest.get("restore_test_status") != "passed":
            warnings.append("latest backup has not passed a restore test")
    if warnings and not args.acknowledge_unverified:
        raise SecurityBlock(
            "removal is blocked by backup safety:\n" + "\n".join(f"- {warning}" for warning in warnings)
        )
    lines = [
        f"Removal plan for {args.project}",
        f"  Native identity: {info.name} ({info.id}), state {info.state}",
        f"  Latest backup: {latest['backup_id'] if latest else 'NONE'}",
        *(
            [f"  Override: {warning}" for warning in warnings]
            if warnings
            else ["  Backup: complete manifest present; restore-test status must still be reviewed"]
        ),
        "  Native commands: sbx stop NAME; sbx env rm --name NAME <explicit files>",
        "  Global credential bindings are not pruned automatically.",
    ]
    reviewed = plan_model.Plan.build(
        "Removal plan",
        lines,
        args.project,
        info.id,
        str(latest),
    )
    cli.print_plan(reviewed.title, reviewed.body, digest=reviewed.digest)
    cli.require_confirmation(
        digest=reviewed.digest,
        provided_hash=args.confirm_hash,
        prompt="Destroy this sandbox? This cannot be undone without the backup.",
        typed_value=f"{args.project}:{info.id}",
    )
    environment.remove_environment(context.runner, context.files, args.project, confirmed=True)
    receipt = dict(context.receipt or {})
    receipt.update(
        {
            "status": "removed",
            "removed_at": utc_now(),
            "sandbox": {"name": args.project, "id": info.id},
        }
    )
    context.state.write_receipt(args.project, receipt)
    context.state.journal("remove.complete", {"project": args.project, "sandbox_id": info.id})
    print(f"\nRemoved {args.project}. Backups and audit evidence were retained.")
    return 0


if __name__ == "__main__":
    raise SystemExit(cli.run_cli(main))
