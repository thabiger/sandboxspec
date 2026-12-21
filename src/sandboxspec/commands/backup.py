"""Create a consistent, manifest-backed project backup."""

from __future__ import annotations

import argparse
import logging
from collections.abc import Sequence

from sandboxspec import cli, recovery
from sandboxspec.domain import plan as plan_model
from sandboxspec.domain.project import Receipt

logger = logging.getLogger(__name__)


@cli.settings_bound
def main(argv: Sequence[str] | None = None) -> int:
    """Create a reviewed project backup."""
    parser = argparse.ArgumentParser(prog="backup.py")
    parser.add_argument("--project", default=cli.project_from_environment())
    parser.add_argument("--confirm-hash")
    args = parser.parse_args(argv)
    context = cli.project_context(args.project)
    name = context.project.name
    plan = recovery.plan_backup(context.runner, state=context.state, project=context.project)
    logger.info("prepared backup plan: project=%s", name)
    staging_lines = (
        [
            "Native staging command:",
            "  workspace source not archived (host-owned); no guest tar or sbx cp source copy",
            "  native OpenCode session exports (if available)",
            "  host-generated manifest and category metadata (no source archive)",
        ]
        if context.project.workspace.mount == "host"
        else [
            "Native staging command:",
            "  guest tar (read-only workspace) -> sbx cp -> host staging",
            "  native OpenCode session exports (if available)",
            "  host-generated manifest, SHA-256 hashes and archive safety validation",
        ]
    )
    plan_lines = [
        recovery.format_backup_plan(plan),
        "",
        *staging_lines,
    ]
    reviewed = plan_model.Plan.build(
        "Backup plan",
        plan_lines,
        name,
        plan.sandbox.id,
        plan.workspace,
        str(plan.session_count),
    )
    cli.print_plan(reviewed.title, reviewed.body, digest=reviewed.digest)
    cli.require_confirmation(
        digest=reviewed.digest,
        provided_hash=args.confirm_hash,
        prompt="Create this backup now?",
        typed_value=name,
    )
    result = recovery.create_backup(
        context.runner,
        state=context.state,
        project=context.project,
        files=context.files,
        platform=context.platform,
        repo_root=context.root,
        project_root=context.project_root,
        confirmed=True,
    )
    base_receipt = context.receipt if context.receipt is not None else Receipt.from_dict({})
    updates: dict[str, object] = {
        "last_backup": {
            "backup_id": result.backup_id,
            "created_at": result.manifest["created_at"],
            "path": str(result.directory),
            "complete": True,
            "workspace_backup": result.manifest.get("workspace_backup", "guest-archive"),
        }
    }
    if "project" not in base_receipt:
        updates["project"] = name
    context.state.write_receipt(name, base_receipt.with_updates(**updates))
    logger.info("backup command completed: project=%s backup_id=%s", name, result.backup_id)
    print(f"\nBackup complete: {result.backup_id}")
    print(f"Directory: {result.directory}")
    if result.archive_sha256:
        print(f"Archive sha256: {result.archive_sha256}")
    else:
        print("Archive: not created (host-owned workspace source skipped)")
    print(f"Sessions exported: {len(result.session_ids)}")
    print("Restore status: not-run. A checksum is not a tested recovery.")
    return 0


if __name__ == "__main__":
    raise SystemExit(cli.run_cli(main))
