"""Create a consistent, manifest-backed project backup."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import argparse
from collections.abc import Sequence

from lib import cli, recovery
from lib import plan as plan_model
from lib import project as project_model
from lib.errors import Cancelled


def main(argv: Sequence[str] | None = None) -> int:
    """Create a reviewed project backup."""
    parser = argparse.ArgumentParser(prog="backup.py")
    parser.add_argument("--project", default=cli.project_from_environment())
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
    plan = recovery.plan_backup(context.runner, state=context.state, project=context.project)
    plan_lines = [
        recovery.format_backup_plan(plan),
        "",
        "Native staging command:",
        "  guest tar (read-only workspace) -> sbx cp -> host staging",
        "  native OpenCode session exports (if available)",
        "  host-generated manifest, SHA-256 hashes and archive safety validation",
    ]
    reviewed = plan_model.Plan.build(
        "Backup plan",
        plan_lines,
        args.project,
        plan.sandbox.id,
        plan.workspace,
        str(plan.session_count),
    )
    cli.print_plan(reviewed.title, reviewed.body, digest=reviewed.digest)
    cli.require_confirmation(
        digest=reviewed.digest,
        provided_hash=args.confirm_hash,
        prompt="Create this backup now?",
        typed_value=args.project,
    )
    result = recovery.create_backup(
        context.runner,
        state=context.state,
        project=context.project,
        files=context.files,
        platform=context.platform,
        repo_root=context.root,
        confirmed=True,
    )
    receipt = dict(context.receipt or {})
    receipt.setdefault("project", args.project)
    receipt["last_backup"] = {
        "backup_id": result.backup_id,
        "created_at": result.manifest["created_at"],
        "path": str(result.directory),
        "complete": True,
    }
    context.state.write_receipt(args.project, receipt)
    print(f"\nBackup complete: {result.backup_id}")
    print(f"Directory: {result.directory}")
    print(f"Archive sha256: {result.archive_sha256}")
    print(f"Sessions exported: {len(result.session_ids)}")
    print("Restore status: not-run. A checksum is not a tested recovery.")
    return 0


if __name__ == "__main__":
    raise SystemExit(cli.run_cli(main))
