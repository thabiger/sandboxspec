"""Create a consistent, manifest-backed project backup."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import argparse
from collections.abc import Sequence

from lib import cli, recovery
from lib.errors import Cancelled
from scripts import provision


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="backup.py")
    parser.add_argument("--project", default=cli.project_from_environment())
    parser.add_argument("--confirm-hash")
    args = parser.parse_args(argv)
    if not args.project:
        raise Cancelled("PROJECT is required")
    context = provision.load_context(args.project)
    plan = recovery.plan_backup(context.runner, state=context.state, project=context.project)
    body = "\n".join(
        [
            recovery.format_backup_plan(plan),
            "",
            "Native staging command:",
            "  guest tar (read-only workspace) -> sbx cp -> host staging",
            "  native OpenCode session exports (if available)",
            "  host-generated manifest, SHA-256 hashes and archive safety validation",
        ]
    )
    digest = cli.plan_hash(
        args.project,
        plan.sandbox.id,
        plan.workspace,
        str(plan.session_count),
        body,
    )
    cli.print_plan("Backup plan", body, digest=digest)
    cli.require_confirmation(
        digest=digest,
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
