"""Create a consistent, manifest-backed project backup."""

from __future__ import annotations

import logging
from collections.abc import Sequence

from sandboxspec import bootstrap
from sandboxspec.domain import plan as plan_model
from sandboxspec.entrypoints import presentation
from sandboxspec.entrypoints.cli import (
    add_confirm_hash_argument,
    add_project_argument,
    build_command_parser,
    run_cli,
    settings_bound,
)
from sandboxspec.services.backup_project import BackupRequest
from sandboxspec.services.receipts import BackupReceiptUpdate

logger = logging.getLogger(__name__)


@settings_bound
def main(argv: Sequence[str] | None = None) -> int:
    """Create a reviewed project backup."""
    app = bootstrap.current_app()
    parser = build_command_parser("backup.py")
    add_project_argument(parser, default=app.project_from_environment())
    add_confirm_hash_argument(parser)
    args = parser.parse_args(argv)
    context = app.project_context(args.project)
    name = context.project.name
    service = bootstrap.build_backup_project_service(context, settings=app.settings)
    plan = service.plan(context.project)
    logger.info("prepared backup plan: project=%s", name)
    plan_lines = presentation.build_backup_plan_lines(plan)
    reviewed = plan_model.Plan.build(
        "Backup plan",
        plan_lines,
        name,
        plan.sandbox.id,
        plan.workspace,
        str(plan.session_count),
    )
    presentation.print_plan(reviewed.title, reviewed.body, digest=reviewed.digest)
    presentation.require_confirmation(
        digest=reviewed.digest,
        provided_hash=args.confirm_hash,
        prompt="Create this backup now?",
        typed_value=name,
    )
    result = service.create(
        BackupRequest(
            project=context.project,
            files=context.files,
            platform=context.platform,
            repo_root=context.root,
            project_root=context.project_root,
        )
    )
    bootstrap.build_receipt_service(context).record_backup(
        context,
        update=BackupReceiptUpdate(
            backup_id=result.backup_id,
            created_at=result.manifest["created_at"],
            directory=str(result.directory),
            workspace_backup=result.manifest.get("workspace_backup", "guest-archive"),
        ),
    )
    logger.info("backup command completed: project=%s backup_id=%s", name, result.backup_id)
    print(presentation.format_backup_completion(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(run_cli(main))
