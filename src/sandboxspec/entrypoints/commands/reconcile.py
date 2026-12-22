"""Reconcile supported mutable changes for an existing project environment."""

from __future__ import annotations

import logging
from collections.abc import Sequence

from sandboxspec import bootstrap
from sandboxspec.domain.errors import ConflictError
from sandboxspec.entrypoints import presentation
from sandboxspec.entrypoints.cli import (
    add_confirm_hash_argument,
    add_project_argument,
    build_command_parser,
    run_cli,
    settings_bound,
)

logger = logging.getLogger(__name__)


@settings_bound
def main_apply(project_name: str | None = None, *, confirm_hash: str | None = None) -> int:
    """Confirm and apply supported mutable project changes."""
    app = bootstrap.current_app()
    context = app.project_context(project_name)
    name = context.project.name
    service = bootstrap.build_reconcile_project_service(context)
    plan, reasons = presentation.build_reconcile_plan(service.plan(context))
    presentation.print_plan(plan.title, plan.body, digest=plan.digest)
    presentation.require_confirmation(
        digest=plan.digest,
        provided_hash=confirm_hash,
        prompt="Apply these supported mutable project changes?",
        typed_value=name,
    )
    if reasons:
        raise ConflictError(
            "recreation/migration is required; run a verified backup, restore to a new name, "
            "and remove the old environment only after explicit approval"
        )
    result = service.reconcile(context)
    logger.info("reconcile command completed: project=%s sandbox_id=%s", name, result.sandbox_id)
    print(presentation.format_reconcile_result(name, result))
    return 0


@settings_bound
def main(argv: Sequence[str] | None = None) -> int:
    """Parse reconciliation arguments and dispatch."""
    app = bootstrap.current_app()
    parser = build_command_parser("reconcile.py")
    add_project_argument(parser, default=app.project_from_environment())
    add_confirm_hash_argument(parser)
    args = parser.parse_args(argv)
    return main_apply(args.project, confirm_hash=args.confirm_hash)


if __name__ == "__main__":
    raise SystemExit(run_cli(main))
