"""Backup-gated, explicitly confirmed native project removal."""

from __future__ import annotations

import logging
from collections.abc import Sequence

from sandboxspec import bootstrap
from sandboxspec.domain.operations import UnverifiedBackupAcknowledgement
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
def main(argv: Sequence[str] | None = None) -> int:
    """Confirm and execute backup-gated project removal."""
    app = bootstrap.current_app()
    parser = build_command_parser("remove.py")
    add_project_argument(parser, default=app.project_from_environment())
    parser.add_argument("--acknowledge-unverified", action="store_true")
    add_confirm_hash_argument(parser)
    args = parser.parse_args(argv)
    context = app.project_context(args.project)
    service = bootstrap.build_remove_project_service(context)
    inspection = service.inspect(context)
    for line in presentation.format_guardrail_warnings(inspection.warnings):
        print(line)
    data = service.plan(
        context,
        inspection,
        acknowledgement=(
            UnverifiedBackupAcknowledgement.ACKNOWLEDGED
            if args.acknowledge_unverified
            else UnverifiedBackupAcknowledgement.NOT_ACKNOWLEDGED
        ),
    )
    reviewed = presentation.build_remove_plan(data)
    presentation.print_plan(reviewed.title, reviewed.body, digest=reviewed.digest)
    presentation.require_confirmation(
        digest=reviewed.digest,
        provided_hash=args.confirm_hash,
        prompt="Destroy this sandbox? This cannot be undone without the backup.",
        typed_value=f"{data.name}:{data.sandbox.id}",
    )
    result = service.remove(context, data)
    logger.info(
        "removed project sandbox: project=%s sandbox_id=%s",
        result.project,
        result.sandbox_id,
    )
    print(presentation.format_remove_result(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(run_cli(main))
