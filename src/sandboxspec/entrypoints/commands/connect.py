"""Print or prepare the selected OpenCode Desktop connection strategy."""

from __future__ import annotations

import logging
from collections.abc import Sequence

from sandboxspec import bootstrap
from sandboxspec.domain.operations import ManagedServiceSelection
from sandboxspec.domain.plan import digest_for
from sandboxspec.entrypoints import presentation
from sandboxspec.entrypoints.cli import (
    add_project_argument,
    build_command_parser,
    run_cli,
    settings_bound,
)
from sandboxspec.services.connect_project import (
    ConnectInspection,
    ConnectPlan,
    ConnectProjectService,
)
from sandboxspec.services.project_context import ProjectContext

logger = logging.getLogger(__name__)


def _run_managed_connection(
    service: ConnectProjectService,
    context: ProjectContext,
    plan: ConnectPlan,
    *,
    name: str,
    apply: bool,
) -> int:
    managed = plan.require_managed()
    if not apply:
        for line in presentation.format_managed_service_preview(managed):
            print(line)
        return 0
    presentation.require_confirmation(
        digest=digest_for(name, "managed-service"),
        provided_hash=None,
        prompt="Configure and start the guest OpenCode background service?",
        typed_value=name,
    )
    status_text = service.apply_managed(context, plan)
    logger.info("configured managed OpenCode service: sandbox=%s", name)
    print(status_text)
    print(presentation.format_connect_managed_apply_guidance())
    return 0


def _run_desktop_connection(
    service: ConnectProjectService,
    context: ProjectContext,
    inspection: ConnectInspection,
    plan: ConnectPlan,
) -> int:
    print(presentation.format_connect_desktop_strategy())
    issues = service.desktop_issues(context, inspection)
    for line in presentation.format_connect_desktop_warnings(issues):
        print(line)
    for line in presentation.format_connect_desktop_guidance(plan):
        print(line)
    return 0


@settings_bound
def main(argv: Sequence[str] | None = None) -> int:
    """Print or prepare the selected OpenCode connection strategy."""
    app = bootstrap.current_app()
    parser = build_command_parser("connect.py")
    add_project_argument(parser, default=app.project_from_environment())
    parser.add_argument("--managed-service", action="store_true")
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args(argv)
    context = app.project_context(args.project)
    name = context.project.name
    logger.info(
        "connect requested: sandbox=%s managed_service=%s apply=%s",
        name,
        args.managed_service,
        args.apply,
    )
    service = bootstrap.build_connect_project_service(context)
    inspection = service.inspect(context)
    for line in presentation.format_connect_identity_warnings(inspection.findings):
        print(line)
    plan = service.plan(
        context,
        inspection,
        managed_service=(
            ManagedServiceSelection.SELECTED
            if args.managed_service
            else ManagedServiceSelection.PROJECT_DEFAULT
        ),
    )
    for line in presentation.format_connect_summary(plan):
        print(line)
    if plan.strategy == "managed":
        return _run_managed_connection(
            service,
            context,
            plan,
            name=name,
            apply=args.apply,
        )
    return _run_desktop_connection(service, context, inspection, plan)


if __name__ == "__main__":
    raise SystemExit(run_cli(main))
