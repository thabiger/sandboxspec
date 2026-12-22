"""Thin CLI command for the host baseline plan, check and apply use cases."""

from __future__ import annotations

import logging
from collections.abc import Sequence

from sandboxspec import bootstrap
from sandboxspec.entrypoints import presentation
from sandboxspec.entrypoints.cli import (
    ExitCode,
    add_confirm_hash_argument,
    build_command_parser,
    run_cli,
    settings_bound,
)

logger = logging.getLogger(__name__)


@settings_bound
def main_plan(argv: Sequence[str] | None = None) -> int:
    """Print the reviewed host baseline plan."""
    app = bootstrap.current_app()
    parser = build_command_parser("platform.py plan")
    parser.parse_args(argv)
    service = bootstrap.build_host_baseline_service(app.settings, runner=app.runner)
    planned = service.plan()
    presentation.print_plan(
        planned.plan.title,
        planned.plan.body,
        digest=planned.plan.digest,
    )
    logger.info(
        "presented host baseline plan: changes=%d issues=%d",
        len(planned.changes),
        len(planned.issues),
    )
    return 0


@settings_bound
def main_check(argv: Sequence[str] | None = None) -> int:
    """Check the host baseline without mutation."""
    app = bootstrap.current_app()
    parser = build_command_parser("platform.py check")
    parser.parse_args(argv)
    service = bootstrap.build_host_baseline_service(app.settings, runner=app.runner)
    issues = service.check()
    logger.info("checked host baseline: issues=%d", len(issues))
    print(presentation.format_host_check_output(issues))
    if issues:
        return int(ExitCode.SECURITY_BLOCK)
    return 0


@settings_bound
def main_apply(argv: Sequence[str] | None = None) -> int:
    """Apply the reviewed host baseline after confirmation."""
    app = bootstrap.current_app()
    parser = build_command_parser("platform.py apply")
    add_confirm_hash_argument(parser)
    args = parser.parse_args(argv)
    service = bootstrap.build_host_baseline_service(app.settings, runner=app.runner)
    planned = service.plan()
    presentation.print_plan(
        planned.plan.title,
        planned.plan.body,
        digest=planned.plan.digest,
    )
    presentation.require_confirmation(
        digest=planned.plan.digest,
        provided_hash=args.confirm_hash,
        prompt="Apply these host-global Docker Sandboxes setting changes?",
        typed_value="apply-host-baseline",
    )
    result = service.apply(planned)
    logger.info(
        "applied host baseline: applied=%d skipped=%d",
        len(result.applied),
        len(result.skipped),
    )
    print(presentation.format_host_apply_output(result))
    if result.post_issues:
        return int(ExitCode.SECURITY_BLOCK)
    return 0


@settings_bound
def main(argv: Sequence[str] | None = None) -> int:
    """Dispatch host platform plan, check or apply."""
    parser = build_command_parser("platform.py")
    parser.add_argument("command", choices=["plan", "apply", "check"])
    add_confirm_hash_argument(parser)
    args = parser.parse_args(argv)
    if args.command == "plan":
        return main_plan([])
    if args.command == "check":
        return main_check([])
    return main_apply(["--confirm-hash", args.confirm_hash] if args.confirm_hash else [])


if __name__ == "__main__":
    raise SystemExit(run_cli(main))
