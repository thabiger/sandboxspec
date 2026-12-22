"""Plan and create a commissioned project environment."""

from __future__ import annotations

import argparse
import logging
from collections.abc import Sequence

from sandboxspec import bootstrap
from sandboxspec.domain.errors import Cancelled
from sandboxspec.entrypoints import presentation
from sandboxspec.entrypoints.cli import run_cli, settings_bound

logger = logging.getLogger(__name__)


@settings_bound
def main_plan(project_name: str | None = None) -> int:
    """Print the reviewed project provisioning plan."""
    app = bootstrap.current_app()
    context = app.project_context(project_name)
    service = bootstrap.build_provision_project_service(context)
    plan = presentation.build_provision_plan(service.plan(context))
    presentation.print_plan(plan.title, plan.body, digest=plan.digest)
    logger.info("presented provisioning plan: project=%s", context.project.name)
    return 0


@settings_bound
def main_apply(
    project_name: str | None = None,
    *,
    confirm_hash: str | None = None,
    native_plan_approved: bool = False,
    resume: bool = False,
) -> int:
    """Confirm and execute project provisioning."""
    app = bootstrap.current_app()
    context = app.project_context(project_name)
    name = context.project.name
    service = bootstrap.build_provision_project_service(context)
    plan = presentation.build_provision_plan(service.plan(context))
    presentation.print_plan(plan.title, plan.body, digest=plan.digest)
    native_text = (
        "The reviewed native `sbx env create` plan is approved for this invocation."
        if native_plan_approved
        else "Native `sbx env create` will ask for its own plan approval."
    )
    mount = context.project.workspace.mount
    environment_kind = "host-mounted" if mount == "host" else "mountless"
    presentation.require_confirmation(
        digest=plan.digest,
        provided_hash=confirm_hash,
        prompt=f"Create and commission this {environment_kind} project environment? {native_text}",
        typed_value=name,
    )
    result = service.provision(
        context,
        native_plan_approved=native_plan_approved,
        resume=resume,
    )
    logger.info("provision command completed: project=%s sandbox_id=%s", name, result.sandbox_id)
    print(f"\nProvisioned {name} ({result.sandbox_id}).")
    for finding in result.warnings:
        print(f"WARNING: {finding.display()}")
    if result.inherited_rule_ids:
        print(
            "Inherited/kit policy rules observed (not owned): "
            + ", ".join(result.inherited_rule_ids)
        )
    print("Live GUI and functional acceptance remain operator-run steps.")
    return 0


@settings_bound
def main(argv: Sequence[str] | None = None) -> int:
    """Parse project provisioning arguments and dispatch."""
    app = bootstrap.current_app()
    parser = argparse.ArgumentParser(prog="provision.py")
    parser.add_argument("--project", default=app.project_from_environment())
    parser.add_argument("--confirm-hash")
    parser.add_argument(
        "--native-plan-approved",
        action="store_true",
        help="pass --force to the reviewed native env create plan (requires --confirm-hash)",
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help="finish commissioning an existing interruptedly-created sandbox",
    )
    args = parser.parse_args(argv)
    if args.native_plan_approved and not args.confirm_hash:
        raise Cancelled("--native-plan-approved requires --confirm-hash for the reviewed plan")
    return main_apply(
        args.project,
        confirm_hash=args.confirm_hash,
        native_plan_approved=args.native_plan_approved,
        resume=args.resume,
    )


if __name__ == "__main__":
    raise SystemExit(run_cli(main))
