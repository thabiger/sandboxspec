"""Plan and create a commissioned, mountless project environment."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import argparse
from collections.abc import Sequence

from lib import cli
from lib import project as project_model
from lib.errors import Cancelled


def _context(project_name: str) -> project_model.ProjectContext:
    return project_model.load_context(
        project_name,
        root=cli.repo_root(),
        state=cli.build_state(),
        runner=cli.build_runner(),
    )


def main_plan(project_name: str) -> int:
    """Print the reviewed project provisioning plan."""
    plan = project_model.provision_plan(_context(project_name))
    cli.print_plan(plan.title, plan.body, digest=plan.digest)
    return 0


def main_apply(
    project_name: str,
    *,
    confirm_hash: str | None = None,
    native_plan_approved: bool = False,
    resume: bool = False,
) -> int:
    """Confirm and execute project provisioning."""
    plan = project_model.provision_plan(_context(project_name))
    cli.print_plan(plan.title, plan.body, digest=plan.digest)
    native_text = (
        "The reviewed native `sbx env create` plan is approved for this invocation."
        if native_plan_approved
        else "Native `sbx env create` will ask for its own plan approval."
    )
    cli.require_confirmation(
        digest=plan.digest,
        provided_hash=confirm_hash,
        prompt=f"Create and commission this mountless project environment? {native_text}",
        typed_value=project_name,
    )
    result = project_model.provision(
        _context(project_name),
        native_plan_approved=native_plan_approved,
        resume=resume,
    )
    print(f"\nProvisioned {project_name} ({result.sandbox_id}).")
    for finding in result.warnings:
        print(f"WARNING: {finding.display()}")
    if result.inherited_rule_ids:
        print("Inherited/kit policy rules observed (not owned): " + ", ".join(result.inherited_rule_ids))
    print("Live GUI and functional acceptance remain operator-run steps.")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Parse project provisioning arguments and dispatch."""
    parser = argparse.ArgumentParser(prog="provision.py")
    parser.add_argument("--project", default=cli.project_from_environment())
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
    if not args.project:
        raise Cancelled("PROJECT is required (for example: make provision PROJECT=demo-api)")
    if args.native_plan_approved and not args.confirm_hash:
        raise Cancelled("--native-plan-approved requires --confirm-hash for the reviewed plan")
    return main_apply(
        args.project,
        confirm_hash=args.confirm_hash,
        native_plan_approved=args.native_plan_approved,
        resume=args.resume,
    )


if __name__ == "__main__":
    raise SystemExit(cli.run_cli(main))
