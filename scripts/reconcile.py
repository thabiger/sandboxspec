"""Reconcile supported mutable changes for an existing project environment."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import argparse
from collections.abc import Sequence

from lib import cli
from lib import project as project_model
from lib.errors import Cancelled, ConflictError


def _context(project_name: str) -> project_model.ProjectContext:
    return project_model.load_context(
        project_name,
        root=cli.repo_root(),
        state=cli.build_state(),
        runner=cli.build_runner(),
    )


def main_apply(project_name: str, *, confirm_hash: str | None = None) -> int:
    """Confirm and apply supported mutable project changes."""
    context = _context(project_name)
    plan, reasons = project_model.reconcile_plan(context)
    cli.print_plan(plan.title, plan.body, digest=plan.digest)
    cli.require_confirmation(
        digest=plan.digest,
        provided_hash=confirm_hash,
        prompt="Apply these supported mutable project changes?",
        typed_value=project_name,
    )
    if reasons:
        raise ConflictError(
            "recreation/migration is required; run a verified backup, restore to a new name, "
            "and remove the old environment only after explicit approval"
        )
    result = project_model.reconcile(context)
    print(f"\nReconciled supported mutable changes for {project_name}.")
    for finding in result.warnings:
        print(f"WARNING: {finding.display()}")
    if result.inherited_rule_ids:
        print("Inherited/kit policy rules observed (not owned): " + ", ".join(result.inherited_rule_ids))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Parse reconciliation arguments and dispatch."""
    parser = argparse.ArgumentParser(prog="reconcile.py")
    parser.add_argument("--project", default=cli.project_from_environment())
    parser.add_argument("--confirm-hash")
    args = parser.parse_args(argv)
    if not args.project:
        raise Cancelled("PROJECT is required")
    return main_apply(args.project, confirm_hash=args.confirm_hash)


if __name__ == "__main__":
    raise SystemExit(cli.run_cli(main))
