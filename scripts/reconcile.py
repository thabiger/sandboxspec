"""Reconcile supported mutable changes for an existing project environment."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import argparse
import json
from collections.abc import Sequence
from typing import Any

from lib import cli, config, environment, guest, policy, security, settings
from lib.errors import Cancelled, ConflictError
from lib.state import utc_now
from scripts import provision


def _receipt_hashes(context: provision.ProjectContext) -> dict[str, Any]:
    return (context.receipt or {}).get("config_hashes", {})


def _recreation_reasons(context: provision.ProjectContext) -> list[str]:
    reasons: list[str] = []
    receipt = context.receipt or {}
    hashes = receipt.get("config_hashes", {})
    env_hashes = {env.reference: env.sha256 for env in context.files}
    if hashes.get("environment") != env_hashes:
        reasons.append("native environment layers changed (creation-time options or ports)")
    if not receipt:
        reasons.append("no ownership receipt exists for this sandbox")
    received_project = context.receipt or {}
    if received_project.get("inference") != context.project["inference"]:
        reasons.append("inference mode changed; review policy and recreate if credential scope changed")
    if received_project.get("connection") != {
        "strategy": context.project["opencode"]["connection"],
        "host_port": context.project["opencode"].get("host_port"),
    }:
        reasons.append("OpenCode connection strategy or host port changed")
    return reasons


def _plan_body(context: provision.ProjectContext) -> tuple[str, str, list[str]]:
    info = environment.inspect_sandbox(context.runner, context.project["name"])
    environment.assert_project_identity(
        info,
        context.project,
        expected_id=(context.receipt or {}).get("sandbox", {}).get("id"),
    )
    native_rules = policy.load_native_rules(context.runner)
    policy_plan = provision._policy_plan(context, native_rules)  # noqa: SLF001 - shared plan helper
    opencode_json = json.dumps(context.opencode_config, indent=2, sort_keys=True)
    reasons = _recreation_reasons(context)
    body = "\n".join(
        [
            f"Reconcile project: {context.project['name']} ({info.id})",
            f"Sandbox state: {info.state}",
            "",
            *(
                ["Recreation/migration required:", *[f"  ! {reason}" for reason in reasons]]
                if reasons
                else ["No recreation-required difference detected for supported mutable changes."]
            ),
            "",
            policy.format_policy_plan(policy_plan),
            "",
            f"OpenCode composed JSON sha256={config.file_sha256_str(opencode_json)}",
            "Guest template packages: " + (", ".join(context.template.packages) or "(none)"),
            "",
            "This command never runs `sbx env rm` followed by create.",
        ]
    )
    digest = cli.plan_hash(
        config.file_sha256(context.root / "projects" / f"{context.project['name']}.yaml"),
        *(env.sha256 for env in context.files),
        policy.format_policy_plan(policy_plan),
        opencode_json,
        "".join(reasons),
    )
    return body, digest, reasons


def main_apply(project_name: str, *, confirm_hash: str | None = None) -> int:
    context = provision.load_context(project_name)
    if environment.find_sandbox(context.runner, project_name) is None:
        raise ConflictError(f"sandbox {project_name!r} does not exist; use `make provision PROJECT={project_name}`")
    body, digest, reasons = _plan_body(context)
    cli.print_plan("Project reconciliation plan", body, digest=digest)
    cli.require_confirmation(
        digest=digest,
        provided_hash=confirm_hash,
        prompt="Apply these supported mutable project changes?",
        typed_value=project_name,
    )
    if reasons:
        raise ConflictError(
            "recreation/migration is required; run a verified backup, restore to a new name, "
            "and remove the old environment only after explicit approval"
        )
    if context.security_issues:
        security.raise_for_issues(context.security_issues)
    metadata = settings.load_metadata(context.runner, settings.platform_keys(context.platform))
    security.raise_for_issues(security.check_platform_assertions(context.platform, metadata))
    with context.state.lock(f"project-{project_name}"):
        native_rules = policy.load_native_rules(context.runner)
        policy_plan = provision._policy_plan(context, native_rules)  # noqa: SLF001
        policy_result = (
            policy.apply_policy(context.runner, policy_plan, confirmed=bool(policy_plan.operations))
            if policy_plan.operations
            else None
        )
        bootstrap = guest.bootstrap_guest(context.runner, project_name, context.template, confirmed=True)
        provision._deploy_config(context)  # noqa: SLF001 - shared trusted operation
        violations = policy.verify_policy(context.runner, project_name, context.composed)
        if violations:
            raise ConflictError(
                "effective policy verification failed:\n" + "\n".join(violation.reason for violation in violations)
            )
        native_after = policy_result.native_rules if policy_result else policy.load_native_rules(context.runner)
        adopted_rule_ids = policy.matching_owned_rule_ids(native_after, context.composed, project_name)
        receipt = dict(context.receipt or {})
        receipt.update(
            {
                "schema_version": 1,
                "project": project_name,
                "status": "reconciled",
                "updated_at": utc_now(),
                "config_hashes": {
                    "project": config.file_sha256(context.root / "projects" / f"{project_name}.yaml"),
                    "environment": {env.reference: env.sha256 for env in context.files},
                    "opencode": config.file_sha256_str(json.dumps(context.opencode_config, indent=2, sort_keys=True)),
                },
                "policy": {
                    "owned_rule_ids": sorted(
                        {
                            *((context.receipt or {}).get("policy", {}).get("owned_rule_ids", [])),
                            *(policy_result.added_rule_ids if policy_result else []),
                            *adopted_rule_ids,
                        }
                        - set(policy_result.revoked_rule_ids if policy_result else [])
                    )
                },
                "template": {
                    "name": context.project["template"],
                    "order": context.template.order,
                    "packages": context.template.packages,
                    "checks": bootstrap.checks,
                },
            }
        )
        context.state.write_receipt(project_name, receipt)
        context.state.journal("reconcile.complete", {"project": project_name})
    print(f"\nReconciled supported mutable changes for {project_name}.")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="reconcile.py")
    parser.add_argument("--project", default=cli.project_from_environment())
    parser.add_argument("--confirm-hash")
    args = parser.parse_args(argv)
    if not args.project:
        raise Cancelled("PROJECT is required")
    return main_apply(args.project, confirm_hash=args.confirm_hash)


if __name__ == "__main__":
    raise SystemExit(cli.run_cli(main))
