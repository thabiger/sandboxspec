"""Plan and create a commissioned, mountless project environment."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import argparse
import json
import shutil
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from lib import cli, config, environment, guest, opencode, policy, security, settings
from lib.errors import Cancelled, ConfigError, ConflictError, SecurityBlock
from lib.runner import Runner, redact_text
from lib.state import StateStore, utc_now


@dataclass
class ProjectContext:
    root: Path
    platform: dict[str, Any]
    project: dict[str, Any]
    state: StateStore
    runner: Runner
    files: list[environment.NativeEnvFile]
    template: guest.TemplateChain
    composed: policy.ComposedRules
    secrets_catalog: dict[str, Any]
    opencode_config: dict[str, Any]
    security_issues: list[security.SecurityIssue]
    receipt: dict[str, Any] | None


def load_context(project_name: str) -> ProjectContext:
    root = cli.repo_root()
    platform = config.load_platform(root)
    project = config.load_project(root, project_name)
    state = cli.build_state()
    runner = cli.build_runner()
    files = environment.load_composition(root, project)
    template = guest.resolve_template(root, project["template"])
    composed = policy.compose_profiles(
        root,
        project["network"]["profiles"],
        project["network"]["allow"],
        project["network"]["deny"],
    )
    secrets_catalog = config.load_secrets_catalog(root)
    opencode_config = opencode.compose_config(
        root,
        project["opencode"]["files"],
        platform_endpoint=platform["inference"]["local"]["endpoint"],
        inference_mode=project["inference"]["mode"],
    )
    issues = security.check_composition_security(project, composed, secrets_catalog=secrets_catalog["catalog"])
    receipt = state.read_receipt(project["name"])
    return ProjectContext(
        root=root,
        platform=platform,
        project=project,
        state=state,
        runner=runner,
        files=files,
        template=template,
        composed=composed,
        secrets_catalog=secrets_catalog,
        opencode_config=opencode_config,
        security_issues=issues,
        receipt=receipt,
    )


def _native_plan(context: ProjectContext) -> tuple[list[str], str]:
    return environment.plan_environment(context.runner, context.files, context.project["name"])


def _native_rules(context: ProjectContext) -> list[policy.NativeRule]:
    return policy.load_native_rules(context.runner)


def _policy_plan(
    context: ProjectContext,
    native_rules: Sequence[policy.NativeRule],
) -> policy.PolicyPlan:
    owned = (context.receipt or {}).get("policy", {}).get("owned_rule_ids", [])
    return policy.plan_policy(
        sandbox=context.project["name"],
        desired=context.composed,
        native_rules=native_rules,
        owned_rule_ids=owned,
    )


def _plan_body(context: ProjectContext) -> tuple[str, str]:
    native_argv, native_output = _native_plan(context)
    native_rules = _native_rules(context)
    policy_plan = _policy_plan(context, native_rules)
    opencode_json = json.dumps(context.opencode_config, indent=2, sort_keys=True)
    project_path = context.root / "projects" / f"{context.project['name']}.yaml"
    lines = [
        f"Project: {context.project['name']}",
        f"Project file: {project_path} sha256={config.file_sha256(project_path)}",
        f"Template: {context.project['template']} (chain: {' -> '.join(context.template.order)})",
        "Native environment files:",
        *[f"  - {env.reference} sha256={env.sha256}" for env in context.files],
        "",
        "Native `sbx env plan` output:",
        native_output or "(no output)",
        "",
        "Guest packages: " + (", ".join(context.template.packages) or "(none)"),
        "Guest checks:",
        *[f"  - {' '.join(check['argv'])}" for check in context.template.checks],
        *(
            ["Guest recipes:", *[f"  - [{r['user']}] {' '.join(r['argv'])}" for r in context.template.recipes]]
            if context.template.recipes
            else []
        ),
        "",
        policy.format_policy_plan(policy_plan),
        "",
        f"OpenCode files: {', '.join(context.project['opencode']['files'])}",
        f"OpenCode composed JSON sha256={config.file_sha256_str(opencode_json)}",
        f"OpenCode connection strategy: {context.project['opencode']['connection']}",
        "",
        "Independent composition security assertions:",
        *(f"  ! [{issue.code}] {issue.message}" for issue in context.security_issues),
        *([] if context.security_issues else ["  = composition assertions passed"]),
        "",
        f"Existing sandbox: {'yes' if environment.find_sandbox(context.runner, context.project['name']) else 'no'}",
        f"Receipt: {'present' if context.receipt else 'absent'}",
    ]
    digest = cli.plan_hash(
        config.file_sha256(project_path),
        *(env.sha256 for env in context.files),
        native_output,
        policy.format_policy_plan(policy_plan),
        opencode_json,
        json.dumps(
            {
                "packages": context.template.packages,
                "checks": context.template.checks,
                "recipes": context.template.recipes,
            },
            sort_keys=True,
        ),
        "".join(f"{issue.code}:{issue.message}" for issue in context.security_issues),
    )
    return "\n".join(lines), digest


def main_plan(project_name: str) -> int:
    context = load_context(project_name)
    body, digest = _plan_body(context)
    cli.print_plan("Project provisioning plan", body, digest=digest)
    return 0


def _preflight_baseline(context: ProjectContext) -> None:
    metadata = settings.load_metadata(context.runner, settings.platform_keys(context.platform))
    issues = security.check_platform_assertions(context.platform, metadata)
    if issues:
        security.raise_for_issues(issues)


def _disk_preflight(context: ProjectContext) -> None:
    usage = shutil.disk_usage(context.state.root)
    free_gib = usage.free / (1024**3)
    if free_gib < 5:
        raise SecurityBlock(f"only {free_gib:.1f} GiB free; at least 5 GiB is required before provisioning")


def _init_workspace(context: ProjectContext) -> None:
    project = context.project
    workspace = project["workspace"]["directory"]
    git = project["workspace"]["git"]
    guest.run_guest(context.runner, project["name"], ["mkdir", "-p", workspace])
    if git["mode"] == "init":
        guest.run_guest(
            context.runner,
            project["name"],
            ["git", "-C", workspace, "init", "-b", git["branch"]],
        )
    elif git["mode"] == "clone":
        if not git.get("remote"):
            raise ConfigError("git clone mode requires workspace.git.remote")
        guest.run_guest(
            context.runner,
            project["name"],
            ["git", "clone", "--branch", git["branch"], git["remote"], workspace],
        )


def _deploy_config(context: ProjectContext) -> None:
    path = context.state.path("evidence", f"opencode-{context.project['name']}.json")
    opencode.write_composed_config(path, context.opencode_config)
    opencode.deploy_config(context.runner, context.project["name"], path, confirmed=True)


def _write_receipt(
    context: ProjectContext,
    *,
    sandbox_id: str,
    policy_result: policy.PolicyApplyResult | None,
    bootstrap: guest.BootstrapResult | None,
    status: str,
    adopted_rule_ids: Sequence[str] = (),
) -> None:
    opencode_hash = config.file_sha256_str(json.dumps(context.opencode_config, indent=2, sort_keys=True))
    receipt = {
        "schema_version": 1,
        "project": context.project["name"],
        "status": status,
        "updated_at": utc_now(),
        "config_hashes": {
            "project": config.file_sha256(context.root / "projects" / f"{context.project['name']}.yaml"),
            "environment": {env.reference: env.sha256 for env in context.files},
            "opencode": opencode_hash,
        },
        "sandbox": {"name": context.project["name"], "id": sandbox_id},
        "policy": {
            "owned_rule_ids": sorted(
                {
                    *((context.receipt or {}).get("policy", {}).get("owned_rule_ids", [])),
                    *(policy_result.added_rule_ids if policy_result else []),
                    *adopted_rule_ids,
                }
            ),
            "revoked_rule_ids": policy_result.revoked_rule_ids if policy_result else [],
        },
        "template": {
            "name": context.project["template"],
            "order": context.template.order,
            "packages": context.template.packages,
            "checks": bootstrap.checks if bootstrap else [],
        },
        "opencode": {
            "files": context.project["opencode"]["files"],
            "connection": context.project["opencode"]["connection"],
        },
        "connection": {
            "strategy": context.project["opencode"]["connection"],
            "host_port": context.project["opencode"].get("host_port"),
        },
        "inference": context.project["inference"],
        "notes": [
            "Native state is authoritative; this receipt records declared intent and ownership only.",
        ],
    }
    context.state.write_receipt(context.project["name"], receipt)


def main_apply(
    project_name: str,
    *,
    confirm_hash: str | None = None,
    native_plan_approved: bool = False,
    resume: bool = False,
) -> int:
    context = load_context(project_name)
    body, digest = _plan_body(context)
    cli.print_plan("Project provisioning plan", body, digest=digest)
    cli.require_confirmation(
        digest=digest,
        provided_hash=confirm_hash,
        prompt=(
            "Create and commission this mountless project environment? "
            "Native `sbx env create` will ask for its own plan approval."
        ),
        typed_value=project_name,
    )
    if context.security_issues:
        security.raise_for_issues(context.security_issues)
    _preflight_baseline(context)
    _disk_preflight(context)
    existing = environment.find_sandbox(context.runner, context.project["name"])
    if existing is not None and not resume:
        raise ConflictError(
            f"sandbox {project_name!r} already exists; use `make apply PROJECT={project_name}` "
            "for reconciliation, or `--resume` to finish commissioning an interrupted create"
        )
    if existing is None and resume:
        raise ConflictError(f"cannot resume: sandbox {project_name!r} does not exist")
    with context.state.lock(f"project-{project_name}"):
        context.state.journal("provision.start", {"project": project_name, "resume": resume})
        try:
            if not resume:
                environment.create_environment(
                    context.runner,
                    context.files,
                    project_name,
                    confirmed=True,
                    native_plan_approved=native_plan_approved,
                )
            info = environment.inspect_sandbox(context.runner, project_name)
            environment.assert_project_identity(info, context.project)
            native_rules = _native_rules(context)
            policy_plan = _policy_plan(context, native_rules)
            if policy_plan.conflicts:
                raise ConflictError("; ".join(policy_plan.conflicts))
            policy_result = (
                policy.apply_policy(context.runner, policy_plan, confirmed=bool(policy_plan.operations))
                if policy_plan.operations
                else None
            )
            native_after_policy = (
                policy_result.native_rules if policy_result else policy.load_native_rules(context.runner)
            )
            adopted_rule_ids: list[str] = []
            if resume and context.receipt is None:
                adopted_rule_ids = policy.matching_owned_rule_ids(native_after_policy, context.composed, project_name)
            bootstrap = guest.bootstrap_guest(context.runner, project_name, context.template, confirmed=True)
            _init_workspace(context)
            _deploy_config(context)
            violations = policy.verify_policy(context.runner, project_name, context.composed)
            if violations:
                raise SecurityBlock(
                    "effective policy verification failed:\n" + "\n".join(violation.reason for violation in violations)
                )
            _write_receipt(
                context,
                sandbox_id=info.id,
                policy_result=policy_result,
                bootstrap=bootstrap,
                status="commissioned",
                adopted_rule_ids=adopted_rule_ids,
            )
            context.state.journal("provision.complete", {"project": project_name, "sandbox_id": info.id})
            print(f"\nProvisioned {project_name} ({info.id}).")
            print("Live GUI and functional acceptance remain operator-run steps.")
            return 0
        except Exception as exc:
            context.state.journal(
                "provision.failed",
                {"project": project_name, "error": redact_text(str(exc))},
            )
            raise


def main(argv: Sequence[str] | None = None) -> int:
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
