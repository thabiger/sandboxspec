"""Reusable project planning, provisioning, reconciliation and receipts.

Scripts provide presentation, confirmation and exit status. Typed project
context loading and receipt persistence live in :mod:`sandboxspec.services`;
this module keeps compatibility wrappers for legacy callers until the final
workflow extraction.
"""

from __future__ import annotations

import json
import logging
import shutil
from dataclasses import dataclass, field
from pathlib import Path

from sandboxspec import config
from sandboxspec.adapters import catalog_repository, config_files
from sandboxspec.adapters.opencode_store import OpenCodeStore, write_composed_config
from sandboxspec.adapters.sbx_environment import SbxEnvironmentGateway
from sandboxspec.adapters.sbx_guest import SbxGuestGateway
from sandboxspec.adapters.sbx_policy import SbxPolicyGateway
from sandboxspec.adapters.sbx_settings import SbxSettingsGateway
from sandboxspec.domain import environment as environment_domain
from sandboxspec.domain import network as network_domain
from sandboxspec.domain import plan as plan_model
from sandboxspec.domain import security as security_domain
from sandboxspec.domain import settings as settings_domain
from sandboxspec.domain.errors import ConfigError, ConflictError, SecurityBlock
from sandboxspec.domain.guardrails import GuardrailFinding
from sandboxspec.domain.project import receipt_owned_rule_ids, receipt_sandbox_id
from sandboxspec.domain.secrets import redact_text
from sandboxspec.domain.templates import BootstrapResult
from sandboxspec.entrypoints.presentation import format_policy_plan
from sandboxspec.services import policy_reconciliation
from sandboxspec.services import project_context as context_service
from sandboxspec.services.guest_bootstrap import GuestBootstrapService
from sandboxspec.services.ports import CommandRunner, StateRepository
from sandboxspec.services.project_context import (
    ProjectContext,
    ProjectContextPorts,
    ProjectContextService,
    kits_fingerprint,
    recreation_reasons,
    template_fingerprint,
    warnings_fingerprint,
)
from sandboxspec.services.receipts import (
    ProvisionReceiptRequest,
    ReceiptService,
    ReconcileReceiptRequest,
)

MIN_FREE_DISK_GIB = 5
logger = logging.getLogger(__name__)


@dataclass
class ProvisionResult:
    """Result of a successful project provision and commission."""

    sandbox_id: str
    policy_result: network_domain.PolicyApplyResult | None
    bootstrap: BootstrapResult
    adopted_rule_ids: list[str] = field(default_factory=list)
    status: str = "commissioned"
    warnings: list[GuardrailFinding] = field(default_factory=list)
    inherited_rule_ids: list[str] = field(default_factory=list)


@dataclass
class ReconcileResult:
    """Result of a successful mutable project reconciliation."""

    sandbox_id: str
    policy_result: network_domain.PolicyApplyResult | None
    bootstrap: BootstrapResult
    adopted_rule_ids: list[str] = field(default_factory=list)
    status: str = "reconciled"
    warnings: list[GuardrailFinding] = field(default_factory=list)
    inherited_rule_ids: list[str] = field(default_factory=list)


def project_path(context: ProjectContext) -> Path:
    """Return the legacy or project-owned composition file path."""
    return context_service.project_path(context)


def opencode_json(context: ProjectContext) -> str:
    """Return the canonical serialized composed OpenCode config."""
    return context_service.opencode_json(context)


def config_hashes(context: ProjectContext) -> dict[str, object]:
    """Return hashes for all resolved project configuration inputs."""
    return context_service.config_hashes(context, config_files.ConfigFileHasher())


def project_source(context: ProjectContext) -> dict[str, str]:
    """Return provenance for the project-owned or legacy configuration."""
    return context_service.project_source(context)


def load_context(
    project_name: str | None,
    *,
    root: Path,
    state: StateRepository,
    runner: CommandRunner,
    project_root: Path | None = None,
) -> ProjectContext:
    """Load all trusted project inputs and the current receipt."""
    repository = catalog_repository.CatalogRepository(root, settings=config.current_settings())
    service = ProjectContextService(
        root=Path(root),
        ports=ProjectContextPorts(
            catalog=repository,
            environment=SbxEnvironmentGateway(runner, catalog=repository),
            opencode_store=OpenCodeStore(repository),
            state=state,
            runner=runner,
        ),
    )
    context = service.load(project_name, project_root=project_root)
    logger.info(
        "loaded project context: project=%s mode=%s root=%s receipt=%s",
        context.project.name,
        context.mode,
        context.source.project_root,
        "present" if context.receipt else "absent",
    )
    return context


def native_plan(context: ProjectContext) -> tuple[list[str], str]:
    """Run the read-only native environment plan for a project."""
    return SbxEnvironmentGateway(context.runner).plan_environment(
        context.files, context.project.name
    )


def native_rules(context: ProjectContext) -> list[network_domain.NativeRule]:
    """Load native network rules for policy planning."""
    return SbxPolicyGateway(context.runner).list_rules()


def policy_plan(
    context: ProjectContext,
    native: list[network_domain.NativeRule] | None = None,
) -> network_domain.PolicyPlan:
    """Build a policy plan using optional preloaded native rules."""
    rules = native if native is not None else native_rules(context)
    return context_service.policy_plan(context, rules)


def _format_warnings(warnings: tuple[GuardrailFinding, ...] | list[GuardrailFinding]) -> list[str]:
    if not warnings:
        return ["Risk warnings: (none)"]
    return ["Risk warnings:", *[f"  WARN {finding.display()}" for finding in warnings]]


def _format_declared_kits(context: ProjectContext) -> list[str]:
    declarations = environment_domain.declared_kits(context.files)
    if not declarations:
        return ["Declared kits: (none)"]
    lines = ["Declared kits:"]
    for item in declarations:
        rendered = json.dumps(item["entries"], sort_keys=True, default=str)
        lines.append(f"  - {item['environment_file']}: {rendered}")
    return lines


def _format_workspace_contract(context: ProjectContext) -> list[str]:
    workspace = context.project.workspace
    if workspace.mount == "host":
        return [
            f"Workspace mount: host ({workspace.directory})",
            "  WARN host-mounted workspace: the guest agent can modify host project files; "
            "backups skip source and restore is unavailable",
        ]
    return [f"Workspace mount: mountless ({workspace.directory})"]


def _display_local_endpoint(context: ProjectContext) -> str:
    if context.local_endpoint is None:
        return "(not configured)"
    resolution = context.variable_resolutions.get("project.inference.local.endpoint")
    if resolution is not None:
        return resolution.display()
    return context.local_endpoint


def provision_plan(context: ProjectContext) -> plan_model.Plan:
    """Build the reviewed project provisioning plan."""
    _native_argv, native_output = native_plan(context)
    planned_policy = policy_plan(context)
    composed = opencode_json(context)
    project_file = project_path(context)
    existing_sandbox = SbxEnvironmentGateway(context.runner).find_sandbox(context.project.name)
    lines = [
        f"Project: {context.project.name}",
        f"Project file: {project_file} sha256={config_files.file_sha256(project_file)}",
        f"Guardrail mode: {context.mode}",
        *_format_workspace_contract(context),
        *_format_warnings(context.warnings),
        *_format_declared_kits(context),
        f"Template: {context.project.template} (chain: {' -> '.join(context.template.order)})",
        "Native environment files:",
        *[f"  - {env.reference} sha256={env.sha256}" for env in context.files],
        "",
        "Native `sbx env plan` output:",
        native_output or "(no output)",
        "",
        "Guest packages: " + (", ".join(context.template.packages) or "(none)"),
        "Guest checks:",
        *[f"  - {' '.join(check.argv)}" for check in context.template.checks],
        *(
            [
                "Guest recipes:",
                *[
                    f"  - [{recipe.user}] {' '.join(recipe.argv)}"
                    for recipe in context.template.recipes
                ],
            ]
            if context.template.recipes
            else []
        ),
        "",
        format_policy_plan(planned_policy),
        "",
        f"OpenCode files: {', '.join(context.project.opencode.files)}",
        f"OpenCode composed JSON sha256={config_files.file_sha256_str(composed)}",
        f"OpenCode connection strategy: {context.project.opencode.connection}",
        *[
            f"  local provider baseURL: {_display_local_endpoint(context)}",
        ],
        "",
        "Inference:",
        f"  mode: {context.project.inference.mode}",
        "  allow_hosted_data_transfer: "
        f"{str(context.project.inference.allow_hosted_data_transfer).lower()}",
        *(
            [
                f"  local endpoint: {context.local_endpoint}",
                *(
                    [
                        "    template: "
                        f"{context.variable_resolutions['project.inference.local.endpoint'].template}",
                    ]
                    if "project.inference.local.endpoint" in context.variable_resolutions
                    else []
                ),
            ]
            if context.local_endpoint
            else ["  local endpoint: (not configured)"]
        ),
        *(
            [
                "Resolved sbxenv variables:",
                *[
                    f"  {where}: {resolution.display()}"
                    for where, resolution in context.composed.resolutions
                ],
                *[
                    f"  {where}: {resolution.display()}"
                    for where, resolution in context.variable_resolutions.items()
                    if where != "project.inference.local.endpoint"
                ],
            ]
            if (context.composed.resolutions or context.variable_resolutions)
            else []
        ),
        "",
        "Independent composition security assertions:",
        *(f"  ! [{issue.code}] {issue.message}" for issue in context.security_issues),
        *([] if context.security_issues else ["  = composition assertions passed"]),
        "",
        f"Existing sandbox: {'yes' if existing_sandbox else 'no'}",
        f"Receipt: {'present' if context.receipt else 'absent'}",
    ]
    plan = plan_model.Plan.build(
        "Project provisioning plan",
        lines,
        config_files.file_sha256(project_file),
        *(env.sha256 for env in context.files),
        native_output,
        format_policy_plan(planned_policy),
        composed,
        template_fingerprint(context),
        "".join(f"{issue.code}:{issue.message}" for issue in context.security_issues),
        context.mode,
        kits_fingerprint(context),
        warnings_fingerprint(context.warnings),
    )
    logger.info(
        "built provisioning plan: project=%s digest=%s",
        context.project.name,
        plan.digest,
    )
    return plan


def reconcile_plan(context: ProjectContext) -> tuple[plan_model.Plan, list[str]]:
    """Build the reviewed mutable reconciliation plan and reasons."""
    info = SbxEnvironmentGateway(context.runner).inspect_sandbox(context.project.name)
    inspection_warnings = environment_domain.assert_project_identity(
        info,
        context.project,
        expected_id=receipt_sandbox_id(context.receipt),
        mode=context.mode,
    )
    warnings = [*context.warnings, *inspection_warnings]
    planned_policy = policy_plan(context)
    composed = opencode_json(context)
    reasons = recreation_reasons(context)
    lines = [
        f"Reconcile project: {context.project.name} ({info.id})",
        f"Sandbox state: {info.state}",
        f"Guardrail mode: {context.mode}",
        *_format_workspace_contract(context),
        *_format_warnings(warnings),
        *_format_declared_kits(context),
        "",
        *(
            ["Recreation/migration required:", *[f"  ! {reason}" for reason in reasons]]
            if reasons
            else ["No recreation-required difference detected for supported mutable changes."]
        ),
        "",
        format_policy_plan(planned_policy),
        "",
        f"OpenCode composed JSON sha256={config_files.file_sha256_str(composed)}",
        "Guest template packages: " + (", ".join(context.template.packages) or "(none)"),
        "",
        "This command never runs `sbx env rm` followed by create.",
    ]
    plan = plan_model.Plan.build(
        "Project reconciliation plan",
        lines,
        config_files.file_sha256(project_path(context)),
        *(env.sha256 for env in context.files),
        format_policy_plan(planned_policy),
        composed,
        template_fingerprint(context),
        "".join(reasons),
        context.mode,
        kits_fingerprint(context),
        warnings_fingerprint(warnings),
    )
    logger.info(
        "built reconciliation plan: project=%s digest=%s reasons=%d",
        context.project.name,
        plan.digest,
        len(reasons),
    )
    return plan, reasons


def _preflight_baseline(context: ProjectContext) -> None:
    metadata = SbxSettingsGateway(context.runner).load_metadata(
        settings_domain.platform_keys(context.platform)
    )
    security_domain.raise_for_issues(
        security_domain.check_platform_assertions(context.platform, metadata)
    )


def _disk_preflight(context: ProjectContext) -> None:
    usage = shutil.disk_usage(context.state.root)
    free_gib = usage.free / (1024**3)
    if free_gib < MIN_FREE_DISK_GIB:
        raise SecurityBlock(
            f"only {free_gib:.1f} GiB free; at least {MIN_FREE_DISK_GIB} GiB "
            "is required before provisioning"
        )


def _workspace_preflight(context: ProjectContext) -> None:
    workspace = context.project.workspace
    if workspace.mount != "host":
        return
    root = Path(workspace.directory)
    if not root.is_dir():
        raise SecurityBlock(
            f"host-mounted project root does not exist or is not a directory: {root}"
        )
    resolved = root.resolve()
    if resolved != root or resolved in {Path("/"), Path.home().resolve()}:
        raise SecurityBlock(f"host-mounted workspace path is not a safe project root: {root}")


def preflight(context: ProjectContext) -> None:
    """Run security, workspace, host baseline and disk preflight checks."""
    if context.security_issues:
        security_domain.raise_for_issues(context.security_issues)
    _workspace_preflight(context)
    _preflight_baseline(context)
    _disk_preflight(context)


def _init_workspace(context: ProjectContext) -> None:
    project = context.project
    workspace_spec = project.workspace
    if workspace_spec.mount == "host":
        # The host project root is authoritative source; never initialize or
        # clone into it from the guest.
        return
    workspace = workspace_spec.directory
    git = workspace_spec.git
    gateway = SbxGuestGateway(context.runner)
    gateway.run(project.name, ["mkdir", "-p", workspace])
    if git.mode == "init":
        gateway.run(
            project.name,
            ["git", "-C", workspace, "init", "-b", git.branch],
        )
    elif git.mode == "clone":
        if not git.remote:
            raise ConfigError("git clone mode requires workspace.git.remote")
        gateway.run(
            project.name,
            ["git", "clone", "--branch", git.branch, git.remote, workspace],
        )


def deploy_config(context: ProjectContext) -> None:
    """Write and deploy the reviewed OpenCode config to the project guest."""
    path = context.state.path("evidence", f"opencode-{context.project.name}.json")
    write_composed_config(path, context.opencode_config)
    SbxGuestGateway(context.runner).deploy_opencode_config(context.project.name, path)
    logger.info("deployed OpenCode config for project %s", context.project.name)


def write_receipt(
    context: ProjectContext,
    *,
    sandbox_id: str,
    policy_result: network_domain.PolicyApplyResult | None,
    bootstrap: BootstrapResult | None,
    status: str,
    adopted_rule_ids: tuple[str, ...] = (),
    warnings: list[GuardrailFinding] | None = None,
) -> None:
    """Persist project intent, identity, ownership, kits, mode and config hashes."""
    ReceiptService(context.state, config_files.ConfigFileHasher()).write_commissioned(
        context,
        request=ProvisionReceiptRequest(
            sandbox_id=sandbox_id,
            policy_result=policy_result,
            bootstrap=bootstrap,
            status=status,
            adopted_rule_ids=adopted_rule_ids,
            warnings=None if warnings is None else tuple(warnings),
        ),
    )
    logger.info(
        "wrote receipt: project=%s status=%s sandbox_id=%s",
        context.project.name,
        status,
        sandbox_id,
    )


def _adopted_rule_ids(
    context: ProjectContext,
    native_after: list[network_domain.NativeRule],
    *,
    only_without_receipt: bool,
) -> list[str]:
    if only_without_receipt and context.receipt is not None:
        return []
    return network_domain.matching_owned_rule_ids(
        native_after, context.composed, context.project.name
    )


def provision(
    context: ProjectContext,
    *,
    native_plan_approved: bool = False,
    resume: bool = False,
) -> ProvisionResult:
    """Create and commission a project after plan approval.

    Runs security, workspace, baseline and disk preflight, takes the
    per-project lock, and (unless resuming) delegates creation to native
    ``sbx env create``. It then inspects the reviewed workspace contract and
    identity, applies scoped policy, bootstraps the guest, initializes Git for
    mountless projects, deploys OpenCode JSON and writes a receipt.

    This function never deletes a failed VM. The caller is responsible for the
    reviewed plan confirmation and for a separate explicit removal decision.

    Args:
        context: Fully loaded project context.
        native_plan_approved: Use native ``--force`` only after the reviewed
            native environment plan has been approved.
        resume: Continue commissioning an existing interrupted create.

    Returns:
        Successful provision result including sandbox ID and policy ownership.

    Raises:
        SecurityBlock: Preflight or effective security verification failed.
        ConflictError: The sandbox exists unexpectedly or policy conflicts.
    """
    preflight(context)
    environment_gateway = SbxEnvironmentGateway(context.runner)
    existing = environment_gateway.find_sandbox(context.project.name)
    if existing is not None and not resume:
        raise ConflictError(
            f"sandbox {context.project.name!r} already exists; use reconciliation, "
            "or `--resume` to finish commissioning an interrupted create"
        )
    if existing is None and resume:
        raise ConflictError(f"cannot resume: sandbox {context.project.name!r} does not exist")
    logger.info("provisioning project %s (resume=%s)", context.project.name, resume)
    with context.state.lock(f"project-{context.project.name}"):
        context.state.journal(
            "provision.start", {"project": context.project.name, "resume": resume}
        )
        try:
            creation_warnings: list[GuardrailFinding] = []
            if not resume:
                creation_warnings = environment_gateway.create_environment(
                    context.files,
                    context.project.name,
                    confirmed=True,
                    native_plan_approved=native_plan_approved,
                    mode=context.mode,
                    workspace=context.project.workspace,
                )
            info = environment_gateway.inspect_sandbox(context.project.name)
            inspection_warnings = environment_domain.assert_project_identity(
                info, context.project, mode=context.mode
            )
            warnings = [*context.warnings, *creation_warnings, *inspection_warnings]
            policy_service = policy_reconciliation.PolicyReconciliationService(
                SbxPolicyGateway(context.runner)
            )
            planned_policy = policy_plan(context)
            if planned_policy.conflicts:
                raise ConflictError("; ".join(planned_policy.conflicts))
            inherited_rule_ids = [rule.id for rule in planned_policy.inherited]
            policy_result = (
                policy_service.apply_policy(planned_policy) if planned_policy.operations else None
            )
            native_after = (
                policy_result.native_rules if policy_result else policy_service.load_native_rules()
            )
            adopted = _adopted_rule_ids(context, native_after, only_without_receipt=True)
            bootstrap = GuestBootstrapService(SbxGuestGateway(context.runner)).bootstrap_guest(
                context.project.name, context.template
            )
            _init_workspace(context)
            deploy_config(context)
            violations = policy_service.verify_policy(context.project.name, context.composed)
            if violations:
                raise SecurityBlock(
                    "effective policy verification failed:\n"
                    + "\n".join(violation.reason for violation in violations)
                )
            write_receipt(
                context,
                sandbox_id=info.id,
                policy_result=policy_result,
                bootstrap=bootstrap,
                status="commissioned",
                adopted_rule_ids=tuple(adopted),
                warnings=warnings,
            )
            context.state.journal(
                "provision.complete", {"project": context.project.name, "sandbox_id": info.id}
            )
            logger.info("provisioned project %s sandbox_id=%s", context.project.name, info.id)
            return ProvisionResult(
                sandbox_id=info.id,
                policy_result=policy_result,
                bootstrap=bootstrap,
                adopted_rule_ids=adopted,
                warnings=warnings,
                inherited_rule_ids=inherited_rule_ids,
            )
        except Exception as exc:
            error_text = redact_text(str(exc))
            context.state.journal(
                "provision.failed",
                {"project": context.project.name, "error": error_text},
            )
            logger.info("provision failed: project=%s error=%s", context.project.name, error_text)
            raise


def reconcile(context: ProjectContext) -> ReconcileResult:
    """Apply supported mutable changes to an existing project.

    Refuses recreation-required changes. Supported mutable work includes scoped
    policy reconciliation, guest package/recipe bootstrap and OpenCode config
    deployment. Effective policy is rechecked and the ownership receipt is
    updated; this function never runs ``sbx env rm`` followed by create.

    Args:
        context: Fully loaded existing project context.

    Returns:
        Reconciliation result with sandbox ID and policy ownership.

    Raises:
        ConflictError: The project requires recreation, has no sandbox, or
            effective policy verification failed.
        SecurityBlock: Preflight or host baseline checks failed.
    """
    preflight(context)
    environment_gateway = SbxEnvironmentGateway(context.runner)
    if environment_gateway.find_sandbox(context.project.name) is None:
        raise ConflictError(f"sandbox {context.project.name!r} does not exist")
    reasons = recreation_reasons(context)
    if reasons:
        raise ConflictError(
            "recreation/migration is required; run a verified backup, restore to a new name, "
            "and remove the old environment only after explicit approval"
        )
    logger.info("reconciling project %s", context.project.name)
    with context.state.lock(f"project-{context.project.name}"):
        info = environment_gateway.inspect_sandbox(context.project.name)
        inspection_warnings = environment_domain.assert_project_identity(
            info,
            context.project,
            expected_id=receipt_sandbox_id(context.receipt),
            mode=context.mode,
        )
        warnings = [*context.warnings, *inspection_warnings]
        policy_service = policy_reconciliation.PolicyReconciliationService(
            SbxPolicyGateway(context.runner)
        )
        planned_policy = policy_plan(context)
        if planned_policy.conflicts:
            raise ConflictError("; ".join(planned_policy.conflicts))
        inherited_rule_ids = [rule.id for rule in planned_policy.inherited]
        policy_result = (
            policy_service.apply_policy(planned_policy) if planned_policy.operations else None
        )
        bootstrap = GuestBootstrapService(SbxGuestGateway(context.runner)).bootstrap_guest(
            context.project.name, context.template
        )
        deploy_config(context)
        violations = policy_service.verify_policy(context.project.name, context.composed)
        if violations:
            raise ConflictError(
                "effective policy verification failed:\n"
                + "\n".join(violation.reason for violation in violations)
            )
        native_after = (
            policy_result.native_rules if policy_result else policy_service.load_native_rules()
        )
        adopted = network_domain.matching_owned_rule_ids(
            native_after, context.composed, context.project.name
        )
        ReceiptService(context.state, config_files.ConfigFileHasher()).write_reconciled(
            context,
            request=ReconcileReceiptRequest(
                policy_result=policy_result,
                bootstrap=bootstrap,
                adopted_rule_ids=tuple(adopted),
                warnings=tuple(warnings),
            ),
        )
        context.state.journal("reconcile.complete", {"project": context.project.name})
        logger.info("reconciled project %s sandbox_id=%s", context.project.name, info.id)
        return ReconcileResult(
            sandbox_id=info.id,
            policy_result=policy_result,
            bootstrap=bootstrap,
            adopted_rule_ids=adopted,
            warnings=warnings,
            inherited_rule_ids=inherited_rule_ids,
        )


__all__ = [
    "ProjectContext",
    "ProjectContextPorts",
    "ProjectContextService",
    "ProvisionResult",
    "ReconcileResult",
    "config_hashes",
    "deploy_config",
    "kits_fingerprint",
    "load_context",
    "native_plan",
    "native_rules",
    "opencode_json",
    "policy_plan",
    "preflight",
    "project_path",
    "project_source",
    "provision",
    "provision_plan",
    "receipt_owned_rule_ids",
    "receipt_sandbox_id",
    "reconcile",
    "reconcile_plan",
    "recreation_reasons",
    "template_fingerprint",
    "warnings_fingerprint",
    "write_receipt",
]
