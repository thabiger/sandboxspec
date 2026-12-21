"""Compatibility wrappers for legacy project plan, provision and reconcile callers.

Trusted project context loading, plan input collection, commissioning and
reconciliation live in :mod:`sandboxspec.services`; this shim preserves legacy
imports, signatures and logging names until the final workflow extraction.
"""

from __future__ import annotations

import logging
from pathlib import Path

from sandboxspec import config
from sandboxspec.adapters import catalog_repository
from sandboxspec.adapters.config_files import ConfigFileHasher
from sandboxspec.adapters.disk_space import FilesystemDiskSpace
from sandboxspec.adapters.opencode_store import OpenCodeStore
from sandboxspec.adapters.sbx_environment import SbxEnvironmentGateway
from sandboxspec.adapters.sbx_guest import SbxGuestGateway
from sandboxspec.adapters.sbx_policy import SbxPolicyGateway
from sandboxspec.adapters.sbx_settings import SbxSettingsGateway
from sandboxspec.domain import network as network_domain
from sandboxspec.domain.guardrails import GuardrailFinding
from sandboxspec.domain.network import PolicyApplyResult
from sandboxspec.domain.plan import Plan
from sandboxspec.domain.project import receipt_owned_rule_ids, receipt_sandbox_id
from sandboxspec.domain.templates import BootstrapResult
from sandboxspec.entrypoints import presentation
from sandboxspec.services import project_commissioning
from sandboxspec.services import project_context as context_service
from sandboxspec.services.ports import CommandRunner, StateRepository
from sandboxspec.services.project_commissioning import (
    MIN_FREE_DISK_GIB,
    ProjectCommissioningPorts,
)
from sandboxspec.services.project_context import (
    ProjectContext,
    ProjectContextPorts,
    ProjectContextService,
    kits_fingerprint,
    recreation_reasons,
    template_fingerprint,
    warnings_fingerprint,
)
from sandboxspec.services.provision_project import ProvisionProjectService, ProvisionResult
from sandboxspec.services.receipts import ProvisionReceiptRequest, ReceiptService
from sandboxspec.services.reconcile_project import ReconcileProjectService, ReconcileResult

logger = logging.getLogger(__name__)


def project_path(context: ProjectContext) -> Path:
    """Return the legacy or project-owned composition file path."""
    return context_service.project_path(context)


def opencode_json(context: ProjectContext) -> str:
    """Return the canonical serialized composed OpenCode config."""
    return context_service.opencode_json(context)


def config_hashes(context: ProjectContext) -> dict[str, object]:
    """Return hashes for all resolved project configuration inputs."""
    return context_service.config_hashes(context, ConfigFileHasher())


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


def _ports(context: ProjectContext) -> ProjectCommissioningPorts:
    runner = context.runner
    return ProjectCommissioningPorts(
        environment=SbxEnvironmentGateway(runner),
        settings=SbxSettingsGateway(runner),
        policy=SbxPolicyGateway(runner),
        guest=SbxGuestGateway(runner),
        opencode=OpenCodeStore(),
        hasher=ConfigFileHasher(),
        disk=FilesystemDiskSpace(),
    )


def native_plan(context: ProjectContext) -> tuple[list[str], str]:
    """Run the read-only native environment plan for a project."""
    return _ports(context).environment.plan_environment(context.files, context.project.name)


def native_rules(context: ProjectContext) -> list[network_domain.NativeRule]:
    """Load native network rules for policy planning."""
    return _ports(context).policy.list_rules()


def policy_plan(
    context: ProjectContext,
    native: list[network_domain.NativeRule] | None = None,
) -> network_domain.PolicyPlan:
    """Build a policy plan using optional preloaded native rules."""
    if native is None:
        native = native_rules(context)
    return context_service.policy_plan(context, native)


def provision_plan(context: ProjectContext) -> Plan:
    """Build the reviewed project provisioning plan."""
    service = ProvisionProjectService(_ports(context))
    plan = presentation.build_provision_plan(service.plan(context))
    logger.info(
        "built provisioning plan: project=%s digest=%s",
        context.project.name,
        plan.digest,
    )
    return plan


def reconcile_plan(context: ProjectContext) -> tuple[Plan, list[str]]:
    """Build the reviewed mutable reconciliation plan and reasons."""
    service = ReconcileProjectService(_ports(context))
    plan, reasons = presentation.build_reconcile_plan(service.plan(context))
    logger.info(
        "built reconciliation plan: project=%s digest=%s reasons=%d",
        context.project.name,
        plan.digest,
        len(reasons),
    )
    return plan, reasons


def _workspace_preflight(context: ProjectContext) -> None:
    project_commissioning.workspace_preflight(context)


def preflight(context: ProjectContext) -> None:
    """Run security, workspace, host baseline and disk preflight checks."""
    project_commissioning.preflight(context, _ports(context))


def _init_workspace(context: ProjectContext) -> None:
    project_commissioning.initialize_workspace(context, _ports(context))


def deploy_config(context: ProjectContext) -> None:
    """Write and deploy the reviewed OpenCode config to the project guest."""
    project_commissioning.deploy_config(context, _ports(context))


def write_receipt(
    context: ProjectContext,
    *,
    sandbox_id: str,
    policy_result: PolicyApplyResult | None,
    bootstrap: BootstrapResult | None,
    status: str,
    adopted_rule_ids: tuple[str, ...] = (),
    warnings: list[GuardrailFinding] | None = None,
) -> None:
    """Persist project intent, identity, ownership, kits, mode and config hashes."""
    request = ProvisionReceiptRequest(
        sandbox_id=sandbox_id,
        policy_result=policy_result,
        bootstrap=bootstrap,
        status=status,
        adopted_rule_ids=adopted_rule_ids,
        warnings=None if warnings is None else tuple(warnings),
    )
    ReceiptService(context.state, ConfigFileHasher()).write_commissioned(context, request=request)
    logger.info(
        "wrote receipt: project=%s status=%s sandbox_id=%s",
        context.project.name,
        status,
        sandbox_id,
    )


def provision(
    context: ProjectContext,
    *,
    native_plan_approved: bool = False,
    resume: bool = False,
) -> ProvisionResult:
    """Create and commission a project after plan approval through the service."""
    service = _provision_service(context)
    return service.provision(
        context,
        native_plan_approved=native_plan_approved,
        resume=resume,
    )


def reconcile(context: ProjectContext) -> ReconcileResult:
    """Apply supported mutable changes to an existing project through the service."""
    service = _reconcile_service(context)
    return service.reconcile(context)


def _provision_service(context: ProjectContext) -> ProvisionProjectService:
    return ProvisionProjectService(_ports(context))


def _reconcile_service(context: ProjectContext) -> ReconcileProjectService:
    return ReconcileProjectService(_ports(context))


__all__ = [
    "MIN_FREE_DISK_GIB",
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
