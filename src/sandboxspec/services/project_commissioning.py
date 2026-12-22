"""Shared project commissioning steps: preflight, workspace, deploy and receipts.

Safety note: preflight blocks unsafe host-mounted roots, host baseline
violations and low disk before native creation; OpenCode deployment writes a
private evidence copy and receipts record intent and ownership only.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path

from sandboxspec.domain import network as network_domain
from sandboxspec.domain import security as security_domain
from sandboxspec.domain import settings as settings_domain
from sandboxspec.domain.errors import ConfigError, ConflictError, SecurityBlock
from sandboxspec.domain.network import NativeRule, PolicyApplyResult, PolicyPlan
from sandboxspec.domain.operations import ReceiptAdoptionMode
from sandboxspec.services import policy_reconciliation
from sandboxspec.services import project_context as context_service
from sandboxspec.services.ports import (
    DiskSpaceProbe,
    FileHasher,
    GuestGateway,
    NativeEnvironmentGateway,
    NativePolicyGateway,
    NativeSettingsGateway,
    OpenCodeStore,
)
from sandboxspec.services.project_context import ProjectContext
from sandboxspec.services.receipts import ProvisionReceiptRequest, ReceiptService

MIN_FREE_DISK_GIB = 5

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ProjectCommissioningPorts:
    """Native, file and state ports needed to plan and commission a project."""

    environment: NativeEnvironmentGateway
    settings: NativeSettingsGateway
    policy: NativePolicyGateway
    guest: GuestGateway
    opencode: OpenCodeStore
    hasher: FileHasher
    disk: DiskSpaceProbe


def workspace_preflight(context: ProjectContext) -> None:
    """Reject unsafe or missing host-mounted project roots before provisioning."""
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


def _preflight_baseline(
    context: ProjectContext,
    settings: NativeSettingsGateway,
) -> None:
    metadata = settings.load_metadata(settings_domain.platform_keys(context.platform))
    security_domain.raise_for_issues(
        security_domain.check_platform_assertions(context.platform, metadata)
    )


def _disk_preflight(context: ProjectContext, disk: DiskSpaceProbe) -> None:
    free_gib = disk.free_gib(context.state.root)
    if free_gib < MIN_FREE_DISK_GIB:
        raise SecurityBlock(
            f"only {free_gib:.1f} GiB free; at least {MIN_FREE_DISK_GIB} GiB "
            "is required before provisioning"
        )


def preflight(context: ProjectContext, ports: ProjectCommissioningPorts) -> None:
    """Run security, workspace, host baseline and disk preflight checks."""
    if context.security_issues:
        security_domain.raise_for_issues(context.security_issues)
    workspace_preflight(context)
    _preflight_baseline(context, ports.settings)
    _disk_preflight(context, ports.disk)


def initialize_workspace(context: ProjectContext, ports: ProjectCommissioningPorts) -> None:
    """Create and initialize the guest workspace unless the project is host-mounted."""
    project = context.project
    workspace_spec = project.workspace
    if workspace_spec.mount == "host":
        # The host project root is authoritative source; never initialize or
        # clone into it from the guest.
        return
    workspace = workspace_spec.directory
    git = workspace_spec.git
    gateway = ports.guest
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


def deploy_config(context: ProjectContext, ports: ProjectCommissioningPorts) -> None:
    """Write and deploy the reviewed OpenCode config to the project guest."""
    path = context.state.path("evidence", f"opencode-{context.project.name}.json")
    ports.opencode.write_composed_config(path, context.opencode_config)
    ports.guest.deploy_opencode_config(context.project.name, path)
    logger.info("deployed OpenCode config for project %s", context.project.name)


def load_policy_plan(context: ProjectContext, ports: ProjectCommissioningPorts) -> PolicyPlan:
    """Load fresh native rules and build the project policy plan."""
    return context_service.policy_plan(context, ports.policy.list_rules())


def apply_planned_policy(
    planned_policy: PolicyPlan,
    policy_service: policy_reconciliation.PolicyReconciliationService,
) -> PolicyApplyResult | None:
    """Reject policy conflicts and apply operations when the plan has any."""
    if planned_policy.conflicts:
        raise ConflictError("; ".join(planned_policy.conflicts))
    return policy_service.apply_policy(planned_policy) if planned_policy.operations else None


def adopted_rule_ids(
    context: ProjectContext,
    native_after: list[NativeRule],
    *,
    adoption: ReceiptAdoptionMode,
) -> list[str]:
    """Return managed native rule IDs observed after commissioning.

    Args:
        context: Loaded project context with desired composed rules.
        native_after: Native rules observed after policy application.
        adoption: Whether adoption is limited to contexts without a receipt.

    Returns:
        Sorted matching editable local native rule IDs.
    """
    if adoption is ReceiptAdoptionMode.WITHOUT_RECEIPT_ONLY and context.receipt is not None:
        return []
    return network_domain.matching_owned_rule_ids(
        native_after, context.composed, context.project.name
    )


def write_commissioned_receipt(
    context: ProjectContext,
    hasher: FileHasher,
    request: ProvisionReceiptRequest,
) -> None:
    """Persist a commissioned or provisioned ownership receipt."""
    ReceiptService(context.state, hasher).write_commissioned(context, request=request)


__all__ = [
    "MIN_FREE_DISK_GIB",
    "ProjectCommissioningPorts",
    "adopted_rule_ids",
    "apply_planned_policy",
    "deploy_config",
    "initialize_workspace",
    "load_policy_plan",
    "preflight",
    "workspace_preflight",
    "write_commissioned_receipt",
]
