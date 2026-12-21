"""Project reconciliation plan preparation and mutable apply use case.

Safety note: reconciliation never removes or recreates an environment; it
refuses recreation-required differences and policy conflicts, holds the
per-project lock, applies supported mutable changes, rechecks effective policy
and updates the ownership receipt only after verification succeeds.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

from sandboxspec.domain import environment as environment_domain
from sandboxspec.domain import network as network_domain
from sandboxspec.domain.environment import SandboxInfo
from sandboxspec.domain.errors import ConflictError
from sandboxspec.domain.guardrails import GuardrailFinding
from sandboxspec.domain.network import PolicyApplyResult, PolicyPlan
from sandboxspec.domain.project import receipt_sandbox_id
from sandboxspec.domain.templates import BootstrapResult
from sandboxspec.services import policy_reconciliation
from sandboxspec.services import project_commissioning as commissioning
from sandboxspec.services import project_context as context_service
from sandboxspec.services.guest_bootstrap import GuestBootstrapService
from sandboxspec.services.project_commissioning import ProjectCommissioningPorts
from sandboxspec.services.project_context import ProjectContext
from sandboxspec.services.receipts import ReceiptService, ReconcileReceiptRequest

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ReconcilePlanData:
    """Reviewed plan inputs collected from existing native and project state."""

    context: ProjectContext
    info: SandboxInfo
    warnings: tuple[GuardrailFinding, ...]
    policy_plan: PolicyPlan
    composed_json: str
    composed_sha256: str
    reasons: tuple[str, ...]
    project_file_sha256: str
    template_fingerprint: str
    kits_fingerprint: str
    warnings_fingerprint: str


@dataclass
class ReconcileResult:
    """Result of a successful mutable project reconciliation."""

    sandbox_id: str
    policy_result: PolicyApplyResult | None
    bootstrap: BootstrapResult
    adopted_rule_ids: list[str] = field(default_factory=list)
    status: str = "reconciled"
    warnings: list[GuardrailFinding] = field(default_factory=list)
    inherited_rule_ids: list[str] = field(default_factory=list)


def _collect_plan_data(
    context: ProjectContext,
    ports: ProjectCommissioningPorts,
) -> ReconcilePlanData:
    name = context.project.name
    info = ports.environment.inspect_sandbox(name)
    inspection_warnings = environment_domain.assert_project_identity(
        info,
        context.project,
        expected_id=receipt_sandbox_id(context.receipt),
        mode=context.mode,
    )
    warnings = [*context.warnings, *inspection_warnings]
    planned_policy = context_service.policy_plan(context, ports.policy.list_rules())
    composed = context_service.opencode_json(context)
    reasons = context_service.recreation_reasons(context)
    composed_sha256 = ports.hasher.file_sha256_str(composed)
    project_file_sha256 = ports.hasher.file_sha256(context_service.project_path(context))
    template_fp = context_service.template_fingerprint(context)
    kits_fp = context_service.kits_fingerprint(context)
    warnings_fp = context_service.warnings_fingerprint(warnings)
    return ReconcilePlanData(
        context=context,
        info=info,
        warnings=tuple(warnings),
        policy_plan=planned_policy,
        composed_json=composed,
        composed_sha256=composed_sha256,
        reasons=tuple(reasons),
        project_file_sha256=project_file_sha256,
        template_fingerprint=template_fp,
        kits_fingerprint=kits_fp,
        warnings_fingerprint=warnings_fp,
    )


class ReconcileProjectService:
    """Plan and reconcile supported mutable project changes through ports."""

    def __init__(self, ports: ProjectCommissioningPorts) -> None:
        """Bind the use case to environment, policy, guest, file and disk ports."""
        self._ports = ports

    def plan(self, context: ProjectContext) -> ReconcilePlanData:
        """Collect trusted plan inputs in the reviewed reconciliation plan order."""
        return _collect_plan_data(context, self._ports)

    def preflight(self, context: ProjectContext) -> None:
        """Run security, workspace, host baseline and disk preflight checks."""
        commissioning.preflight(context, self._ports)

    def _reconcile_locked(self, context: ProjectContext) -> ReconcileResult:
        name = context.project.name
        info = self._ports.environment.inspect_sandbox(name)
        inspection_warnings = environment_domain.assert_project_identity(
            info,
            context.project,
            expected_id=receipt_sandbox_id(context.receipt),
            mode=context.mode,
        )
        warnings = [*context.warnings, *inspection_warnings]
        policy_service = policy_reconciliation.PolicyReconciliationService(self._ports.policy)
        planned_policy = commissioning.load_policy_plan(context, self._ports)
        if planned_policy.conflicts:
            raise ConflictError("; ".join(planned_policy.conflicts))
        inherited_rule_ids = [rule.id for rule in planned_policy.inherited]
        policy_result = commissioning.apply_planned_policy(planned_policy, policy_service)
        bootstrap = GuestBootstrapService(self._ports.guest).bootstrap_guest(name, context.template)
        commissioning.deploy_config(context, self._ports)
        violations = policy_service.verify_policy(name, context.composed)
        if violations:
            raise ConflictError(
                "effective policy verification failed:\n"
                + "\n".join(violation.reason for violation in violations)
            )
        native_after = (
            policy_result.native_rules if policy_result else policy_service.load_native_rules()
        )
        adopted = network_domain.matching_owned_rule_ids(native_after, context.composed, name)
        ReceiptService(context.state, self._ports.hasher).write_reconciled(
            context,
            request=ReconcileReceiptRequest(
                policy_result=policy_result,
                bootstrap=bootstrap,
                adopted_rule_ids=tuple(adopted),
                warnings=tuple(warnings),
            ),
        )
        context.state.journal("reconcile.complete", {"project": name})
        logger.info("reconciled project %s sandbox_id=%s", name, info.id)
        return ReconcileResult(
            sandbox_id=info.id,
            policy_result=policy_result,
            bootstrap=bootstrap,
            adopted_rule_ids=adopted,
            warnings=warnings,
            inherited_rule_ids=inherited_rule_ids,
        )

    def reconcile(self, context: ProjectContext) -> ReconcileResult:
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
        commissioning.preflight(context, self._ports)
        name = context.project.name
        if self._ports.environment.find_sandbox(name) is None:
            raise ConflictError(f"sandbox {name!r} does not exist")
        reasons = context_service.recreation_reasons(context)
        if reasons:
            raise ConflictError(
                "recreation/migration is required; run a verified backup, restore to a new name, "
                "and remove the old environment only after explicit approval"
            )
        logger.info("reconciling project %s", name)
        with context.state.lock(f"project-{name}"):
            return self._reconcile_locked(context)


__all__ = ["ReconcilePlanData", "ReconcileProjectService", "ReconcileResult"]
