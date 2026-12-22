"""Project provisioning plan preparation and commissioning use case.

Safety note: provisioning runs security, workspace, host baseline and disk
preflight before native creation, holds the per-project state lock while
commissioning, verifies effective policy and records a receipt; it never
deletes a failed environment.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path

from sandboxspec.domain import environment as environment_domain
from sandboxspec.domain.errors import ConflictError, SecurityBlock
from sandboxspec.domain.guardrails import GuardrailFinding
from sandboxspec.domain.network import PolicyApplyResult, PolicyPlan
from sandboxspec.domain.operations import (
    Confirmation,
    NativePlanApproval,
    ProvisionMode,
    ReceiptAdoptionMode,
)
from sandboxspec.domain.secrets import redact_text
from sandboxspec.domain.templates import BootstrapResult
from sandboxspec.services import policy_reconciliation
from sandboxspec.services import project_commissioning as commissioning
from sandboxspec.services import project_context as context_service
from sandboxspec.services.guest_bootstrap import GuestBootstrapService
from sandboxspec.services.ports import EnvironmentCreateRequest
from sandboxspec.services.project_commissioning import ProjectCommissioningPorts
from sandboxspec.services.project_context import ProjectContext
from sandboxspec.services.receipts import ProvisionReceiptRequest

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ProvisionRequest:
    """Reviewed provisioning inputs for creating or resuming one project.

    Args:
        context: Fully loaded project context.
        mode: Fresh creation (default) or resume of interrupted commissioning.
        native_plan: Approval to pass native ``--force`` to the reviewed plan.
    """

    context: ProjectContext
    mode: ProvisionMode = ProvisionMode.CREATE
    native_plan: NativePlanApproval = NativePlanApproval.UNAPPROVED


@dataclass(frozen=True)
class ProvisionPlanData:
    """Reviewed plan inputs collected from trusted project context and native state."""

    context: ProjectContext
    project_file: Path
    project_file_sha256: str
    project_file_fingerprint_sha256: str
    composed_sha256: str
    native_output: str
    policy_plan: PolicyPlan
    composed_json: str
    existing_sandbox: bool
    template_fingerprint: str
    kits_fingerprint: str
    warnings_fingerprint: str
    security_fingerprint: str


@dataclass
class ProvisionResult:
    """Result of a successful project provision and commission."""

    sandbox_id: str
    policy_result: PolicyApplyResult | None
    bootstrap: BootstrapResult
    adopted_rule_ids: list[str] = field(default_factory=list)
    status: str = "commissioned"
    warnings: list[GuardrailFinding] = field(default_factory=list)
    inherited_rule_ids: list[str] = field(default_factory=list)


def _collect_plan_data(
    context: ProjectContext,
    ports: ProjectCommissioningPorts,
) -> ProvisionPlanData:
    name = context.project.name
    _native_argv, native_output = ports.environment.plan_environment(context.files, name)
    planned_policy = context_service.policy_plan(context, ports.policy.list_rules())
    composed = context_service.opencode_json(context)
    project_file = context_service.project_path(context)
    existing = ports.environment.find_sandbox(name)
    project_file_sha256 = ports.hasher.file_sha256(project_file)
    composed_sha256 = ports.hasher.file_sha256_str(composed)
    fingerprint_sha256 = ports.hasher.file_sha256(project_file)
    template_fp = context_service.template_fingerprint(context)
    security_fp = "".join(f"{issue.code}:{issue.message}" for issue in context.security_issues)
    kits_fp = context_service.kits_fingerprint(context)
    warnings_fp = context_service.warnings_fingerprint(context.warnings)
    return ProvisionPlanData(
        context=context,
        project_file=project_file,
        project_file_sha256=project_file_sha256,
        project_file_fingerprint_sha256=fingerprint_sha256,
        composed_sha256=composed_sha256,
        native_output=native_output,
        policy_plan=planned_policy,
        composed_json=composed,
        existing_sandbox=existing is not None,
        template_fingerprint=template_fp,
        kits_fingerprint=kits_fp,
        warnings_fingerprint=warnings_fp,
        security_fingerprint=security_fp,
    )


class ProvisionProjectService:
    """Plan, preflight and provision a project through native and state ports."""

    def __init__(self, ports: ProjectCommissioningPorts) -> None:
        """Bind the use case to environment, policy, guest, file and disk ports."""
        self._ports = ports

    def plan(self, context: ProjectContext) -> ProvisionPlanData:
        """Collect trusted plan inputs in the reviewed provisioning plan order."""
        return _collect_plan_data(context, self._ports)

    def preflight(self, context: ProjectContext) -> None:
        """Run security, workspace, host baseline and disk preflight checks."""
        commissioning.preflight(context, self._ports)

    def _check_existing(self, request: ProvisionRequest) -> None:
        context = request.context
        existing = self._ports.environment.find_sandbox(context.project.name)
        if existing is not None and request.mode is not ProvisionMode.RESUME:
            raise ConflictError(
                f"sandbox {context.project.name!r} already exists; use reconciliation, "
                "or `--resume` to finish commissioning an interrupted create"
            )
        if existing is None and request.mode is ProvisionMode.RESUME:
            raise ConflictError(f"cannot resume: sandbox {context.project.name!r} does not exist")

    def _create_and_inspect(
        self,
        request: ProvisionRequest,
    ) -> tuple[str, list[GuardrailFinding]]:
        context = request.context
        creation_warnings: list[GuardrailFinding] = []
        if request.mode is not ProvisionMode.RESUME:
            creation_warnings = self._ports.environment.create_environment(
                EnvironmentCreateRequest(
                    files=context.files,
                    name=context.project.name,
                    confirmation=Confirmation.CONFIRMED,
                    native_plan=request.native_plan,
                    mode=context.mode,
                    workspace=context.project.workspace,
                )
            )
        info = self._ports.environment.inspect_sandbox(context.project.name)
        inspection_warnings = environment_domain.assert_project_identity(
            info, context.project, mode=context.mode
        )
        warnings = [*context.warnings, *creation_warnings, *inspection_warnings]
        return info.id, warnings

    def _provision_locked(
        self,
        request: ProvisionRequest,
    ) -> ProvisionResult:
        context = request.context
        name = context.project.name
        sandbox_id, warnings = self._create_and_inspect(request)
        policy_service = policy_reconciliation.PolicyReconciliationService(self._ports.policy)
        planned_policy = commissioning.load_policy_plan(context, self._ports)
        if planned_policy.conflicts:
            raise ConflictError("; ".join(planned_policy.conflicts))
        inherited_rule_ids = [rule.id for rule in planned_policy.inherited]
        policy_result = commissioning.apply_planned_policy(planned_policy, policy_service)
        native_after = (
            policy_result.native_rules if policy_result else policy_service.load_native_rules()
        )
        adopted = commissioning.adopted_rule_ids(
            context,
            native_after,
            adoption=ReceiptAdoptionMode.WITHOUT_RECEIPT_ONLY,
        )
        bootstrap = GuestBootstrapService(self._ports.guest).bootstrap_guest(name, context.template)
        commissioning.initialize_workspace(context, self._ports)
        commissioning.deploy_config(context, self._ports)
        violations = policy_service.verify_policy(name, context.composed)
        if violations:
            raise SecurityBlock(
                "effective policy verification failed:\n"
                + "\n".join(violation.reason for violation in violations)
            )
        commissioning.write_commissioned_receipt(
            context,
            self._ports.hasher,
            ProvisionReceiptRequest(
                sandbox_id=sandbox_id,
                policy_result=policy_result,
                bootstrap=bootstrap,
                status="commissioned",
                adopted_rule_ids=tuple(adopted),
                warnings=tuple(warnings),
            ),
        )
        logger.info(
            "wrote receipt: project=%s status=%s sandbox_id=%s",
            name,
            "commissioned",
            sandbox_id,
        )
        context.state.journal("provision.complete", {"project": name, "sandbox_id": sandbox_id})
        logger.info("provisioned project %s sandbox_id=%s", name, sandbox_id)
        return ProvisionResult(
            sandbox_id=sandbox_id,
            policy_result=policy_result,
            bootstrap=bootstrap,
            adopted_rule_ids=adopted,
            warnings=warnings,
            inherited_rule_ids=inherited_rule_ids,
        )

    def provision(self, request: ProvisionRequest) -> ProvisionResult:
        """Create and commission a project after plan approval.

        Runs security, workspace, baseline and disk preflight, takes the
        per-project lock, and (unless resuming) delegates creation to native
        ``sbx env create``. It then inspects the reviewed workspace contract and
        identity, applies scoped policy, bootstraps the guest, initializes Git for
        mountless projects, deploys OpenCode JSON and writes a receipt.

        This function never deletes a failed VM. The caller is responsible for the
        reviewed plan confirmation and for a separate explicit removal decision.

        Args:
            request: Loaded project context, fresh/resume mode and native plan
                approval state.

        Returns:
            Successful provision result including sandbox ID and policy ownership.

        Raises:
            SecurityBlock: Preflight or effective security verification failed.
            ConflictError: The sandbox exists unexpectedly or policy conflicts.

        Side effects:
            Holds the project state lock, creates a native sandbox, mutates guest
            and native policy state, writes a receipt and appends journal events.
        """
        context = request.context
        commissioning.preflight(context, self._ports)
        self._check_existing(request)
        name = context.project.name
        resume = request.mode is ProvisionMode.RESUME
        logger.info("provisioning project %s (resume=%s)", name, resume)
        with context.state.lock(f"project-{name}"):
            context.state.journal("provision.start", {"project": name, "resume": resume})
            try:
                result = self._provision_locked(request)
            except Exception as exc:
                error_text = redact_text(str(exc))
                context.state.journal(
                    "provision.failed",
                    {"project": name, "error": error_text},
                )
                logger.info("provision failed: project=%s error=%s", name, error_text)
                raise
        return result


__all__ = ["ProvisionPlanData", "ProvisionProjectService", "ProvisionRequest", "ProvisionResult"]
