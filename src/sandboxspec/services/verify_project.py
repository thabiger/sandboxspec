"""Read-only project verification use case.

Safety note: verification only reads native inspection, settings, policy,
guest config and secret metadata through ports; only the three legacy
workspace/host-baseline/policy checks map ``AppError`` failures to redacted
FAIL checks, and evidence is written through the private state port.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from sandboxspec.domain import environment as environment_domain
from sandboxspec.domain import network as network_domain
from sandboxspec.domain import security as security_domain
from sandboxspec.domain import settings as settings_domain
from sandboxspec.domain.environment import SandboxInfo
from sandboxspec.domain.errors import AppError
from sandboxspec.domain.project import (
    Receipt,
    receipt_config_hashes,
    receipt_owned_rule_ids,
    receipt_sandbox_id,
    receipt_security_mode,
    thaw_json,
    workspace_contract_record,
)
from sandboxspec.domain.secrets import redact_text
from sandboxspec.domain.verification import (
    Check,
    CheckStatus,
    VerifyReport,
    composition_security_checks,
    configuration_drift_check,
    effective_policy_check,
    guest_config_check,
    opencode_intent_check,
    policy_ownership_check,
    policy_plan_checks,
    provenance_check,
    secret_scope_warnings,
    workspace_receipt_check,
)
from sandboxspec.services.policy_reconciliation import PolicyReconciliationService
from sandboxspec.services.ports import (
    FileHasher,
    GuestGateway,
    NativeEnvironmentGateway,
    NativePolicyGateway,
    NativeSettingsGateway,
    SecretMetadataGateway,
    StateRepository,
)
from sandboxspec.services.project_context import (
    ProjectContext,
    config_hashes,
    policy_plan,
    project_source,
)
from sandboxspec.services.receipts import safe_receipt_value

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class VerificationPorts:
    """Native, secret-metadata, hashing and state ports for verification."""

    environment: NativeEnvironmentGateway
    settings: NativeSettingsGateway
    policy: NativePolicyGateway
    guest: GuestGateway
    secrets: SecretMetadataGateway
    hasher: FileHasher
    state: StateRepository


def _redacted_check_failure(
    context: ProjectContext,
    exc: AppError,
    *,
    log_message: str,
) -> str:
    detail = redact_text(str(exc))
    logger.warning(log_message, context.project.name, detail)
    return detail


def _identity_check(
    context: ProjectContext,
    environment: NativeEnvironmentGateway,
) -> tuple[Check, SandboxInfo | None]:
    if environment.find_sandbox(context.project.name) is None:
        return (
            Check("sandbox identity", CheckStatus.FAIL, "sandbox does not exist"),
            None,
        )
    sandbox = environment.inspect_sandbox(context.project.name)
    detail = f"{sandbox.name} ({sandbox.id}), state {sandbox.state}"
    return Check("sandbox identity", CheckStatus.PASS, detail), sandbox


def _workspace_contract_detail(context: ProjectContext, inspection_count: int) -> str:
    if inspection_count:
        return f"warn mode accepts {inspection_count} inspection finding(s); see warnings"
    workspace = context.project.workspace
    if workspace.mount == "host":
        return f"host-mounted project root {workspace.directory} matches; loopback ports only"
    return "no host/runtime mounts; loopback ports only"


def _workspace_check(
    context: ProjectContext,
    sandbox: SandboxInfo,
) -> tuple[Check, list[str]]:
    try:
        inspection_warnings = environment_domain.assert_project_identity(
            sandbox,
            context.project,
            expected_id=receipt_sandbox_id(context.receipt),
            mode=context.mode,
        )
    except AppError as exc:
        detail = _redacted_check_failure(
            context,
            exc,
            log_message="workspace contract check failed: project=%s error=%s",
        )
        return Check("workspace contract and loopback", CheckStatus.FAIL, detail), []
    warnings = [finding.display() for finding in inspection_warnings]
    workspace = context.project.workspace
    if workspace.mount == "host":
        warnings.append(
            "host-mounted workspace: the guest agent can modify host project files under "
            f"{workspace.directory}"
        )
    detail = _workspace_contract_detail(context, len(inspection_warnings))
    return Check("workspace contract and loopback", CheckStatus.PASS, detail), warnings


def _host_baseline_check(
    context: ProjectContext,
    settings: NativeSettingsGateway,
) -> Check:
    try:
        metadata = settings.load_metadata(settings_domain.platform_keys(context.platform))
        issues = security_domain.check_platform_assertions(context.platform, metadata)
    except AppError as exc:
        detail = _redacted_check_failure(
            context,
            exc,
            log_message="host baseline check failed: project=%s error=%s",
        )
        return Check("host baseline", CheckStatus.FAIL, detail)
    if issues:
        detail = "; ".join(f"[{issue.code}] {issue.message}" for issue in issues)
        return Check("host baseline", CheckStatus.FAIL, detail)
    return Check("host baseline", CheckStatus.PASS, "mandatory effective settings satisfied")


def _planned_policy_checks(
    context: ProjectContext,
    native: list[network_domain.NativeRule],
) -> list[Check]:
    return policy_plan_checks(policy_plan(context, native))


def _effective_policy_decisions(
    context: ProjectContext,
    policy_service: PolicyReconciliationService,
) -> Check:
    violations = policy_service.verify_policy(context.project.name, context.composed)
    return effective_policy_check(violations)


def _policy_ownership(
    context: ProjectContext,
    native: list[network_domain.NativeRule],
) -> Check:
    expected_owned = network_domain.matching_owned_rule_ids(
        native, context.composed, context.project.name
    )
    return policy_ownership_check(expected_owned, receipt_owned_rule_ids(context.receipt))


def _policy_checks(
    context: ProjectContext,
    gateway: NativePolicyGateway,
) -> list[Check]:
    checks: list[Check] = []
    try:
        policy_service = PolicyReconciliationService(gateway)
        native = policy_service.load_native_rules()
        checks.extend(_planned_policy_checks(context, native))
        checks.append(_effective_policy_decisions(context, policy_service))
        checks.append(_policy_ownership(context, native))
    except AppError as exc:
        detail = _redacted_check_failure(
            context,
            exc,
            log_message="network policy check failed: project=%s error=%s",
        )
        checks.append(Check("network policy", CheckStatus.FAIL, detail))
    return checks


def _security_mode_check(context: ProjectContext, receipt: Receipt) -> Check:
    receipt_mode = receipt_security_mode(receipt)
    if receipt_mode != context.mode:
        return Check(
            "security mode",
            CheckStatus.FAIL,
            f"project mode {context.mode} differs from receipt mode {receipt_mode}; "
            "review and reconcile",
        )
    return Check(
        "security mode",
        CheckStatus.PASS,
        f"receipt matches guardrail mode {context.mode}",
    )


def _declared_kits_check(context: ProjectContext, receipt: Receipt) -> Check:
    declared = environment_domain.declared_kits(context.files)
    receipt_kits = receipt.kits
    if receipt_kits is None:
        return Check(
            "declared kits",
            CheckStatus.SKIP,
            "receipt predates kit tracking; environment file hash still applies",
        )
    if thaw_json(receipt_kits) != safe_receipt_value(declared):
        return Check("declared kits", CheckStatus.FAIL, "declared kits differ from the receipt")
    rendered = json.dumps(declared, sort_keys=True) if declared else "none"
    return Check("declared kits", CheckStatus.PASS, redact_text(rendered))


def _receipt_checks(context: ProjectContext, hasher: FileHasher) -> list[Check]:
    receipt = context.receipt
    if receipt is None:
        return [
            Check(
                "ownership receipt", CheckStatus.FAIL, "no receipt; identity cannot be established"
            )
        ]
    current_workspace = workspace_contract_record(context.project.workspace)
    checks = [
        provenance_check(receipt.source, project_source(context)),
        _security_mode_check(context, receipt),
        workspace_receipt_check(receipt.workspace, current_workspace),
        _declared_kits_check(context, receipt),
    ]
    recorded_hashes = receipt_config_hashes(receipt)
    current_hashes = config_hashes(context, hasher)
    checks.append(configuration_drift_check(recorded_hashes, current_hashes))
    checks.append(opencode_intent_check(recorded_hashes, current_hashes))
    return checks


def _parse_guest_config(stdout: str) -> tuple[dict[str, object] | None, str | None]:
    try:
        payload: object = json.loads(stdout)
    except json.JSONDecodeError:
        return None, "guest config is not valid JSON"
    if not isinstance(payload, dict):
        return None, "guest config is not a JSON object"
    return cast("dict[str, object]", payload), None


def _read_guest_config(
    gateway: GuestGateway,
    sandbox: str,
) -> tuple[dict[str, object] | None, str | None]:
    result = gateway.read_opencode_config(sandbox)
    if result.returncode != 0:
        return None, "guest config unreadable or sandbox stopped"
    return _parse_guest_config(result.stdout)


def _guest_config_checks(context: ProjectContext, gateway: GuestGateway) -> list[Check]:
    guest_config, error = _read_guest_config(gateway, context.project.name)
    if guest_config is None:
        return [Check("guest OpenCode config", CheckStatus.SKIP, error or "unreadable")]
    return [guest_config_check(context.opencode_config, guest_config)]


def _secret_failure(context: ProjectContext, message: str) -> list[str]:
    logger.warning("%s: project=%s", message, context.project.name)
    return [message]


def _secret_warnings(
    context: ProjectContext,
    gateway: SecretMetadataGateway,
) -> list[str]:
    if context.project.inference.mode != "local-only":
        return []
    result = gateway.read_secret_metadata()
    if result.returncode != 0:
        return _secret_failure(context, "could not inspect native secret scopes")
    try:
        payload: object = json.loads(result.stdout)
    except json.JSONDecodeError:
        return _secret_failure(context, "could not parse native secret metadata")
    return secret_scope_warnings(payload)


class VerifyProjectService:
    """Compose read-only verification checks and record private evidence."""

    def __init__(self, ports: VerificationPorts) -> None:
        """Bind the use case to environment, settings, policy, guest, secret and state ports."""
        self._ports = ports

    def verify(self, context: ProjectContext) -> VerifyReport:
        """Run read-only project verification checks in report order.

        Args:
            context: Fully loaded trusted project context.

        Returns:
            Verification report with typed PASS/FAIL/SKIP checks and warnings.

        Side effects:
            Reads native state through ports and writes only log records.
        """
        report = VerifyReport(project=context.project.name)
        identity, sandbox = _identity_check(context, self._ports.environment)
        report.checks.append(identity)
        if sandbox is None:
            logger.info("verification completed: project=%s failed=true", report.project)
            return report
        report.warnings.extend(finding.display() for finding in context.warnings)
        workspace, workspace_warnings = _workspace_check(context, sandbox)
        report.checks.append(workspace)
        report.warnings.extend(workspace_warnings)
        report.checks.append(_host_baseline_check(context, self._ports.settings))
        report.checks.extend(_policy_checks(context, self._ports.policy))
        report.checks.extend(_receipt_checks(context, self._ports.hasher))
        report.checks.extend(_guest_config_checks(context, self._ports.guest))
        report.warnings.extend(_secret_warnings(context, self._ports.secrets))
        report.checks.extend(
            composition_security_checks(context.security_issues, context.project.inference.mode)
        )
        logger.info(
            "verification completed: project=%s checks=%d failed=%s",
            report.project,
            len(report.checks),
            report.failed,
        )
        return report

    def record_evidence(self, report: VerifyReport) -> Path:
        """Write verification evidence JSON through the state port and return its path."""
        timestamp = self._ports.state.now()
        return self._ports.state.write_evidence(
            report.evidence_name(timestamp),
            report.to_evidence(timestamp),
        )
