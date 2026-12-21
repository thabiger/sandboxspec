"""Read-only project verification report. No mutation."""

from __future__ import annotations

import json
import logging
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from sandboxspec.adapters.config_files import ConfigFileHasher
from sandboxspec.adapters.sbx_environment import SbxEnvironmentGateway
from sandboxspec.adapters.sbx_guest import SbxGuestGateway
from sandboxspec.adapters.sbx_policy import SbxPolicyGateway
from sandboxspec.adapters.sbx_settings import SbxSettingsGateway
from sandboxspec.domain import environment as environment_domain
from sandboxspec.domain import network as network_domain
from sandboxspec.domain import security as security_domain
from sandboxspec.domain import settings as settings_domain
from sandboxspec.domain.errors import AppError
from sandboxspec.domain.opencode import managed_config_matches
from sandboxspec.domain.project import (
    ProjectSpec,
    Receipt,
    receipt_config_hashes,
    receipt_owned_rule_ids,
    receipt_sandbox_id,
    workspace_contract_record,
)
from sandboxspec.domain.secrets import redact_text
from sandboxspec.services.policy_reconciliation import PolicyReconciliationService
from sandboxspec.services.ports import CommandRunner
from sandboxspec.services.project_context import (
    ProjectContext,
    config_hashes,
    policy_plan,
    project_source,
)
from sandboxspec.services.receipts import safe_receipt_value

logger = logging.getLogger(__name__)


def _plain(value: object) -> object:
    if isinstance(value, Mapping):
        return {key: _plain(child) for key, child in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(child) for child in value]
    return value


def _receipt_mode(receipt: Receipt) -> str | None:
    if "security_mode" in receipt:
        return receipt.security_mode
    return "enforced"


@dataclass
class Check:
    """One verification check result."""

    name: str
    status: str
    detail: str = ""


@dataclass
class VerifyReport:
    """Collected read-only verification results for a project."""

    project: str
    checks: list[Check] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def add(self, name: str, status: str, detail: str = "") -> None:
        """Append a check result."""
        self.checks.append(Check(name, status, detail))

    @property
    def failed(self) -> bool:
        """Return whether any check failed."""
        return any(check.status == "FAIL" for check in self.checks)


def _read_guest_config(
    runner: CommandRunner, sandbox: str
) -> tuple[dict[str, Any] | None, str | None]:
    result = SbxGuestGateway(runner).read_opencode_config(sandbox)
    if result.returncode != 0:
        return None, "guest config unreadable or sandbox stopped"
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError:
        return None, "guest config is not valid JSON"
    if not isinstance(payload, dict):
        return None, "guest config is not a JSON object"
    return payload, None


def _secret_warnings(runner: CommandRunner, project: ProjectSpec) -> list[str]:
    if project.inference.mode != "local-only":
        return []
    result = runner.run(["sbx", "secret", "ls", "--json"], check=False)
    if result.returncode != 0:
        logger.warning("could not inspect native secret scopes: project=%s", project.name)
        return ["could not inspect native secret scopes"]
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError:
        logger.warning("could not parse native secret metadata: project=%s", project.name)
        return ["could not parse native secret metadata"]
    warnings: list[str] = []
    for entry in payload.get("custom_secrets", []) if isinstance(payload, dict) else []:
        if not isinstance(entry, dict):
            continue
        if entry.get("scope") == "global" and "opencode.ai" in (entry.get("targets") or []):
            warnings.append(
                "a global opencode.ai custom secret still exists; local-only access relies on "
                "sandbox-scoped deny rules and should be rescoped with impact review"
            )
    return warnings


def verify_project(context: ProjectContext) -> VerifyReport:
    """Run all read-only project verification checks.

    The report covers native identity and the mountless or host workspace
    contract, mandatory host settings, policy conflicts/ownership, effective
    policy decisions, config hashes, and the guest OpenCode managed subset.
    Extra native OpenCode keys are reported as preserved, not as drift. This
    function never mutates state.

    Args:
        context: Fully loaded project context.

    Returns:
        Verification report with PASS/FAIL/SKIP checks and warnings.
    """
    report = VerifyReport(project=context.project.name)
    environment_gateway = SbxEnvironmentGateway(context.runner)
    info = environment_gateway.find_sandbox(context.project.name)
    if info is None:
        report.add("sandbox identity", "FAIL", "sandbox does not exist")
        logger.info("verification completed: project=%s failed=true", report.project)
        return report
    sandbox = environment_gateway.inspect_sandbox(context.project.name)
    report.add("sandbox identity", "PASS", f"{sandbox.name} ({sandbox.id}), state {sandbox.state}")
    for finding in context.warnings:
        report.warnings.append(finding.display())
    try:
        inspection_warnings = environment_domain.assert_project_identity(
            sandbox,
            context.project,
            expected_id=receipt_sandbox_id(context.receipt),
            mode=context.mode,
        )
        for finding in inspection_warnings:
            report.warnings.append(finding.display())
        mount = context.project.workspace.mount
        workspace_directory = context.project.workspace.directory
        if mount == "host":
            report.warnings.append(
                "host-mounted workspace: the guest agent can modify host project files under "
                f"{workspace_directory}"
            )
            detail = f"host-mounted project root {workspace_directory} matches; loopback ports only"
        else:
            detail = "no host/runtime mounts; loopback ports only"
        if inspection_warnings:
            detail = (
                f"warn mode accepts {len(inspection_warnings)} inspection finding(s); see warnings"
            )
        report.add("workspace contract and loopback", "PASS", detail)
    except AppError as exc:
        detail = redact_text(str(exc))
        logger.warning(
            "workspace contract check failed: project=%s error=%s",
            context.project.name,
            detail,
        )
        report.add("workspace contract and loopback", "FAIL", detail)
    try:
        metadata = SbxSettingsGateway(context.runner).load_metadata(
            settings_domain.platform_keys(context.platform)
        )
        issues = security_domain.check_platform_assertions(context.platform, metadata)
        if issues:
            report.add(
                "host baseline",
                "FAIL",
                "; ".join(f"[{issue.code}] {issue.message}" for issue in issues),
            )
        else:
            report.add("host baseline", "PASS", "mandatory effective settings satisfied")
    except AppError as exc:
        detail = redact_text(str(exc))
        logger.warning(
            "host baseline check failed: project=%s error=%s",
            context.project.name,
            detail,
        )
        report.add("host baseline", "FAIL", detail)
    try:
        policy_service = PolicyReconciliationService(SbxPolicyGateway(context.runner))
        native = policy_service.load_native_rules()
        planned = policy_plan(context, native)
        if planned.conflicts:
            report.add("network policy", "FAIL", "; ".join(planned.conflicts))
        elif planned.unmanaged:
            report.add(
                "network policy",
                "FAIL",
                f"{len(planned.unmanaged)} unmanaged sandbox-scoped rule(s) require review",
            )
        else:
            report.add("network policy", "PASS", "no conflicts or managed-rule drift")
        if planned.inherited:
            inherited = "; ".join(
                f"{rule.name or rule.id} [{rule.origin}]: {rule.decision} "
                f"{', '.join(rule.resources)}"
                for rule in planned.inherited
            )
            report.add(
                "inherited/kit policy rules",
                "PASS",
                f"{len(planned.inherited)} observed (not owned): {inherited}",
            )
        else:
            report.add("inherited/kit policy rules", "PASS", "none observed")
        violations = policy_service.verify_policy(context.project.name, context.composed)
        if violations:
            report.add(
                "effective policy decisions",
                "FAIL",
                "; ".join(violation.reason for violation in violations),
            )
        else:
            report.add(
                "effective policy decisions", "PASS", "all desired allow/deny decisions match"
            )
        expected_owned = network_domain.matching_owned_rule_ids(
            native, context.composed, context.project.name
        )
        receipt_owned = set(receipt_owned_rule_ids(context.receipt))
        missing_owned = [rule_id for rule_id in expected_owned if rule_id not in receipt_owned]
        if missing_owned:
            report.add(
                "policy ownership",
                "FAIL",
                f"{len(missing_owned)} effective managed rule(s) are absent from the receipt",
            )
        else:
            report.add("policy ownership", "PASS", "all effective managed rules are recorded")
    except AppError as exc:
        detail = redact_text(str(exc))
        logger.warning(
            "network policy check failed: project=%s error=%s",
            context.project.name,
            detail,
        )
        report.add("network policy", "FAIL", detail)
    if context.receipt is None:
        report.add("ownership receipt", "FAIL", "no receipt; identity cannot be established")
    else:
        receipt = context.receipt
        recorded_source = receipt.source
        current_source = project_source(context)
        if recorded_source is None:
            report.add("project provenance", "SKIP", "receipt predates project provenance tracking")
        elif recorded_source != current_source:
            report.add(
                "project provenance",
                "FAIL",
                f"receipt source {_plain(recorded_source)!r} differs from current "
                f"{current_source!r}",
            )
        else:
            report.add(
                "project provenance",
                "PASS",
                f"{current_source['layout']} configuration at {current_source['project_root']}",
            )
        receipt_mode = _receipt_mode(receipt)
        if receipt_mode != context.mode:
            report.add(
                "security mode",
                "FAIL",
                f"project mode {context.mode} differs from receipt mode {receipt_mode}; "
                "review and reconcile",
            )
        else:
            report.add("security mode", "PASS", f"receipt matches guardrail mode {context.mode}")
        current_workspace = workspace_contract_record(context.project.workspace)
        receipt_workspace = receipt.workspace
        if receipt_workspace is None:
            if current_workspace["mount"] == "host":
                report.add(
                    "workspace contract",
                    "FAIL",
                    "receipt has no host workspace contract; review and reconcile",
                )
            else:
                report.add(
                    "workspace contract", "SKIP", "receipt predates workspace contract tracking"
                )
        elif receipt_workspace != current_workspace:
            report.add(
                "workspace contract",
                "FAIL",
                f"receipt workspace {_plain(receipt_workspace)!r} differs from current "
                f"{current_workspace!r}",
            )
        else:
            report.add(
                "workspace contract",
                "PASS",
                f"{current_workspace['mount']} workspace at {current_workspace['directory']}",
            )
        declared = environment_domain.declared_kits(context.files)
        receipt_kits = receipt.kits
        if receipt_kits is None:
            report.add(
                "declared kits",
                "SKIP",
                "receipt predates kit tracking; environment file hash still applies",
            )
        elif _plain(receipt_kits) != safe_receipt_value(declared):
            report.add("declared kits", "FAIL", "declared kits differ from the receipt")
        else:
            rendered = json.dumps(declared, sort_keys=True) if declared else "none"
            report.add("declared kits", "PASS", redact_text(rendered))
        hashes = receipt_config_hashes(receipt)
        current_hashes = config_hashes(context, ConfigFileHasher())
        if hashes.get("project") != current_hashes["project"]:
            report.add("configuration drift", "FAIL", "project composition file hash changed")
        elif hashes.get("environment") != current_hashes["environment"]:
            report.add("configuration drift", "FAIL", "native environment layer hash changed")
        elif hashes.get("template") not in (None, current_hashes["template"]):
            report.add("configuration drift", "FAIL", "resolved guest template chain changed")
        elif hashes.get("network") not in (None, current_hashes["network"]):
            report.add(
                "configuration drift", "FAIL", "resolved network profile composition changed"
            )
        else:
            report.add(
                "configuration drift",
                "PASS",
                "project, environment, template and network hashes match the receipt",
            )
        if hashes.get("opencode") != current_hashes["opencode"]:
            report.add(
                "OpenCode intent", "FAIL", "desired OpenCode config hash changed since commission"
            )
        else:
            report.add(
                "OpenCode intent", "PASS", "desired OpenCode config hash matches the receipt"
            )
    guest_config, guest_config_error = _read_guest_config(context.runner, context.project.name)
    if guest_config is None:
        report.add("guest OpenCode config", "SKIP", guest_config_error or "unreadable")
    else:
        mismatches = managed_config_matches(context.opencode_config, guest_config)
        if mismatches:
            report.add(
                "guest OpenCode config",
                "FAIL",
                "managed configuration drift: " + "; ".join(mismatches[:3]),
            )
        else:
            preserved = sorted(set(guest_config) - set(context.opencode_config))
            detail = "managed keys match"
            if preserved:
                detail += "; preserved native keys: " + ", ".join(preserved)
            report.add("guest OpenCode config", "PASS", detail)
    report.warnings.extend(_secret_warnings(context.runner, context.project))
    for issue in context.security_issues:
        report.add("composition security", "FAIL", f"[{issue.code}] {issue.message}")
    if not context.security_issues:
        detail = (
            "local-only and scope assertions satisfied"
            if context.project.inference.mode == "local-only"
            else "composition assertions satisfied"
        )
        report.add("composition security", "PASS", detail)
    logger.info(
        "verification completed: project=%s checks=%d failed=%s",
        report.project,
        len(report.checks),
        report.failed,
    )
    return report


def format_report(report: VerifyReport) -> str:
    """Render a verification report."""
    lines = [f"Verification report for {report.project}:"]
    lines.extend(f"  [{check.status}] {check.name}: {check.detail}" for check in report.checks)
    lines.extend(f"  WARNING: {redact_text(warning)}" for warning in report.warnings)
    return "\n".join(lines)
