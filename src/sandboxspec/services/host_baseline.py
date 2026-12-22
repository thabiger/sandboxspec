"""Host baseline use case: plan, check and apply host-global settings and assertions.

Safety note: planning is read-only; apply trusts an entry-point-approved plan,
re-reads native metadata under the state lock and refuses stale, env-blocked or
non-converging changes before recording private evidence and journal entries.
"""

from __future__ import annotations

import logging
import shlex
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from sandboxspec.domain import plan as plan_model
from sandboxspec.domain.catalog import PlatformSpec
from sandboxspec.domain.errors import SecurityBlock
from sandboxspec.domain.plan import Plan
from sandboxspec.domain.secrets import redact_text
from sandboxspec.domain.settings import (
    ApplyResult,
    SettingChange,
    SettingMeta,
    actionable_changes,
    plan_settings,
    platform_keys,
    verify_apply_convergence,
    verify_apply_preconditions,
)
from sandboxspec.services.ports import (
    HostBaselineIssue,
    HostPlatformCatalog,
    HostPolicyIssueProvider,
    NativeSettingsGateway,
    SettingAssertionProvider,
    StateRepository,
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class HostBaselinePlan:
    """Reviewed host baseline plan with the data needed for confirmation and apply."""

    plan: Plan
    changes: tuple[SettingChange, ...]
    issues: tuple[HostBaselineIssue, ...]
    platform: PlatformSpec
    platform_path: Path
    platform_sha256: str

    @property
    def reviewed(self) -> Plan:
        """Return the reviewed plan (alias for ``plan``)."""
        return self.plan


@dataclass(frozen=True)
class HostBaselineApplyResult:
    """Structured result of applying an approved host baseline plan."""

    plan_digest: str
    applied: tuple[SettingChange, ...]
    skipped: tuple[SettingChange, ...]
    restart_required: bool
    post_issues: tuple[HostBaselineIssue, ...]
    evidence_path: Path

    @property
    def passed(self) -> bool:
        """Return whether no post-apply assertion issues remain."""
        return not self.post_issues


def _display_argv(argv: Sequence[str]) -> str:
    return redact_text(shlex.join(list(argv)))


def apply_settings_with_gateway(
    gateway: NativeSettingsGateway,
    changes: Sequence[SettingChange],
    *,
    confirmed: bool,
    extra_keys: Sequence[str] = (),
) -> ApplyResult:
    """Apply reviewed changes through a settings gateway and verify convergence.

    Re-reads metadata immediately before mutation to reject stale approvals,
    executes only reviewed native commands, then re-reads effective state and
    verifies convergence. Environment-variable overrides block apply rather
    than being reported as success.

    Args:
        gateway: Native settings metadata and command gateway.
        changes: Reviewed setting changes produced by :func:`plan_settings`.
        confirmed: Caller approved the exact reviewed plan.
        extra_keys: Declared hidden setting keys to query per key.

    Returns:
        Applied and skipped changes plus post-apply metadata.

    Raises:
        SecurityBlock: Confirmation is missing or an env override blocks apply.
        ConflictError: The plan is stale or an effective value does not converge.
    """
    actionable = actionable_changes(changes, confirmed=confirmed)
    logger.info("applying host setting changes: actionable=%d", len(actionable))

    before = gateway.load_metadata(extra_keys)
    verify_apply_preconditions(actionable, before)

    result = ApplyResult()
    for change in actionable:
        gateway.execute(change)
        result.applied.append(change)
        result.restart_required = result.restart_required or change.requires_restart
    result.post_metadata = gateway.load_metadata(extra_keys)
    verify_apply_convergence(actionable, result.post_metadata)
    result.skipped = [change for change in changes if change.effective_unchanged]
    logger.info(
        "applied host setting changes: applied=%d skipped=%d",
        len(result.applied),
        len(result.skipped),
    )
    return result


def _format_setting_plan(changes: Sequence[SettingChange]) -> str:
    lines: list[str] = []
    if not changes:
        return "No host settings changes."
    for change in changes:
        if change.effective_unchanged:
            marker = "="
            detail = "already effective"
        else:
            marker = "~"
            detail = f"{change.current!r} -> {change.desired!r}"
        lines.append(f"  {marker} {change.key}: {detail} (source: {change.source})")
        if change.blocked_reason:
            lines.append(f"      BLOCKED: {redact_text(change.blocked_reason)}")
        if change.requires_restart and not change.effective_unchanged:
            lines.append("      requires daemon restart after apply")
        lines.append(f"      {_display_argv(change.argv)}")
    return "\n".join(lines)


class HostBaselineService:
    """Plan, check and apply the host-global Docker Sandboxes baseline."""

    def __init__(
        self,
        *,
        catalog: HostPlatformCatalog,
        settings_gateway: NativeSettingsGateway,
        state: StateRepository,
        security_issues: SettingAssertionProvider,
        policy_issues: HostPolicyIssueProvider,
    ) -> None:
        """Bind the use case to platform, settings, state and issue ports."""
        self._catalog = catalog
        self._settings = settings_gateway
        self._state = state
        self._security_issues = security_issues
        self._policy_issues = policy_issues

    def _collect(self) -> tuple[PlatformSpec, dict[str, SettingMeta]]:
        platform_spec = self._catalog.platform()
        metadata = self._settings.load_metadata(platform_keys(platform_spec))
        return platform_spec, metadata

    def _issues(
        self,
        platform_spec: PlatformSpec,
        metadata: dict[str, SettingMeta],
    ) -> list[HostBaselineIssue]:
        issues: list[HostBaselineIssue] = list(self._security_issues(platform_spec, metadata))
        issues.extend(self._policy_issues())
        return issues

    def plan(self) -> HostBaselinePlan:
        """Build the reviewed host baseline plan from fresh native state."""
        platform_spec, metadata = self._collect()
        changes = plan_settings(
            metadata,
            platform_spec.sbx.settings.set,
            platform_spec.sbx.settings.unset,
        )
        issues = self._issues(platform_spec, metadata)
        platform_path = self._catalog.platform_config_path()
        platform_sha256 = self._catalog.file_sha256(platform_path)
        setting_plan = _format_setting_plan(changes)
        lines = [
            f"Configuration: {platform_path} sha256={platform_sha256}",
            "Scope: host-global Docker Sandboxes settings",
            "",
            setting_plan,
            "",
            "Independent security assertions:",
            *(f"  ! [{issue.code}] {issue.message}" for issue in issues),
            *([] if issues else ["  = mandatory baseline currently satisfied"]),
            "",
            "Daemon restarts are never performed automatically. Any setting marked",
            "`requires daemon restart` needs a separate operator decision.",
        ]
        reviewed = plan_model.Plan.build(
            "Host baseline plan",
            lines,
            platform_sha256,
            setting_plan,
            "\n".join(f"{issue.code}:{issue.message}" for issue in issues),
        )
        return HostBaselinePlan(
            plan=reviewed,
            changes=tuple(changes),
            issues=tuple(issues),
            platform=platform_spec,
            platform_path=platform_path,
            platform_sha256=platform_sha256,
        )

    def check(self) -> list[HostBaselineIssue]:
        """Check host settings and policy assertions without mutation."""
        platform_spec, metadata = self._collect()
        return self._issues(platform_spec, metadata)

    def _apply_changes(
        self,
        changes: Sequence[SettingChange],
        extra_keys: Sequence[str],
    ) -> ApplyResult:
        actionable = [change for change in changes if not change.effective_unchanged]
        blocked = [change for change in actionable if change.blocked_reason]
        if blocked:
            keys = ", ".join(change.key for change in blocked)
            raise SecurityBlock(f"settings plan is blocked by environment overrides: {keys}")
        logger.info("applying host setting changes: actionable=%d", len(actionable))
        before = self._settings.load_metadata(extra_keys)
        verify_apply_preconditions(actionable, before)
        result = ApplyResult()
        for change in actionable:
            self._settings.execute(change)
            result.applied.append(change)
            result.restart_required = result.restart_required or change.requires_restart
        result.post_metadata = self._settings.load_metadata(extra_keys)
        verify_apply_convergence(actionable, result.post_metadata)
        result.skipped = [change for change in changes if change.effective_unchanged]
        logger.info(
            "applied host setting changes: applied=%d skipped=%d",
            len(result.applied),
            len(result.skipped),
        )
        return result

    def apply(self, approved: HostBaselinePlan) -> HostBaselineApplyResult:
        """Apply an entry-point-approved reviewed plan and record evidence.

        Confirmation is performed by the entry point; this method re-reads
        metadata under the ``host-settings`` lock to reject stale, missing or
        env-blocked changes, executes the reviewed commands, evaluates
        post-assertions and writes private evidence plus a journal event.

        Args:
            approved: Reviewed plan and changes whose digest the operator approved.

        Returns:
            Applied/skipped changes, post-assertion issues, restart state and
            the written evidence path.

        Side effects:
            Executes reviewed native settings commands, holds the state lock,
            writes evidence JSON and appends a ``platform.apply`` journal event.
        """
        changes = list(approved.changes)
        extra_keys = platform_keys(approved.platform)
        with self._state.lock("host-settings"):
            result = self._apply_changes(changes, extra_keys)
        post_issues = self._issues(approved.platform, result.post_metadata)
        timestamp = self._state.now()
        evidence = {
            "schema_version": 1,
            "at": timestamp,
            "platform_file_sha256": self._catalog.file_sha256(self._catalog.platform_config_path()),
            "plan_digest": approved.plan.digest,
            "applied": [
                {
                    "key": change.key,
                    "action": change.action,
                    "native_argv": list(change.argv),
                    "requires_restart": change.requires_restart,
                }
                for change in result.applied
            ],
            "skipped": [change.key for change in result.skipped],
            "restart_required": result.restart_required,
            "post_assertions": [
                {"code": issue.code, "message": issue.message} for issue in post_issues
            ],
        }
        path = self._state.write_evidence(
            f"platform-apply-{timestamp.replace(':', '')}.json", evidence
        )
        self._state.journal(
            "platform.apply", {"evidence": str(path), "applied": len(result.applied)}
        )
        return HostBaselineApplyResult(
            plan_digest=approved.plan.digest,
            applied=tuple(result.applied),
            skipped=tuple(result.skipped),
            restart_required=result.restart_required,
            post_issues=tuple(post_issues),
            evidence_path=path,
        )
