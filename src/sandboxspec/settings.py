"""Compatibility shim for the settings domain, adapter and apply orchestration.

Setting models, type rules, planning and assertions live in
:mod:`sandboxspec.domain.settings`; native metadata loading and set/unset
command execution live in :mod:`sandboxspec.adapters.sbx_settings`. Legacy
imports keep working here. Plan formatting is temporarily retained in this
compatibility shim until presentation extraction.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence

from sandboxspec.adapters.native_runner import Runner, display_argv
from sandboxspec.adapters.sbx_settings import SbxSettingsGateway, _parse_metadata
from sandboxspec.domain import settings as _domain
from sandboxspec.domain.catalog import PlatformSpec
from sandboxspec.domain.errors import (
    AppError,
    CapabilityError,
    ConfigError,
    ConflictError,
    SecurityBlock,
)
from sandboxspec.domain.secrets import redact_text
from sandboxspec.domain.settings import (
    CONTROL_CHAR_LIMIT,
    FALSE_TEXT,
    TRUE_TEXT,
    ApplyResult,
    AssertionViolation,
    SettingChange,
    SettingMeta,
    SettingType,
    _check_desired_type,
    _is_json_compatible,
    _semantic_equal,
    check_assertions,
    plan_settings,
    platform_keys,
    serialize_value,
)
from sandboxspec.services.ports import NativeSettingsGateway

logger = logging.getLogger(__name__)


def load_metadata(runner: Runner, extra_keys: Sequence[str] = ()) -> dict[str, SettingMeta]:
    """Load native setting metadata, querying declared hidden keys."""
    return SbxSettingsGateway(runner).load_metadata(extra_keys)


def get_metadata(runner: Runner, key: str) -> SettingMeta:
    """Load metadata for one native setting."""
    return SbxSettingsGateway(runner).get_metadata(key)


def format_setting_plan(changes: Sequence[SettingChange]) -> str:
    """Render a redacted host settings plan."""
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
        lines.append(f"      {display_argv(change.argv)}")
    return "\n".join(lines)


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
    actionable = _domain.actionable_changes(changes, confirmed=confirmed)
    logger.info("applying host setting changes: actionable=%d", len(actionable))

    before = gateway.load_metadata(extra_keys)
    _domain.verify_apply_preconditions(actionable, before)

    result = ApplyResult()
    for change in actionable:
        gateway.execute(change)
        result.applied.append(change)
        result.restart_required = result.restart_required or change.requires_restart
    result.post_metadata = gateway.load_metadata(extra_keys)
    _domain.verify_apply_convergence(actionable, result.post_metadata)
    result.skipped = [change for change in changes if change.effective_unchanged]
    logger.info(
        "applied host setting changes: applied=%d skipped=%d",
        len(result.applied),
        len(result.skipped),
    )
    return result


def apply_settings(
    runner: Runner,
    changes: Sequence[SettingChange],
    *,
    confirmed: bool,
    extra_keys: Sequence[str] = (),
) -> ApplyResult:
    """Apply reviewed native setting changes and verify convergence.

    Compatibility wrapper that binds a native ``sbx`` settings gateway to the
    supplied runner and delegates to :func:`apply_settings_with_gateway`.

    Args:
        runner: Trusted native command runner.
        changes: Reviewed setting changes produced by :func:`plan_settings`.
        confirmed: Caller approved the exact reviewed plan.
        extra_keys: Declared hidden setting keys to query per key.

    Returns:
        Applied and skipped changes plus post-apply metadata.

    Raises:
        SecurityBlock: Confirmation is missing or an env override blocks apply.
        ConflictError: The plan is stale or an effective value does not converge.
    """
    return apply_settings_with_gateway(
        SbxSettingsGateway(runner),
        changes,
        confirmed=confirmed,
        extra_keys=extra_keys,
    )


__all__ = [
    "CONTROL_CHAR_LIMIT",
    "FALSE_TEXT",
    "TRUE_TEXT",
    "AppError",
    "ApplyResult",
    "AssertionViolation",
    "CapabilityError",
    "ConfigError",
    "ConflictError",
    "NativeSettingsGateway",
    "PlatformSpec",
    "Runner",
    "SecurityBlock",
    "SettingChange",
    "SettingMeta",
    "SettingType",
    "_check_desired_type",
    "_is_json_compatible",
    "_parse_metadata",
    "_semantic_equal",
    "apply_settings",
    "apply_settings_with_gateway",
    "check_assertions",
    "display_argv",
    "format_setting_plan",
    "get_metadata",
    "load_metadata",
    "plan_settings",
    "platform_keys",
    "redact_text",
    "serialize_value",
]
