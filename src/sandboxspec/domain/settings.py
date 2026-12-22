"""Pure setting models, type rules, planning and assertion checks.

There is deliberately no per-key Python mapping. Native metadata supplies the
type; configuration supplies arbitrary native keys and JSON-compatible values.
Metadata loading and native command execution live in
``sandboxspec.adapters.sbx_settings``.
"""

from __future__ import annotations

import json
import math
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import cast

from sandboxspec.domain.catalog import PlatformSpec
from sandboxspec.domain.errors import (
    CapabilityError,
    ConfigError,
    ConflictError,
    SecurityBlock,
)
from sandboxspec.domain.operations import Confirmation
from sandboxspec.domain.secrets import display_argv, redact_text

TRUE_TEXT = "true"
FALSE_TEXT = "false"
CONTROL_CHAR_LIMIT = 0x20


class SettingType(StrEnum):
    """Supported native Docker Sandboxes setting value types."""

    BOOL = "bool"
    INT = "int"
    FLOAT = "float"
    STRING = "string"
    JSON = "json"


_NATIVE_TYPE_VALUES = frozenset(setting_type.value for setting_type in SettingType)


def _coerce_setting_type(value: object) -> SettingType:
    """Normalize legacy native type strings while preserving unknown strings."""
    if isinstance(value, SettingType):
        return value
    if isinstance(value, str) and value in _NATIVE_TYPE_VALUES:
        return SettingType(value)
    # Direct constructor callers historically could carry an arbitrary string;
    # keep it available so serialization fallback behavior is unchanged.
    return cast("SettingType", value)


@dataclass(frozen=True)
class SettingMeta:
    """Native metadata and effective value for one setting."""

    key: str
    type: SettingType
    value: object
    default: object
    source: str
    description: str = ""
    requires_restart: bool = False
    env_var: str | None = None
    feature_flag: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "type", _coerce_setting_type(self.type))


@dataclass(frozen=True)
class SettingChange:
    """One reviewed native setting set or unset operation."""

    action: str
    key: str
    current: object
    desired: object
    source: str
    native_type: SettingType
    argv: tuple[str, ...]
    requires_restart: bool = False
    effective_unchanged: bool = False
    blocked_reason: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "native_type", _coerce_setting_type(self.native_type))


@dataclass
class ApplyResult:
    """Result of applying reviewed settings changes."""

    applied: list[SettingChange] = field(default_factory=list)
    skipped: list[SettingChange] = field(default_factory=list)
    restart_required: bool = False
    post_metadata: dict[str, SettingMeta] = field(default_factory=dict)


@dataclass(frozen=True)
class AssertionViolation:
    """One failed generic setting assertion."""

    key: str
    expected: object
    actual: object
    source: str
    reason: str


def _format_change_header(change: SettingChange) -> str:
    if change.effective_unchanged:
        return f"  = {change.key}: already effective (source: {change.source})"
    return f"  ~ {change.key}: {change.current!r} -> {change.desired!r} (source: {change.source})"


def _format_change_details(change: SettingChange) -> list[str]:
    lines: list[str] = []
    if change.blocked_reason:
        lines.append(f"      BLOCKED: {redact_text(change.blocked_reason)}")
    if change.requires_restart and not change.effective_unchanged:
        lines.append("      requires daemon restart after apply")
    lines.append(f"      {display_argv(change.argv)}")
    return lines


def format_setting_plan(changes: Sequence[SettingChange]) -> str:
    """Render a redacted host settings plan with stable line order."""
    if not changes:
        return "No host settings changes."
    lines: list[str] = []
    for change in changes:
        lines.append(_format_change_header(change))
        lines.extend(_format_change_details(change))
    return "\n".join(lines)


def platform_keys(platform: PlatformSpec) -> list[str]:
    """Keys referenced by the trusted platform file, including hidden settings.

    `sbx settings ls` omits some feature-flag records (for example `feature.ssh`
    in v0.56.0), so the reconciler must also query per-key metadata for every
    key the operator declared.
    """
    keys = set(platform.sbx.settings.set)
    keys.update(platform.sbx.settings.unset)
    keys.update(platform.security.assertions.sbx.settings)
    return sorted(keys)


def _is_json_compatible(value: object) -> bool:
    try:
        json.dumps(value, allow_nan=False)
    except (TypeError, ValueError):
        return False
    return True


def _validate_bool(meta: SettingMeta, value: object) -> None:
    if not isinstance(value, bool):
        raise ConfigError(f"{meta.key} is a native bool; got {type(value).__name__}")


def _validate_int(meta: SettingMeta, value: object) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{meta.key} is a native int; got {type(value).__name__}")


def _validate_float(meta: SettingMeta, value: object) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"{meta.key} is a native float; got {type(value).__name__}")
    if not math.isfinite(float(value)):
        raise ConfigError(f"{meta.key} requires a finite float")


def _validate_string(meta: SettingMeta, value: object) -> None:
    if not isinstance(value, str):
        raise ConfigError(f"{meta.key} is a native string; got {type(value).__name__}")
    if any(ord(char) < CONTROL_CHAR_LIMIT for char in value):
        raise ConfigError(f"{meta.key} may not contain control characters")


def _validate_json(meta: SettingMeta, value: object) -> None:
    if not _is_json_compatible(value):
        raise ConfigError(f"{meta.key} is a native JSON value; value is not JSON-compatible")


@dataclass(frozen=True)
class _SettingTypeSpec:
    """Validator and serializer pair for one supported native setting type."""

    validate: Callable[[SettingMeta, object], None]
    serialize: Callable[[object], str]


def _serialize_bool(value: object) -> str:
    return TRUE_TEXT if cast("bool", value) else FALSE_TEXT


def _serialize_int(value: object) -> str:
    return str(int(cast("int", value)))


def _serialize_float(value: object) -> str:
    return repr(float(cast("int | float", value)))


def _serialize_string(value: object) -> str:
    return cast("str", value)


def _serialize_json(value: object) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


_SETTING_TYPE_SPECS: dict[SettingType, _SettingTypeSpec] = {
    SettingType.BOOL: _SettingTypeSpec(_validate_bool, _serialize_bool),
    SettingType.INT: _SettingTypeSpec(_validate_int, _serialize_int),
    SettingType.FLOAT: _SettingTypeSpec(_validate_float, _serialize_float),
    SettingType.STRING: _SettingTypeSpec(_validate_string, _serialize_string),
    SettingType.JSON: _SettingTypeSpec(_validate_json, _serialize_json),
}


def _check_desired_type(meta: SettingMeta, value: object) -> None:
    if value is None:
        raise ConfigError(f"null is not a supported value for native setting {meta.key}")
    spec = _SETTING_TYPE_SPECS.get(meta.type)
    if spec is not None:
        spec.validate(meta, value)


def serialize_value(meta: SettingMeta, value: object) -> str:
    """Serialize a value as one native argv string by native type."""
    _check_desired_type(meta, value)
    spec = _SETTING_TYPE_SPECS.get(meta.type)
    serializer = spec.serialize if spec is not None else _serialize_json
    return serializer(value)


def _semantic_equal(left: object, right: object) -> bool:
    if isinstance(left, bool) or isinstance(right, bool):
        return type(left) is type(right) and left == right
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return left == right
    return left == right


_ENVVAR_CONSEQUENCES: dict[str, str] = {
    "set": "setting an override would not change the effective value",
    "unset": "unsetting the stored override will not change the effective value",
}


def _blocked_envvar_reason(key: str, source: str, action: str) -> str | None:
    if source != "envvar":
        return None
    return (
        f"effective value for {key} is supplied by an environment variable; "
        f"{_ENVVAR_CONSEQUENCES[action]}"
    )


def _require_metadata(
    metadata: Mapping[str, SettingMeta],
    key: str,
    *,
    include_default_hint: bool,
) -> SettingMeta:
    meta = metadata.get(key)
    if meta is not None:
        return meta
    hint = "type or default" if include_default_hint else "type"
    raise CapabilityError(
        f"native setting {key!r} is not present in the installed metadata; "
        f"refusing to guess its {hint}"
    )


def _build_change(
    meta: SettingMeta,
    *,
    action: str,
    key: str,
    desired: object,
    argv: tuple[str, ...],
) -> SettingChange:
    effective_unchanged = (
        _semantic_equal(meta.value, desired) if action == "set" else meta.source == "default"
    )
    return SettingChange(
        action=action,
        key=key,
        current=meta.value,
        desired=desired,
        source=meta.source,
        native_type=meta.type,
        argv=argv,
        requires_restart=meta.requires_restart,
        effective_unchanged=effective_unchanged,
        blocked_reason=(
            None if effective_unchanged else _blocked_envvar_reason(key, meta.source, action)
        ),
    )


def _plan_set_change(
    metadata: Mapping[str, SettingMeta], key: str, desired: object
) -> SettingChange:
    meta = _require_metadata(metadata, key, include_default_hint=True)
    serialized = serialize_value(meta, desired)
    return _build_change(
        meta,
        action="set",
        key=key,
        desired=desired,
        argv=("sbx", "settings", "set", key, serialized),
    )


def _plan_unset_change(metadata: Mapping[str, SettingMeta], key: str) -> SettingChange:
    meta = _require_metadata(metadata, key, include_default_hint=False)
    return _build_change(
        meta,
        action="unset",
        key=key,
        desired=None,
        argv=("sbx", "settings", "unset", key),
    )


def plan_settings(
    metadata: Mapping[str, SettingMeta],
    desired_set: Mapping[str, object],
    desired_unset: Sequence[str],
) -> list[SettingChange]:
    """Build typed set and unset changes and detect env overrides."""
    changes = [_plan_set_change(metadata, key, desired) for key, desired in desired_set.items()]
    changes.extend(_plan_unset_change(metadata, key) for key in desired_unset)
    return changes


def actionable_changes(
    changes: Sequence[SettingChange],
    *,
    confirmation: Confirmation,
) -> list[SettingChange]:
    """Validate confirmation and env-override blocks, returning actionable changes.

    Args:
        changes: Reviewed setting changes produced by :func:`plan_settings`.
        confirmation: Whether the caller approved the exact reviewed plan.

    Returns:
        Changes that are not already effectively unchanged.

    Raises:
        SecurityBlock: Confirmation is missing or an env override blocks apply.
    """
    if confirmation is not Confirmation.CONFIRMED:
        raise SecurityBlock("explicit confirmation is required before applying host settings")
    actionable = [change for change in changes if not change.effective_unchanged]
    blocked = [change for change in actionable if change.blocked_reason]
    if blocked:
        keys = ", ".join(change.key for change in blocked)
        raise SecurityBlock(f"settings plan is blocked by environment overrides: {keys}")
    return actionable


def verify_apply_preconditions(
    changes: Sequence[SettingChange],
    before: Mapping[str, SettingMeta],
) -> None:
    """Reject settings that vanished or changed after the plan was reviewed.

    Raises:
        ConflictError: A reviewed setting disappeared or its value is stale.
    """
    for change in changes:
        current_meta = before.get(change.key)
        if current_meta is None:
            raise ConflictError(f"setting disappeared before apply: {change.key}")
        if not _semantic_equal(current_meta.value, change.current):
            raise ConflictError(
                f"settings plan is stale for {change.key}: observed {current_meta.value!r}, "
                f"plan expected {change.current!r}"
            )


def _verify_set_convergence(change: SettingChange, post: SettingMeta) -> None:
    if not _semantic_equal(post.value, change.desired):
        raise ConflictError(
            f"effective value did not converge for {change.key}: {post.value!r} "
            f"(source: {post.source})"
        )


def _verify_unset_convergence(change: SettingChange, post: SettingMeta) -> None:
    if post.source == "override":
        raise ConflictError(f"setting override still present after unset: {change.key}")


def _verify_change_convergence(
    change: SettingChange,
    post_metadata: Mapping[str, SettingMeta],
) -> None:
    post = post_metadata.get(change.key)
    if post is None:
        raise ConflictError(f"setting disappeared after apply: {change.key}")
    if change.action == "set":
        _verify_set_convergence(change, post)
    else:
        _verify_unset_convergence(change, post)


def verify_apply_convergence(
    changes: Sequence[SettingChange],
    post_metadata: Mapping[str, SettingMeta],
) -> None:
    """Verify applied values converged and unset overrides disappeared.

    Raises:
        ConflictError: A setting vanished, did not converge or kept its override.
    """
    for change in changes:
        _verify_change_convergence(change, post_metadata)


def _assertion_mismatch_reason(source: str) -> str:
    if source == "envvar":
        return "environment variable supplies a different effective value"
    return "effective value differs"


def _assertion_violation(
    key: str,
    expected: object,
    meta: SettingMeta | None,
) -> AssertionViolation | None:
    if meta is None:
        return AssertionViolation(key, expected, None, "missing", "native setting is not installed")
    if _semantic_equal(meta.value, expected):
        return None
    return AssertionViolation(
        key,
        expected,
        meta.value,
        meta.source,
        _assertion_mismatch_reason(meta.source),
    )


def check_assertions(
    metadata: Mapping[str, SettingMeta],
    assertions: Mapping[str, object],
) -> list[AssertionViolation]:
    """Evaluate generic equality assertions against native metadata."""
    violations: list[AssertionViolation] = []
    for key, expected in assertions.items():
        violation = _assertion_violation(key, expected, metadata.get(key))
        if violation is not None:
            violations.append(violation)
    return violations
