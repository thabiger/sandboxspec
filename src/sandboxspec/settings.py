"""Generic, metadata-driven reconciliation of native Docker Sandboxes settings.

There is deliberately no per-key Python mapping. Native metadata supplies the
type; configuration supplies arbitrary native keys and JSON-compatible values.
"""

from __future__ import annotations

import json
import logging
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from sandboxspec.adapters.native_runner import Runner, display_argv
from sandboxspec.domain.catalog import PlatformSpec
from sandboxspec.domain.errors import (
    AppError,
    CapabilityError,
    ConfigError,
    ConflictError,
    SecurityBlock,
)
from sandboxspec.domain.secrets import redact_text

TRUE_TEXT = "true"
FALSE_TEXT = "false"
CONTROL_CHAR_LIMIT = 0x20
logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class SettingMeta:
    """Native metadata and effective value for one setting."""

    key: str
    type: str
    value: Any
    default: Any
    source: str
    description: str = ""
    requires_restart: bool = False
    env_var: str | None = None
    feature_flag: bool = False


@dataclass(frozen=True)
class SettingChange:
    """One reviewed native setting set or unset operation."""

    action: str
    key: str
    current: Any
    desired: Any
    source: str
    native_type: str
    argv: tuple[str, ...]
    requires_restart: bool = False
    effective_unchanged: bool = False
    blocked_reason: str | None = None


@dataclass
class ApplyResult:
    """Result of applying reviewed settings changes."""

    applied: list[SettingChange] = field(default_factory=list)
    skipped: list[SettingChange] = field(default_factory=list)
    restart_required: bool = False
    post_metadata: dict[str, SettingMeta] = field(default_factory=dict)


def _parse_metadata(raw: Any) -> dict[str, SettingMeta]:
    if not isinstance(raw, list):
        raise CapabilityError("sbx settings metadata is not a JSON array")
    result: dict[str, SettingMeta] = {}
    for index, item in enumerate(raw):
        if not isinstance(item, dict):
            raise CapabilityError(f"settings metadata entry {index} is not an object")
        key = item.get("key")
        native_type = item.get("type")
        if not isinstance(key, str) or not key:
            raise CapabilityError(f"settings metadata entry {index} has no key")
        if native_type not in {"bool", "int", "float", "string", "json"}:
            raise CapabilityError(f"unsupported native setting type for {key}: {native_type!r}")
        result[key] = SettingMeta(
            key=key,
            type=native_type,
            value=item.get("value"),
            default=item.get("default"),
            source=str(item.get("source", "unknown")),
            description=str(item.get("description", "")),
            requires_restart=bool(item.get("requires_restart", False)),
            env_var=item.get("env_var") if isinstance(item.get("env_var"), str) else None,
            feature_flag=bool(item.get("feature_flag", False)),
        )
    return result


def load_metadata(runner: Runner, extra_keys: Sequence[str] = ()) -> dict[str, SettingMeta]:
    """Load native setting metadata, querying declared hidden keys."""
    result = runner.run(["sbx", "settings", "ls", "--format", "json"])
    try:
        raw = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise CapabilityError("could not parse `sbx settings ls --format json`") from exc
    metadata = _parse_metadata(raw)
    for key in extra_keys:
        if key in metadata:
            continue
        try:
            metadata[key] = get_metadata(runner, key)
        except AppError as exc:
            # Missing keys remain missing; callers turn that into an explicit
            # capability/security issue rather than guessing a type or default.
            logger.warning(
                "hidden setting metadata unavailable: key=%s error=%s",
                key,
                redact_text(str(exc)),
            )
            continue
    return metadata


def get_metadata(runner: Runner, key: str) -> SettingMeta:
    """Load metadata for one native setting."""
    result = runner.run(["sbx", "settings", "get", key, "--json"])
    try:
        raw = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise CapabilityError(f"could not parse `sbx settings get {key} --json`") from exc
    return _parse_metadata([raw])[key]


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


def _is_json_compatible(value: Any) -> bool:
    try:
        json.dumps(value, allow_nan=False)
    except (TypeError, ValueError):
        return False
    return True


def _check_desired_type(meta: SettingMeta, value: Any) -> None:
    if value is None:
        raise ConfigError(f"null is not a supported value for native setting {meta.key}")
    if meta.type == "bool":
        if not isinstance(value, bool):
            raise ConfigError(f"{meta.key} is a native bool; got {type(value).__name__}")
    elif meta.type == "int":
        if isinstance(value, bool) or not isinstance(value, int):
            raise ConfigError(f"{meta.key} is a native int; got {type(value).__name__}")
    elif meta.type == "float":
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ConfigError(f"{meta.key} is a native float; got {type(value).__name__}")
        if not math.isfinite(float(value)):
            raise ConfigError(f"{meta.key} requires a finite float")
    elif meta.type == "string":
        if not isinstance(value, str):
            raise ConfigError(f"{meta.key} is a native string; got {type(value).__name__}")
        if any(ord(char) < CONTROL_CHAR_LIMIT for char in value):
            raise ConfigError(f"{meta.key} may not contain control characters")
    elif meta.type == "json" and not _is_json_compatible(value):
        raise ConfigError(f"{meta.key} is a native JSON value; value is not JSON-compatible")


def serialize_value(meta: SettingMeta, value: Any) -> str:
    """Serialize a value as one native argv string by native type."""
    _check_desired_type(meta, value)
    if meta.type == "bool":
        return TRUE_TEXT if value else FALSE_TEXT
    if meta.type == "int":
        return str(int(value))
    if meta.type == "float":
        return repr(float(value))
    if meta.type == "string":
        return value
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _semantic_equal(left: Any, right: Any) -> bool:
    if isinstance(left, bool) or isinstance(right, bool):
        return type(left) is type(right) and left == right
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return left == right
    return left == right


def _serialized_desired(meta: SettingMeta, value: Any) -> str:
    return serialize_value(meta, value)


def plan_settings(
    metadata: Mapping[str, SettingMeta],
    desired_set: Mapping[str, Any],
    desired_unset: Sequence[str],
) -> list[SettingChange]:
    """Build typed set and unset changes and detect env overrides."""
    changes: list[SettingChange] = []
    for key, desired in desired_set.items():
        meta = metadata.get(key)
        if meta is None:
            raise CapabilityError(
                f"native setting {key!r} is not present in the installed metadata; "
                "refusing to guess its type or default"
            )
        _check_desired_type(meta, desired)
        serialized = _serialized_desired(meta, desired)
        argv = ("sbx", "settings", "set", key, serialized)
        if _semantic_equal(meta.value, desired):
            changes.append(
                SettingChange(
                    action="set",
                    key=key,
                    current=meta.value,
                    desired=desired,
                    source=meta.source,
                    native_type=meta.type,
                    argv=argv,
                    requires_restart=meta.requires_restart,
                    effective_unchanged=True,
                )
            )
            continue
        blocked = None
        if meta.source == "envvar":
            blocked = (
                f"effective value for {key} is supplied by an environment variable; "
                "setting an override would not change the effective value"
            )
        changes.append(
            SettingChange(
                action="set",
                key=key,
                current=meta.value,
                desired=desired,
                source=meta.source,
                native_type=meta.type,
                argv=argv,
                requires_restart=meta.requires_restart,
                blocked_reason=blocked,
            )
        )
    for key in desired_unset:
        meta = metadata.get(key)
        if meta is None:
            raise CapabilityError(
                f"native setting {key!r} is not present in the installed metadata; "
                "refusing to guess its type"
            )
        if meta.source == "default":
            changes.append(
                SettingChange(
                    action="unset",
                    key=key,
                    current=meta.value,
                    desired=None,
                    source=meta.source,
                    native_type=meta.type,
                    argv=("sbx", "settings", "unset", key),
                    requires_restart=meta.requires_restart,
                    effective_unchanged=True,
                )
            )
            continue
        blocked = None
        if meta.source == "envvar":
            blocked = (
                f"effective value for {key} is supplied by an environment variable; "
                "unsetting the stored override will not change the effective value"
            )
        changes.append(
            SettingChange(
                action="unset",
                key=key,
                current=meta.value,
                desired=None,
                source=meta.source,
                native_type=meta.type,
                argv=("sbx", "settings", "unset", key),
                requires_restart=meta.requires_restart,
                blocked_reason=blocked,
            )
        )
    return changes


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


def apply_settings(
    runner: Runner,
    changes: Sequence[SettingChange],
    *,
    confirmed: bool,
    extra_keys: Sequence[str] = (),
) -> ApplyResult:
    """Apply reviewed native setting changes and verify convergence.

    Re-reads native metadata immediately before mutation to reject stale
    approvals, executes only the reviewed ``sbx settings set/unset`` argv
    vectors, then re-reads effective state and verifies that the requested
    values actually won. Environment-variable overrides block apply rather than
    being reported as success.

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
    if not confirmed:
        raise SecurityBlock("explicit confirmation is required before applying host settings")
    actionable = [change for change in changes if not change.effective_unchanged]
    blocked = [change for change in actionable if change.blocked_reason]
    if blocked:
        keys = ", ".join(change.key for change in blocked)
        raise SecurityBlock(f"settings plan is blocked by environment overrides: {keys}")
    logger.info("applying host setting changes: actionable=%d", len(actionable))

    before = load_metadata(runner, extra_keys)
    for change in actionable:
        current_meta = before.get(change.key)
        if current_meta is None:
            raise ConflictError(f"setting disappeared before apply: {change.key}")
        if not _semantic_equal(current_meta.value, change.current):
            raise ConflictError(
                f"settings plan is stale for {change.key}: observed {current_meta.value!r}, "
                f"plan expected {change.current!r}"
            )

    result = ApplyResult()
    for change in actionable:
        runner.run(list(change.argv))
        result.applied.append(change)
        result.restart_required = result.restart_required or change.requires_restart
    result.post_metadata = load_metadata(runner, extra_keys)
    for change in actionable:
        post = result.post_metadata.get(change.key)
        if post is None:
            raise ConflictError(f"setting disappeared after apply: {change.key}")
        if change.action == "set":
            if not _semantic_equal(post.value, change.desired):
                raise ConflictError(
                    f"effective value did not converge for {change.key}: {post.value!r} "
                    f"(source: {post.source})"
                )
        elif post.source == "override":
            raise ConflictError(f"setting override still present after unset: {change.key}")
    result.skipped = [change for change in changes if change.effective_unchanged]
    logger.info(
        "applied host setting changes: applied=%d skipped=%d",
        len(result.applied),
        len(result.skipped),
    )
    return result


@dataclass(frozen=True)
class AssertionViolation:
    """One failed generic setting assertion."""

    key: str
    expected: Any
    actual: Any
    source: str
    reason: str


def check_assertions(
    metadata: Mapping[str, SettingMeta],
    assertions: Mapping[str, Any],
) -> list[AssertionViolation]:
    """Evaluate generic equality assertions against native metadata."""
    violations: list[AssertionViolation] = []
    for key, expected in assertions.items():
        meta = metadata.get(key)
        if meta is None:
            violations.append(
                AssertionViolation(
                    key, expected, None, "missing", "native setting is not installed"
                )
            )
            continue
        if not _semantic_equal(meta.value, expected):
            reason = "effective value differs"
            if meta.source == "envvar":
                reason = "environment variable supplies a different effective value"
            violations.append(AssertionViolation(key, expected, meta.value, meta.source, reason))
    return violations
