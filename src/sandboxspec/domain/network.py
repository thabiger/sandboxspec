"""Pure network policy models, matching, suppression and plan construction.

Safety note: these rules compare desired and observed policy data only. Native
command execution, JSON parsing and configuration loading live in outer layers.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import cast

from sandboxspec.domain import values
from sandboxspec.domain import variables as variable_resolver
from sandboxspec.domain.catalog import ProfileRuleSpec
from sandboxspec.domain.operations import WhitespaceHandling


class RuleDecision(StrEnum):
    """Supported network policy rule decisions."""

    ALLOW = "allow"
    DENY = "deny"


class RuleOrigin(StrEnum):
    """Native policy rule origins observed in effective state."""

    LOCAL = "local"
    SCOPED = "scoped"
    KIT = "kit"
    GLOBAL = "global"
    ORGANIZATION = "organization"


class PolicyAction(StrEnum):
    """Reviewed policy operations emitted by planning."""

    ADD = "add"
    REVOKE = "revoke"


_INHERITED_ORIGINS = frozenset({RuleOrigin.KIT, RuleOrigin.GLOBAL, RuleOrigin.ORGANIZATION})
_LOCAL_ORIGINS = frozenset({RuleOrigin.LOCAL, RuleOrigin.SCOPED})


def _coerce_decision(value: RuleDecision | str) -> RuleDecision | str:
    """Normalize known decisions while tolerating legacy unknown strings."""
    if isinstance(value, RuleDecision):
        return value
    if value in {RuleDecision.ALLOW, RuleDecision.DENY}:
        return RuleDecision(value)
    return cast("RuleDecision", value)


def _coerce_origin(value: RuleOrigin | str) -> RuleOrigin | str:
    """Normalize known origins while tolerating legacy unknown strings."""
    if isinstance(value, RuleOrigin):
        return value
    try:
        return RuleOrigin(value)
    except ValueError:
        return cast("RuleOrigin", value)


def _coerce_action(value: PolicyAction | str) -> PolicyAction | str:
    """Normalize known actions while tolerating legacy unknown strings."""
    if isinstance(value, PolicyAction):
        return value
    try:
        return PolicyAction(value)
    except ValueError:
        return cast("PolicyAction", value)


def _normalize_destination(destination: str) -> str:
    return destination.strip().lower().rstrip(".")


@dataclass(frozen=True)
class NetworkRule:
    """A desired network allow or deny rule with optional HTTP qualifiers."""

    destination: str
    decision: RuleDecision | str
    protocol: str = "tcp"
    method: str | None = None
    path: str | None = None
    query: tuple[tuple[str, str], ...] = ()
    reason: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "decision", _coerce_decision(self.decision))

    def identity(self) -> tuple[object, ...]:
        """Return the full rule identity used for deduplication."""
        return (
            str(self.decision),
            _normalize_destination(self.destination),
            self.protocol,
            self.method,
            self.path,
            self.query,
        )

    def target_identity(self) -> tuple[object, ...]:
        """Return the target portion of a rule identity."""
        return (
            _normalize_destination(self.destination),
            self.protocol,
            self.method,
            self.path,
            self.query,
        )

    def native_argv(self, sandbox: str) -> list[str]:
        """Build the native policy add-command for this rule."""
        return list(policy_add_argv(self, sandbox))

    def display(self) -> str:
        """Render a compact human-readable rule description."""
        qualifiers = []
        if self.protocol not in {"tcp", ""}:
            qualifiers.append(f"protocol={self.protocol}")
        if self.method:
            qualifiers.append(f"method={self.method}")
        if self.path:
            qualifiers.append(f"path={self.path}")
        if self.query:
            qualifiers.append("query=" + ",".join(f"{k}={v}" for k, v in self.query))
        suffix = f" [{', '.join(qualifiers)}]" if qualifiers else ""
        return f"{self.decision} {self.destination}{suffix}"


def _protocol_args(protocol: str) -> list[str]:
    if protocol in {"tcp", ""}:
        return []
    native = "tcp" if protocol in {"tcp4", "tcp6"} else protocol
    return ["--protocol", native]


def policy_add_argv(rule: NetworkRule, sandbox: str) -> tuple[str, ...]:
    """Build the native argv tuple that adds a network policy rule."""
    argv = ["sbx", "policy", str(rule.decision), "network", "--sandbox", sandbox]
    argv.extend(_protocol_args(rule.protocol))
    if rule.method:
        argv.extend(["--method", rule.method])
    if rule.path:
        argv.extend(["--path", rule.path])
    for key, value in rule.query:
        argv.extend(["--query", f"{key}={value}"])
    argv.append(rule.destination)
    return tuple(argv)


def policy_revoke_argv(sandbox: str, rule_id: str) -> tuple[str, ...]:
    """Build the native argv tuple that revokes one managed network policy rule."""
    return ("sbx", "policy", "rm", "network", "--sandbox", sandbox, "--id", rule_id)


def _split_bracketed_host(normalized: str) -> tuple[str, str | None]:
    end = normalized.find("]")
    if end < 0:
        return normalized, None
    host = normalized[1:end]
    rest = normalized[end + 1 :]
    return host, rest[1:] if rest.startswith(":") else None


def split_destination(
    value: str, *, whitespace: WhitespaceHandling = WhitespaceHandling.STRIP
) -> tuple[str, str | None]:
    """Split a destination into a normalized host and optional port.

    Args:
        value: Destination such as ``example.com:443`` or ``[::1]:8443``.
        whitespace: Whether surrounding whitespace is removed before parsing.

    Returns:
        The normalized host and optional port string.
    """
    normalized = value.strip() if whitespace is WhitespaceHandling.STRIP else value
    normalized = normalized.lower().rstrip(".")
    if normalized.startswith("["):
        return _split_bracketed_host(normalized)
    if ":" in normalized:
        host, port = normalized.rsplit(":", 1)
        return host, port
    return normalized, None


def _split_target(value: str) -> tuple[str, str | None]:
    return split_destination(value)


def host_pattern_covers(deny_host: str, allow_host: str) -> bool:
    """Return whether a deny host pattern covers an allow host."""
    if deny_host == allow_host:
        return True
    if deny_host.startswith("*."):
        suffix = deny_host[1:]
        return allow_host.endswith(suffix) and allow_host != suffix[1:]
    if deny_host.startswith("**."):
        return allow_host.endswith(deny_host[2:])
    return False


def destination_covers(
    deny_destination: str,
    allow_destination: str,
    *,
    whitespace: WhitespaceHandling = WhitespaceHandling.STRIP,
) -> bool:
    """Return whether a deny destination covers an allow destination."""
    deny_host, deny_port = split_destination(deny_destination, whitespace=whitespace)
    allow_host, allow_port = split_destination(allow_destination, whitespace=whitespace)
    if deny_port is not None and allow_port is not None and deny_port != allow_port:
        return False
    return host_pattern_covers(deny_host, allow_host)


def _rule_from_config(entry: Mapping[str, object], decision: RuleDecision | str) -> NetworkRule:
    query_raw = entry.get("query") or {}
    query = tuple(
        sorted(
            (str(key), str(value))
            for key, value in cast("Mapping[object, object]", query_raw).items()
        )
    )
    return NetworkRule(
        destination=str(entry["destination"]),
        decision=decision,
        protocol=str(entry.get("protocol", "tcp")),
        method=cast("str | None", entry.get("method")),
        path=cast("str | None", entry.get("path")),
        query=query,
        reason=str(entry.get("reason", "")),
    )


@dataclass
class ComposedRules:
    """Composed allow and deny rules plus suppression and origin metadata."""

    allows: list[NetworkRule] = field(default_factory=list)
    denies: list[NetworkRule] = field(default_factory=list)
    suppressed_allows: list[NetworkRule] = field(default_factory=list)
    origins: dict[tuple[object, ...], list[str]] = field(default_factory=dict)
    resolutions: list[tuple[str, variable_resolver.ResolvedValue]] = field(default_factory=list)

    def all_rules(self) -> list[NetworkRule]:
        """Return denies followed by allows for deterministic planning."""
        return [*self.denies, *self.allows]


def _rule_mapping(entry: Mapping[str, object] | ProfileRuleSpec) -> dict[str, object]:
    if isinstance(entry, ProfileRuleSpec):
        return entry.to_dict()
    return dict(entry)


def _resolve_rule_entry(
    entry: Mapping[str, object] | ProfileRuleSpec,
    where: str,
    decision: RuleDecision | str,
    variables: Mapping[str, str] | None,
    resolutions: list[tuple[str, variable_resolver.ResolvedValue]],
) -> dict[str, object]:
    mapping = _rule_mapping(entry)
    destination = mapping.get("destination")
    if not isinstance(destination, str) or "${" not in destination:
        return mapping
    resolved = variable_resolver.resolve_with_info(destination, variables or {}, where)
    resolutions.append((where, resolved))
    resolved_entry = {**mapping, "destination": resolved.resolved}
    return values.validate_rule(resolved_entry, where, decision=str(decision))


@dataclass(frozen=True)
class NativeRule:
    """A parsed native policy rule with its native identity and scope."""

    id: str
    name: str
    policy_id: str
    scope: str
    applies_to: str
    decision: RuleDecision | str
    resources: tuple[str, ...]
    resource_type: str
    origin: RuleOrigin | str
    layer: str
    status: str
    editable: bool
    sandbox_id: str | None
    protocol: str
    method: str | None = None
    path: str | None = None
    query: tuple[tuple[str, str], ...] = ()
    actions: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "decision", _coerce_decision(self.decision))
        object.__setattr__(self, "origin", _coerce_origin(self.origin))

    @staticmethod
    def _protocol_family(value: str) -> str:
        if value in {"tcp", "tcp4", "tcp6", ""}:
            return "tcp"
        if value in {"udp", "udp4", "udp6"}:
            return "udp"
        return value

    def _resources_match(self, rule: NetworkRule) -> bool:
        target = _normalize_destination(rule.destination)
        return target in {_normalize_destination(resource) for resource in self.resources}

    def _protocol_matches(self, rule: NetworkRule) -> bool:
        native_protocols = {
            self._protocol_family(item) for item in self.protocol.split(",") if item
        }
        return (
            not rule.protocol
            or not native_protocols
            or self._protocol_family(rule.protocol) in native_protocols
        )

    def _method_matches(self, rule: NetworkRule) -> bool:
        return not rule.method or (self.method or "").upper() == rule.method.upper()

    def _path_matches(self, rule: NetworkRule) -> bool:
        return not rule.path or self.path == rule.path

    def _query_matches(self, rule: NetworkRule) -> bool:
        return not (rule.query and self.query != rule.query)

    def is_inherited(self) -> bool:
        """Return whether this native rule is inherited or otherwise immutable."""
        return (
            self.origin in _INHERITED_ORIGINS
            or self.scope == "global"
            or (self.origin == RuleOrigin.SCOPED and not self.editable)
        )

    def is_editable_local(self) -> bool:
        """Return whether this native rule is an editable local or scoped rule."""
        return self.origin in _LOCAL_ORIGINS and self.editable

    def is_inherited_override(self) -> bool:
        """Return whether an opposite rule is reported as an inherited override."""
        return self.origin in _INHERITED_ORIGINS or not self.editable

    def denies_conflict(self, rule: NetworkRule) -> bool:
        """Return whether this native rule has the opposite decision for a desired rule."""
        return self.decision != rule.decision and self.matches(_opposite_rule(rule, self))

    def matches(self, rule: NetworkRule) -> bool:
        """Return whether this native rule satisfies a desired rule."""
        return (
            self.decision == rule.decision
            and self.resource_type == "network"
            and self._resources_match(rule)
            and self._protocol_matches(rule)
            and self._method_matches(rule)
            and self._path_matches(rule)
            and self._query_matches(rule)
        )

    def applies_to_sandbox(self, sandbox: str) -> bool:
        """Return whether this native rule applies to a sandbox."""
        if self.applies_to in {"all", "global"} or self.scope == "global":
            return True
        if self.sandbox_id == sandbox:
            return True
        return self.applies_to == f"sandbox:{sandbox}"


@dataclass(frozen=True)
class PolicyOperation:
    """One add or revoke operation in a policy plan."""

    action: PolicyAction | str  # add or revoke
    rule: NetworkRule | None
    native_rule_id: str | None
    reason: str
    argv: tuple[str, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "action", _coerce_action(self.action))


@dataclass
class PolicyPlan:
    """Reviewed policy operations plus drift and override observations."""

    sandbox: str
    operations: list[PolicyOperation] = field(default_factory=list)
    satisfied: list[NetworkRule] = field(default_factory=list)
    inherited: list[NativeRule] = field(default_factory=list)
    unmanaged: list[NativeRule] = field(default_factory=list)
    suppressed_allows: list[NetworkRule] = field(default_factory=list)
    overrides: list[str] = field(default_factory=list)
    conflicts: list[str] = field(default_factory=list)


def _opposite_rule(rule: NetworkRule, native: NativeRule) -> NetworkRule:
    return NetworkRule(
        destination=rule.destination,
        decision=native.decision,
        protocol=rule.protocol,
        method=rule.method,
        path=rule.path,
        query=rule.query,
    )


def _record_observations(plan: PolicyPlan, rule: NetworkRule, opposite: list[NativeRule]) -> None:
    inherited_opposite: list[NativeRule] = []
    local_opposite: list[NativeRule] = []
    for item in opposite:
        target = inherited_opposite if item.is_inherited_override() else local_opposite
        target.append(item)
    if inherited_opposite:
        plan.overrides.append(
            f"{rule.display()} will supersede inherited rule(s): "
            + ", ".join(f"{item.id} ({item.origin})" for item in inherited_opposite)
        )
    if local_opposite:
        plan.conflicts.append(
            f"{rule.display()} conflicts with editable local rule(s): "
            + ", ".join(f"{item.id} ({item.origin})" for item in local_opposite)
        )


def _add_desired_operation(
    plan: PolicyPlan,
    effective: Sequence[NativeRule],
    rule: NetworkRule,
) -> None:
    if any(native.matches(rule) for native in effective):
        plan.satisfied.append(rule)
        return
    opposite = [native for native in effective if native.denies_conflict(rule)]
    if opposite:
        _record_observations(plan, rule, opposite)
    plan.operations.append(
        PolicyOperation(
            action=PolicyAction.ADD,
            rule=rule,
            native_rule_id=None,
            reason="desired rule is not effective",
            argv=policy_add_argv(rule, plan.sandbox),
        )
    )


def _is_unmanaged_rule(native: NativeRule, desired: ComposedRules) -> bool:
    return native.is_editable_local() and not any(
        native.matches(rule) for rule in desired.all_rules()
    )


def _revoke_operation(sandbox: str, native: NativeRule) -> PolicyOperation:
    return PolicyOperation(
        action=PolicyAction.REVOKE,
        rule=None,
        native_rule_id=native.id,
        reason="managed rule is no longer desired",
        argv=policy_revoke_argv(sandbox, native.id),
    )


def _observe_native_rule(
    plan: PolicyPlan,
    native: NativeRule,
    desired: ComposedRules,
    owned: set[str],
) -> None:
    if native.resource_type != "network":
        return
    if native.id in owned:
        if not any(native.matches(rule) for rule in desired.all_rules()):
            plan.operations.append(_revoke_operation(plan.sandbox, native))
        return
    if native.is_inherited():
        plan.inherited.append(native)
    elif _is_unmanaged_rule(native, desired):
        plan.unmanaged.append(native)


def plan_policy(
    *,
    sandbox: str,
    desired: ComposedRules,
    native_rules: Sequence[NativeRule],
    owned_rule_ids: Iterable[str] = (),
) -> PolicyPlan:
    """Compare desired rules to native rules and build a policy plan.

    Desired rules are satisfied only by an exact native decision. Inherited kit
    or global rules that conflict with a desired deny are reported as overrides;
    editable local conflicts are reported as blocking conflicts. Rules recorded
    as owned but no longer desired become revoke operations. Unknown native
    rules are reported as inherited or unmanaged and are never removed here.

    Args:
        sandbox: Verified project sandbox name.
        desired: Composed desired allow/deny rules.
        native_rules: Parsed native rules.
        owned_rule_ids: Rule IDs recorded in the project receipt.

    Returns:
        A reviewed policy plan with operations, drift and override observations.
    """
    owned = set(owned_rule_ids)
    plan = PolicyPlan(sandbox=sandbox, suppressed_allows=list(desired.suppressed_allows))
    effective = [rule for rule in native_rules if rule.applies_to_sandbox(sandbox)]
    for rule in desired.all_rules():
        _add_desired_operation(plan, effective, rule)
    for native in effective:
        _observe_native_rule(plan, native, desired, owned)
    return plan


def matching_owned_rule_ids(
    native_rules: Sequence[NativeRule],
    desired: ComposedRules,
    sandbox: str,
) -> list[str]:
    """Return local editable rules that exactly satisfy desired intent.

    This is used only for explicit adoption after an interrupted automation run;
    it is never called to adopt kit, global, administrator or unknown rules.
    """
    ids: set[str] = set()
    for native in native_rules:
        if not native.is_editable_local() or native.sandbox_id != sandbox:
            continue
        if any(native.matches(rule) for rule in desired.all_rules()):
            ids.add(native.id)
    return sorted(ids)


@dataclass(frozen=True)
class PolicyCheck:
    """A read-only native policy decision for one target."""

    target: str
    decision: RuleDecision | str
    allowed: bool
    rule: str
    context: str
    reason: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "decision", _coerce_decision(self.decision))


@dataclass(frozen=True)
class PolicyViolation:
    """A desired rule whose effective native decision differs."""

    rule: NetworkRule
    actual: PolicyCheck
    reason: str


@dataclass
class PolicyApplyResult:
    """Native rule IDs added and revoked by a policy apply."""

    added_rule_ids: list[str] = field(default_factory=list)
    revoked_rule_ids: list[str] = field(default_factory=list)
    native_rules: list[NativeRule] = field(default_factory=list)


def _probe_target(destination: str) -> str:
    host, port = _split_target(destination)
    if "*" in host:
        host = host.replace("**", "probe").replace("*", "probe")
    return f"{host}:{port}" if port else host
