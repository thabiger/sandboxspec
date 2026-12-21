"""Scoped network profile composition and native policy reconciliation.

Docker Sandboxes remains the policy authority. This module only composes
reviewed rules, tracks rules it added, and compares desired intent with native
effective state.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

from sandboxspec import config
from sandboxspec.adapters.catalog_repository import CatalogRepository
from sandboxspec.adapters.native_runner import Runner, display_argv
from sandboxspec.domain import values
from sandboxspec.domain import variables as variable_resolver
from sandboxspec.domain.catalog import ProfileRuleSpec, ProfileSpec
from sandboxspec.domain.errors import CapabilityError, ConfigError, ConflictError, SecurityBlock
from sandboxspec.domain.secrets import redact_text

logger = logging.getLogger(__name__)


def _normalize_destination(destination: str) -> str:
    return destination.strip().lower().rstrip(".")


@dataclass(frozen=True)
class NetworkRule:
    """A desired network allow or deny rule with optional HTTP qualifiers."""

    destination: str
    decision: str
    protocol: str = "tcp"
    method: str | None = None
    path: str | None = None
    query: tuple[tuple[str, str], ...] = ()
    reason: str = ""

    def identity(self) -> tuple[Any, ...]:
        """Return the full rule identity used for deduplication."""
        return (
            self.decision,
            _normalize_destination(self.destination),
            self.protocol,
            self.method,
            self.path,
            self.query,
        )

    def target_identity(self) -> tuple[Any, ...]:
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
        argv = ["sbx", "policy", self.decision, "network", "--sandbox", sandbox]
        if self.protocol not in {"tcp", ""}:
            protocol = "tcp" if self.protocol in {"tcp4", "tcp6"} else self.protocol
            argv.extend(["--protocol", protocol])
        if self.method:
            argv.extend(["--method", self.method])
        if self.path:
            argv.extend(["--path", self.path])
        for key, value in self.query:
            argv.extend(["--query", f"{key}={value}"])
        argv.append(self.destination)
        return argv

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


def _split_target(value: str) -> tuple[str, str | None]:
    normalized = value.strip().lower().rstrip(".")
    if normalized.startswith("["):
        end = normalized.find("]")
        if end < 0:
            return normalized, None
        host = normalized[1:end]
        rest = normalized[end + 1 :]
        return host, rest[1:] if rest.startswith(":") else None
    if ":" in normalized:
        host, port = normalized.rsplit(":", 1)
        return host, port
    return normalized, None


def destination_covers(deny_destination: str, allow_destination: str) -> bool:
    """Return whether a deny destination covers an allow destination."""
    deny_host, deny_port = _split_target(deny_destination)
    allow_host, allow_port = _split_target(allow_destination)
    if deny_port is not None and allow_port is not None and deny_port != allow_port:
        return False
    if deny_host == allow_host:
        return True
    if deny_host.startswith("*."):
        suffix = deny_host[1:]
        return allow_host.endswith(suffix) and allow_host != suffix[1:]
    if deny_host.startswith("**."):
        return allow_host.endswith(deny_host[2:])
    return False


def _rule_from_config(entry: Mapping[str, Any], decision: str) -> NetworkRule:
    query = tuple(
        sorted((str(key), str(value)) for key, value in (entry.get("query") or {}).items())
    )
    return NetworkRule(
        destination=str(entry["destination"]),
        decision=decision,
        protocol=str(entry.get("protocol", "tcp")),
        method=entry.get("method"),
        path=entry.get("path"),
        query=query,
        reason=str(entry.get("reason", "")),
    )


@dataclass
class ComposedRules:
    """Composed allow and deny rules plus suppression and origin metadata."""

    allows: list[NetworkRule] = field(default_factory=list)
    denies: list[NetworkRule] = field(default_factory=list)
    suppressed_allows: list[NetworkRule] = field(default_factory=list)
    origins: dict[tuple[Any, ...], list[str]] = field(default_factory=dict)
    resolutions: list[tuple[str, variable_resolver.ResolvedValue]] = field(default_factory=list)

    def all_rules(self) -> list[NetworkRule]:
        """Return denies followed by allows for deterministic planning."""
        return [*self.denies, *self.allows]


def _rule_mapping(entry: Mapping[str, Any] | ProfileRuleSpec) -> dict[str, Any]:
    if isinstance(entry, ProfileRuleSpec):
        return entry.to_dict()
    return dict(entry)


def _resolve_rule_entry(
    entry: Mapping[str, Any] | ProfileRuleSpec,
    where: str,
    decision: str,
    variables: Mapping[str, str] | None,
    resolutions: list[tuple[str, variable_resolver.ResolvedValue]],
) -> dict[str, Any]:
    mapping = _rule_mapping(entry)
    destination = mapping.get("destination")
    if not isinstance(destination, str) or "${" not in destination:
        return mapping
    resolved = variable_resolver.resolve_with_info(destination, variables or {}, where)
    resolutions.append((where, resolved))
    resolved_entry = {**mapping, "destination": resolved.resolved}
    return cast(
        "dict[str, Any]",
        values.validate_rule(resolved_entry, where, decision=decision),
    )


def _load_profile_chain(
    repository: CatalogRepository,
    name: str,
    project_root: Path | None = None,
    stack: tuple[str, ...] = (),
) -> list[ProfileSpec]:
    if name in stack:
        raise ConfigError(f"profile extends cycle: {' -> '.join([*stack, name])}")
    profile = repository.profile(name, project_root=project_root)
    result: list[ProfileSpec] = []
    for parent in profile.extends:
        result.extend(_load_profile_chain(repository, parent, project_root, (*stack, name)))
    result.append(profile)
    return result


def compose_profiles(
    repo_root: str | Path,
    profile_names: Sequence[str],
    project_allow: Sequence[Mapping[str, Any] | ProfileRuleSpec],
    project_deny: Sequence[Mapping[str, Any] | ProfileRuleSpec],
    *,
    project_root: str | Path | None = None,
    variables: Mapping[str, str] | None = None,
) -> ComposedRules:
    """Compose profiles and project rules with deny suppression.

    Profile and project rule destinations may contain strict ``${NAME}``
    placeholders resolved from ``variables`` before validation and composition.
    """
    root = Path(repo_root)
    local_root = None if project_root is None else Path(project_root)
    repository = CatalogRepository(root, settings=config.current_settings())
    composed = ComposedRules()
    seen_profiles: set[str] = set()
    ordered: list[tuple[str, ProfileSpec]] = []
    for name in profile_names:
        if name in seen_profiles:
            continue
        seen_profiles.add(name)
        ordered.extend(
            (name, profile) for profile in _load_profile_chain(repository, name, local_root)
        )
    seen_rules: set[tuple[Any, ...]] = set()
    for name, profile in ordered:
        for decision, target, entries in (
            ("allow", composed.allows, profile.allow),
            ("deny", composed.denies, profile.deny),
        ):
            for index, entry in enumerate(entries):
                resolved_entry = _resolve_rule_entry(
                    entry,
                    f"profile {name}.{decision}[{index}]",
                    decision,
                    variables,
                    composed.resolutions,
                )
                rule = _rule_from_config(resolved_entry, decision)
                if rule.identity() in seen_rules:
                    composed.origins.setdefault(rule.identity(), []).append(name)
                    continue
                seen_rules.add(rule.identity())
                target.append(rule)
                composed.origins.setdefault(rule.identity(), []).append(name)
    for index, entry in enumerate(project_allow):
        resolved_entry = _resolve_rule_entry(
            entry,
            f"project.network.allow[{index}]",
            "allow",
            variables,
            composed.resolutions,
        )
        rule = _rule_from_config(resolved_entry, "allow")
        if rule.identity() not in seen_rules:
            seen_rules.add(rule.identity())
            composed.allows.append(rule)
            composed.origins.setdefault(rule.identity(), []).append("project")
    for index, entry in enumerate(project_deny):
        resolved_entry = _resolve_rule_entry(
            entry,
            f"project.network.deny[{index}]",
            "deny",
            variables,
            composed.resolutions,
        )
        rule = _rule_from_config(resolved_entry, "deny")
        if rule.identity() not in seen_rules:
            seen_rules.add(rule.identity())
            composed.denies.append(rule)
            composed.origins.setdefault(rule.identity(), []).append("project")

    deny_rules = list(composed.denies)
    kept_allows: list[NetworkRule] = []
    for rule in composed.allows:
        if any(destination_covers(deny.destination, rule.destination) for deny in deny_rules):
            composed.suppressed_allows.append(rule)
        else:
            kept_allows.append(rule)
    composed.allows = kept_allows
    return composed


@dataclass(frozen=True)
class NativeRule:
    """A parsed native policy rule with its native identity and scope."""

    id: str
    name: str
    policy_id: str
    scope: str
    applies_to: str
    decision: str
    resources: tuple[str, ...]
    resource_type: str
    origin: str
    layer: str
    status: str
    editable: bool
    sandbox_id: str | None
    protocol: str
    method: str | None = None
    path: str | None = None
    query: tuple[tuple[str, str], ...] = ()
    actions: tuple[str, ...] = ()

    @staticmethod
    def _protocol_family(value: str) -> str:
        if value in {"tcp", "tcp4", "tcp6", ""}:
            return "tcp"
        if value in {"udp", "udp4", "udp6"}:
            return "udp"
        return value

    def matches(self, rule: NetworkRule) -> bool:
        """Return whether this native rule satisfies a desired rule."""
        if self.decision != rule.decision:
            return False
        if self.resource_type != "network":
            return False
        target = _normalize_destination(rule.destination)
        if target not in {_normalize_destination(resource) for resource in self.resources}:
            return False
        native_protocols = {
            self._protocol_family(item) for item in self.protocol.split(",") if item
        }
        if (
            rule.protocol
            and native_protocols
            and self._protocol_family(rule.protocol) not in native_protocols
        ):
            return False
        if rule.method and (self.method or "").upper() != rule.method.upper():
            return False
        if rule.path and self.path != rule.path:
            return False
        return not (rule.query and self.query != rule.query)

    def applies_to_sandbox(self, sandbox: str) -> bool:
        """Return whether this native rule applies to a sandbox."""
        if self.applies_to in {"all", "global"} or self.scope == "global":
            return True
        if self.sandbox_id == sandbox:
            return True
        return self.applies_to == f"sandbox:{sandbox}"


def load_native_rules(runner: Runner) -> list[NativeRule]:
    """Load native network rules from sbx policy ls JSON."""
    result = runner.run(["sbx", "policy", "ls", "--json"])
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise CapabilityError("could not parse `sbx policy ls --json`") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("rules"), list):
        raise CapabilityError("unexpected `sbx policy ls --json` shape")
    rules: list[NativeRule] = []
    for item in payload["rules"]:
        if not isinstance(item, dict) or item.get("resource_type") != "network":
            continue
        resources = item.get("resources")
        if not isinstance(resources, list) or not all(
            isinstance(value, str) for value in resources
        ):
            raise CapabilityError("network rule has malformed resources")
        protocols = item.get("protocols")
        protocol = (
            ",".join(str(value) for value in protocols)
            if isinstance(protocols, list) and protocols
            else "tcp"
        )
        query_raw = item.get("query") or {}
        if isinstance(query_raw, dict):
            query = tuple(sorted((str(key), str(value)) for key, value in query_raw.items()))
        else:
            query = ()
        rules.append(
            NativeRule(
                id=str(item.get("id", "")),
                name=str(item.get("name", "")),
                policy_id=str(item.get("policy_id", "")),
                scope=str(item.get("scope", "")),
                applies_to=str(item.get("applies_to", "")),
                decision=str(item.get("decision", "")),
                resources=tuple(resources),
                resource_type=str(item.get("resource_type", "")),
                origin=str(item.get("origin", "")),
                layer=str(item.get("layer", "")),
                status=str(item.get("status", "")),
                editable=bool(item.get("editable", False)),
                sandbox_id=item.get("sandbox_id")
                if isinstance(item.get("sandbox_id"), str)
                else None,
                protocol=protocol,
                method=item.get("method") if isinstance(item.get("method"), str) else None,
                path=item.get("path") if isinstance(item.get("path"), str) else None,
                query=query,
                actions=tuple(
                    str(action) for action in item.get("actions", []) if isinstance(action, str)
                ),
            )
        )
    return rules


@dataclass(frozen=True)
class PolicyOperation:
    """One add or revoke operation in a policy plan."""

    action: str  # add or revoke
    rule: NetworkRule | None
    native_rule_id: str | None
    reason: str
    argv: tuple[str, ...]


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
        matches = [native for native in effective if native.matches(rule)]
        if matches:
            plan.satisfied.append(rule)
            continue
        opposite = [
            native
            for native in effective
            if native.decision != rule.decision
            and native.matches(
                NetworkRule(
                    destination=rule.destination,
                    decision=native.decision,
                    protocol=rule.protocol,
                    method=rule.method,
                    path=rule.path,
                    query=rule.query,
                )
            )
        ]
        if opposite:
            inherited_opposite = [
                item
                for item in opposite
                if item.origin in {"kit", "global", "organization"} or not item.editable
            ]
            local_opposite = [item for item in opposite if item not in inherited_opposite]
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
        plan.operations.append(
            PolicyOperation(
                action="add",
                rule=rule,
                native_rule_id=None,
                reason="desired rule is not effective",
                argv=tuple(rule.native_argv(sandbox)),
            )
        )
    for native in effective:
        if native.resource_type != "network":
            continue
        if native.id in owned:
            matches_desired = any(native.matches(rule) for rule in desired.all_rules())
            if not matches_desired:
                plan.operations.append(
                    PolicyOperation(
                        action="revoke",
                        rule=None,
                        native_rule_id=native.id,
                        reason="managed rule is no longer desired",
                        argv=(
                            "sbx",
                            "policy",
                            "rm",
                            "network",
                            "--sandbox",
                            sandbox,
                            "--id",
                            native.id,
                        ),
                    )
                )
        elif (
            native.origin in {"kit", "global", "organization"}
            or native.scope == "global"
            or (native.origin == "scoped" and not native.editable)
        ):
            plan.inherited.append(native)
        elif (
            native.origin in {"local", "scoped"}
            and native.editable
            and not any(native.matches(rule) for rule in desired.all_rules())
        ):
            plan.unmanaged.append(native)
    return plan


def format_policy_plan(plan: PolicyPlan) -> str:
    """Render a policy plan with operations, drift and overrides."""
    lines = [f"Network policy plan for sandbox {plan.sandbox}:"]
    if not plan.operations:
        lines.append("  No managed policy changes.")
    for operation in plan.operations:
        if operation.action == "add" and operation.rule is not None:
            lines.append(f"  + {operation.rule.display()}  ({operation.reason})")
        else:
            lines.append(
                f"  - revoke {operation.native_rule_id}  ({redact_text(operation.reason)})"
            )
        lines.append(f"      {display_argv(operation.argv)}")
    if plan.satisfied:
        lines.append("  Already effective:")
        lines.extend(f"    = {rule.display()}" for rule in plan.satisfied)
    if plan.suppressed_allows:
        lines.append("  Allowed by a profile but suppressed by an explicit deny:")
        lines.extend(f"    ! {rule.display()}" for rule in plan.suppressed_allows)
    if plan.unmanaged:
        lines.append("  Unmanaged sandbox-scoped rules (drift, not auto-adopted or deleted):")
        lines.extend(
            f"    ? {rule.id} {rule.decision} {', '.join(rule.resources)}"
            for rule in plan.unmanaged
        )
    if plan.inherited:
        lines.append("  Inherited/kit rules observed (not owned by this automation):")
        for rule in plan.inherited:
            resources = ", ".join(rule.resources)
            lines.append(
                f"    i {rule.name or rule.id} [{rule.origin}]: {rule.decision} {resources}"
            )
    if plan.conflicts:
        lines.append("  Conflicts requiring review:")
        lines.extend(f"    ! {redact_text(conflict)}" for conflict in plan.conflicts)
    if plan.overrides:
        lines.append("  Explicit denies that supersede inherited/kit allows:")
        lines.extend(f"    > {redact_text(override)}" for override in plan.overrides)
    return "\n".join(lines)


@dataclass
class PolicyApplyResult:
    """Native rule IDs added and revoked by a policy apply."""

    added_rule_ids: list[str] = field(default_factory=list)
    revoked_rule_ids: list[str] = field(default_factory=list)
    native_rules: list[NativeRule] = field(default_factory=list)


def apply_policy(
    runner: Runner,
    plan: PolicyPlan,
    *,
    confirmed: bool,
) -> PolicyApplyResult:
    """Apply reviewed policy operations and record resulting rule IDs.

    Revocations run before additions so an opposite managed rule does not block
    a legitimate change. Native rules are re-read after mutation; only IDs that
    were actually observed after apply are returned as owned.

    Args:
        runner: Trusted native command runner.
        plan: Reviewed policy plan.
        confirmed: Caller approved the exact reviewed plan.

    Returns:
        Added and revoked native rule IDs plus post-apply rules.

    Raises:
        SecurityBlock: Confirmation is missing.
        ConflictError: Policy conflicts exist or the post-apply state did not
            converge.
    """
    if not confirmed:
        raise SecurityBlock("explicit confirmation is required before changing network policy")
    if plan.conflicts:
        raise ConflictError("network policy conflicts must be resolved before applying")
    before = load_native_rules(runner)
    before_ids = {rule.id for rule in before}
    result = PolicyApplyResult()
    logger.info("applying network policy operations: sandbox=%s", plan.sandbox)
    # Revocations first so an opposite managed decision does not block an add.
    for operation in plan.operations:
        if operation.action == "revoke":
            runner.run(list(operation.argv))
    for operation in plan.operations:
        if operation.action == "add":
            runner.run(list(operation.argv))
    after = load_native_rules(runner)
    after_by_id = {rule.id: rule for rule in after}
    added: list[str] = []
    for operation in plan.operations:
        if operation.action != "add" or operation.rule is None:
            continue
        candidates = [
            rule.id
            for rule in after
            if rule.matches(operation.rule) and rule.id not in before_ids and rule.id not in added
        ]
        if not candidates:
            # Native may have merged into an existing rule or returned an ID we
            # could not diff. Report rather than claim ownership.
            raise ConflictError(
                f"added rule was not observable by ID after apply: {operation.rule.display()}"
            )
        added.append(candidates[0])
    revoked: list[str] = []
    for operation in plan.operations:
        if operation.action == "revoke" and operation.native_rule_id:
            if operation.native_rule_id in after_by_id:
                raise ConflictError(
                    f"managed rule still present after revoke: {operation.native_rule_id}"
                )
            revoked.append(operation.native_rule_id)
    result.added_rule_ids = added
    result.revoked_rule_ids = revoked
    result.native_rules = after
    logger.info(
        "applied network policy operations: sandbox=%s added=%d revoked=%d",
        plan.sandbox,
        len(added),
        len(revoked),
    )
    return result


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
        if (
            native.origin not in {"local", "scoped"}
            or not native.editable
            or native.sandbox_id != sandbox
        ):
            continue
        if any(native.matches(rule) for rule in desired.all_rules()):
            ids.add(native.id)
    return sorted(ids)


@dataclass(frozen=True)
class PolicyCheck:
    """A read-only native policy decision for one target."""

    target: str
    decision: str
    allowed: bool
    rule: str
    context: str
    reason: str = ""


def check_network(
    runner: Runner,
    sandbox: str,
    target: str,
    *,
    protocol: str = "tcp",
) -> PolicyCheck:
    """Evaluate a network target with native policy check."""
    argv = ["sbx", "policy", "check", "network", "--sandbox", sandbox, "--json"]
    if protocol and protocol != "tcp":
        argv.extend(["--protocol", protocol])
    argv.append(target)
    result = runner.run(argv, check=False)
    if not result.stdout.strip():
        raise CapabilityError(f"policy check failed for {target}: {result.redacted_stderr()}")
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise CapabilityError(f"could not parse policy check for {target}") from exc
    if not isinstance(payload, dict) or "allowed" not in payload:
        raise CapabilityError(f"unexpected policy check response for {target}")
    return PolicyCheck(
        target=str(payload.get("target", target)),
        decision="allow" if payload.get("allowed") else "deny",
        allowed=bool(payload.get("allowed")),
        rule=str(payload.get("rule", "")),
        context=str(payload.get("context", "")),
        reason=str(payload.get("reason", "")),
    )


@dataclass(frozen=True)
class PolicyViolation:
    """A desired rule whose effective native decision differs."""

    rule: NetworkRule
    actual: PolicyCheck
    reason: str


def _probe_target(destination: str) -> str:
    host, port = _split_target(destination)
    if "*" in host:
        host = host.replace("**", "probe").replace("*", "probe")
    return f"{host}:{port}" if port else host


def verify_policy(
    runner: Runner,
    sandbox: str,
    desired: ComposedRules,
) -> list[PolicyViolation]:
    """Verify all desired rules against effective native decisions."""
    violations: list[PolicyViolation] = []
    for rule in desired.all_rules():
        protocol = "tcp" if rule.protocol in {"tcp4", "tcp6"} else rule.protocol
        check = check_network(runner, sandbox, _probe_target(rule.destination), protocol=protocol)
        expected = rule.decision == "allow"
        if check.allowed != expected:
            violations.append(
                PolicyViolation(
                    rule=rule,
                    actual=check,
                    reason=(
                        f"expected {rule.decision}, native decision is {check.decision} "
                        f"(rule: {check.rule})"
                    ),
                )
            )
    return violations
