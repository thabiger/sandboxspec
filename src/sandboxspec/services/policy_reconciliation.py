"""Network policy composition, planning, apply and verification use cases.

Safety note: planning is read-only; apply trusts an entry-point-approved plan,
revokes managed rules before adds, re-reads native state and reports only rule
IDs actually observed after mutation.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sandboxspec.domain import network as network_domain
from sandboxspec.domain.catalog import ProfileRuleSpec, ProfileSpec
from sandboxspec.domain.errors import ConfigError, ConflictError
from sandboxspec.domain.network import (
    ComposedRules,
    NativeRule,
    NetworkRule,
    PolicyAction,
    PolicyApplyResult,
    PolicyCheck,
    PolicyOperation,
    PolicyPlan,
    PolicyViolation,
    RuleDecision,
)
from sandboxspec.services.ports import NativePolicyGateway, ProfileCatalog

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ProfileCompositionRequest:
    """Inputs for composing profile and project network rules."""

    profiles: ProfileCatalog
    profile_names: Sequence[str]
    project_allow: Sequence[Mapping[str, Any] | ProfileRuleSpec]
    project_deny: Sequence[Mapping[str, Any] | ProfileRuleSpec]
    project_root: str | Path | None = None
    variables: Mapping[str, str] | None = None


def _load_profile_chain(
    profiles: ProfileCatalog,
    name: str,
    project_root: str | Path | None = None,
    stack: tuple[str, ...] = (),
) -> list[ProfileSpec]:
    if name in stack:
        raise ConfigError(f"profile extends cycle: {' -> '.join([*stack, name])}")
    profile = profiles.profile(name, project_root=project_root)
    result: list[ProfileSpec] = []
    for parent in profile.extends:
        result.extend(_load_profile_chain(profiles, parent, project_root, (*stack, name)))
    result.append(profile)
    return result


def _ordered_profiles(
    profiles: ProfileCatalog,
    profile_names: Sequence[str],
    project_root: str | Path | None,
) -> list[tuple[str, ProfileSpec]]:
    seen_profiles: set[str] = set()
    ordered: list[tuple[str, ProfileSpec]] = []
    for name in profile_names:
        if name in seen_profiles:
            continue
        seen_profiles.add(name)
        ordered.extend(
            (name, profile) for profile in _load_profile_chain(profiles, name, project_root)
        )
    return ordered


@dataclass
class _CompositionBuilder:
    composed: ComposedRules
    variables: Mapping[str, str] | None
    seen_rules: set[tuple[Any, ...]] = field(default_factory=set)

    def _resolve_rule(
        self,
        entry: Mapping[str, Any] | ProfileRuleSpec,
        where: str,
        decision: RuleDecision,
    ) -> NetworkRule:
        resolved = network_domain._resolve_rule_entry(
            entry,
            where,
            decision,
            self.variables,
            self.composed.resolutions,
        )
        return network_domain._rule_from_config(resolved, decision)

    def _target_for(self, decision: RuleDecision) -> list[NetworkRule]:
        return self.composed.allows if decision == RuleDecision.ALLOW else self.composed.denies

    def _record_origin(self, identity: tuple[Any, ...], origin: str) -> None:
        self.composed.origins.setdefault(identity, []).append(origin)

    def _record_rule(
        self,
        rule: NetworkRule,
        *,
        target: list[NetworkRule],
        origin: str,
        keep_duplicate_origin: bool,
    ) -> None:
        identity = rule.identity()
        if identity in self.seen_rules:
            if keep_duplicate_origin:
                self._record_origin(identity, origin)
            return
        self.seen_rules.add(identity)
        target.append(rule)
        self._record_origin(identity, origin)

    def add_profile_rules(self, name: str, profile: ProfileSpec) -> None:
        for decision, entries in (
            (RuleDecision.ALLOW, profile.allow),
            (RuleDecision.DENY, profile.deny),
        ):
            target = self._target_for(decision)
            for index, entry in enumerate(entries):
                where = f"profile {name}.{decision}[{index}]"
                rule = self._resolve_rule(entry, where, decision)
                self._record_rule(
                    rule,
                    target=target,
                    origin=name,
                    keep_duplicate_origin=True,
                )

    def add_project_rules(
        self,
        decision: RuleDecision,
        entries: Sequence[Mapping[str, Any] | ProfileRuleSpec],
    ) -> None:
        target = self._target_for(decision)
        for index, entry in enumerate(entries):
            where = f"project.network.{decision}[{index}]"
            rule = self._resolve_rule(entry, where, decision)
            self._record_rule(
                rule,
                target=target,
                origin="project",
                keep_duplicate_origin=False,
            )

    def suppress_allows(self) -> None:
        deny_rules = list(self.composed.denies)
        kept_allows: list[NetworkRule] = []
        for rule in self.composed.allows:
            if any(
                network_domain.destination_covers(deny.destination, rule.destination)
                for deny in deny_rules
            ):
                self.composed.suppressed_allows.append(rule)
            else:
                kept_allows.append(rule)
        self.composed.allows = kept_allows


def compose_profiles(request: ProfileCompositionRequest) -> ComposedRules:
    """Compose profiles and project rules with deny suppression.

    Profile and project rule destinations may contain strict ``${NAME}``
    placeholders resolved from ``request.variables`` before validation and
    composition.
    """
    ordered = _ordered_profiles(request.profiles, request.profile_names, request.project_root)
    builder = _CompositionBuilder(ComposedRules(), request.variables)
    for name, profile in ordered:
        builder.add_profile_rules(name, profile)
    builder.add_project_rules(RuleDecision.ALLOW, request.project_allow)
    builder.add_project_rules(RuleDecision.DENY, request.project_deny)
    builder.suppress_allows()
    return builder.composed


def _new_matching_rule_ids(
    rule: NetworkRule,
    after: Sequence[NativeRule],
    before_ids: set[str],
    already_added: Sequence[str],
) -> list[str]:
    return [
        candidate.id
        for candidate in after
        if candidate.matches(rule)
        and candidate.id not in before_ids
        and candidate.id not in already_added
    ]


def _added_rule_ids(
    plan: PolicyPlan,
    after: Sequence[NativeRule],
    before_ids: set[str],
) -> list[str]:
    added: list[str] = []
    for operation in plan.operations:
        if operation.action != PolicyAction.ADD or operation.rule is None:
            continue
        candidates = _new_matching_rule_ids(operation.rule, after, before_ids, added)
        if not candidates:
            # Native may have merged into an existing rule or returned an ID we
            # could not diff. Report rather than claim ownership.
            raise ConflictError(
                f"added rule was not observable by ID after apply: {operation.rule.display()}"
            )
        added.append(candidates[0])
    return added


def _revoked_rule_id(
    operation: PolicyOperation,
    after_by_id: Mapping[str, NativeRule],
) -> str | None:
    if operation.action != PolicyAction.REVOKE or not operation.native_rule_id:
        return None
    if operation.native_rule_id in after_by_id:
        raise ConflictError(f"managed rule still present after revoke: {operation.native_rule_id}")
    return operation.native_rule_id


def _revoked_rule_ids(
    plan: PolicyPlan,
    after_by_id: Mapping[str, NativeRule],
) -> list[str]:
    revoked: list[str] = []
    for operation in plan.operations:
        rule_id = _revoked_rule_id(operation, after_by_id)
        if rule_id is not None:
            revoked.append(rule_id)
    return revoked


class PolicyReconciliationService:
    """Compose, plan, apply and verify scoped network policy through ports."""

    def __init__(
        self,
        gateway: NativePolicyGateway,
        profiles: ProfileCatalog | None = None,
    ) -> None:
        """Bind the use case to native policy and optional profile catalog ports."""
        self._gateway = gateway
        self._profiles = profiles

    def load_native_rules(self) -> list[NativeRule]:
        """Load parsed native network policy rules through the gateway."""
        return self._gateway.list_rules()

    def compose_profiles(
        self,
        profile_names: Sequence[str],
        project_allow: Sequence[Mapping[str, Any] | ProfileRuleSpec],
        project_deny: Sequence[Mapping[str, Any] | ProfileRuleSpec],
        *,
        project_root: str | Path | None = None,
        variables: Mapping[str, str] | None = None,
    ) -> ComposedRules:
        """Compose profiles and project rules using the bound profile catalog."""
        if self._profiles is None:
            raise ConfigError("profile catalog is required for network policy composition")
        return compose_profiles(
            ProfileCompositionRequest(
                profiles=self._profiles,
                profile_names=profile_names,
                project_allow=project_allow,
                project_deny=project_deny,
                project_root=project_root,
                variables=variables,
            )
        )

    def plan_policy(
        self,
        *,
        sandbox: str,
        desired: ComposedRules,
        native_rules: Sequence[NativeRule] | None = None,
        owned_rule_ids: Iterable[str] = (),
    ) -> PolicyPlan:
        """Compare desired rules to native rules, loading native rules when omitted."""
        rules = list(native_rules) if native_rules is not None else self._gateway.list_rules()
        return network_domain.plan_policy(
            sandbox=sandbox,
            desired=desired,
            native_rules=rules,
            owned_rule_ids=owned_rule_ids,
        )

    def _execute_operations(self, plan: PolicyPlan, action: PolicyAction) -> None:
        for operation in plan.operations:
            if operation.action == action:
                self._gateway.execute(operation)

    def apply_policy(self, plan: PolicyPlan) -> PolicyApplyResult:
        """Apply an approved policy plan and record observed native rule IDs.

        Revocations run before additions so an opposite managed rule does not
        block a legitimate change. Native rules are re-read after mutation and
        only IDs actually observed after apply are returned as owned.

        Args:
            plan: Reviewed policy plan approved by the caller.

        Returns:
            Added and revoked native rule IDs plus post-apply rules.

        Raises:
            ConflictError: Policy conflicts exist or the post-apply state did
                not converge.
        """
        if plan.conflicts:
            raise ConflictError("network policy conflicts must be resolved before applying")
        before = self._gateway.list_rules()
        before_ids = {rule.id for rule in before}
        logger.info("applying network policy operations: sandbox=%s", plan.sandbox)
        # Revocations first so an opposite managed decision does not block an add.
        self._execute_operations(plan, PolicyAction.REVOKE)
        self._execute_operations(plan, PolicyAction.ADD)
        after = self._gateway.list_rules()
        after_by_id = {rule.id: rule for rule in after}
        added = _added_rule_ids(plan, after, before_ids)
        revoked = _revoked_rule_ids(plan, after_by_id)
        result = PolicyApplyResult(
            added_rule_ids=added,
            revoked_rule_ids=revoked,
            native_rules=after,
        )
        logger.info(
            "applied network policy operations: sandbox=%s added=%d revoked=%d",
            plan.sandbox,
            len(added),
            len(revoked),
        )
        return result

    def check_network(
        self,
        sandbox: str,
        target: str,
        *,
        protocol: str = "tcp",
    ) -> PolicyCheck:
        """Evaluate a network target with the native policy gateway."""
        return self._gateway.check(sandbox, target, protocol=protocol)

    def verify_policy(
        self,
        sandbox: str,
        desired: ComposedRules,
    ) -> list[PolicyViolation]:
        """Verify all desired rules against effective native decisions."""
        violations: list[PolicyViolation] = []
        for rule in desired.all_rules():
            protocol = "tcp" if rule.protocol in {"tcp4", "tcp6"} else rule.protocol
            check = self.check_network(
                sandbox,
                network_domain._probe_target(rule.destination),
                protocol=protocol,
            )
            expected = rule.decision == RuleDecision.ALLOW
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


__all__ = [
    "PolicyReconciliationService",
    "ProfileCompositionRequest",
    "compose_profiles",
]
