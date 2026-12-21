"""Compatibility shim for network policy domain, adapter and service modules.

Network models and pure planning live in :mod:`sandboxspec.domain.network`;
native ``sbx policy`` JSON/argv access lives in
:mod:`sandboxspec.adapters.sbx_policy`; composition/apply/verify orchestration
lives in :mod:`sandboxspec.services.policy_reconciliation`; plan formatting
lives in :mod:`sandboxspec.entrypoints.presentation`. Legacy imports keep
working here.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from sandboxspec import config
from sandboxspec.adapters.catalog_repository import CatalogRepository
from sandboxspec.adapters.native_runner import Runner, display_argv
from sandboxspec.adapters.sbx_policy import SbxPolicyGateway
from sandboxspec.domain.catalog import ProfileRuleSpec, ProfileSpec
from sandboxspec.domain.errors import CapabilityError, ConfigError, ConflictError, SecurityBlock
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
    RuleOrigin,
    _normalize_destination,
    _probe_target,
    _resolve_rule_entry,
    _rule_from_config,
    _rule_mapping,
    _split_target,
    destination_covers,
    matching_owned_rule_ids,
    plan_policy,
)
from sandboxspec.domain.secrets import redact_text
from sandboxspec.entrypoints.presentation import format_policy_plan
from sandboxspec.services import policy_reconciliation
from sandboxspec.services.policy_reconciliation import (
    PolicyReconciliationService,
    ProfileCompositionRequest,
)


def load_native_rules(runner: Runner) -> list[NativeRule]:
    """Load native network rules from ``sbx policy ls --json``."""
    return SbxPolicyGateway(runner).list_rules()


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
    repository = CatalogRepository(Path(repo_root), settings=config.current_settings())
    return policy_reconciliation.compose_profiles(
        ProfileCompositionRequest(
            profiles=repository,
            profile_names=profile_names,
            project_allow=project_allow,
            project_deny=project_deny,
            project_root=project_root,
            variables=variables,
        )
    )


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
    return PolicyReconciliationService(SbxPolicyGateway(runner)).apply_policy(plan)


def check_network(
    runner: Runner,
    sandbox: str,
    target: str,
    *,
    protocol: str = "tcp",
) -> PolicyCheck:
    """Evaluate a network target with native policy check."""
    return SbxPolicyGateway(runner).check(sandbox, target, protocol=protocol)


def verify_policy(
    runner: Runner,
    sandbox: str,
    desired: ComposedRules,
) -> list[PolicyViolation]:
    """Verify all desired rules against effective native decisions."""
    return PolicyReconciliationService(SbxPolicyGateway(runner)).verify_policy(sandbox, desired)


__all__ = [
    "CapabilityError",
    "CatalogRepository",
    "ComposedRules",
    "ConfigError",
    "ConflictError",
    "NativeRule",
    "NetworkRule",
    "PolicyAction",
    "PolicyApplyResult",
    "PolicyCheck",
    "PolicyOperation",
    "PolicyPlan",
    "PolicyReconciliationService",
    "PolicyViolation",
    "ProfileCompositionRequest",
    "ProfileRuleSpec",
    "ProfileSpec",
    "RuleDecision",
    "RuleOrigin",
    "Runner",
    "SbxPolicyGateway",
    "SecurityBlock",
    "_normalize_destination",
    "_probe_target",
    "_resolve_rule_entry",
    "_rule_from_config",
    "_rule_mapping",
    "_split_target",
    "apply_policy",
    "check_network",
    "compose_profiles",
    "destination_covers",
    "display_argv",
    "format_policy_plan",
    "load_native_rules",
    "matching_owned_rule_ids",
    "plan_policy",
    "redact_text",
    "verify_policy",
]
