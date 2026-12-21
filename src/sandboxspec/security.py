"""Compatibility shim for pure security assertions and legacy policy checks.

Pure S01-S12 and composition rules live in :mod:`sandboxspec.domain.security`.
Effective native policy verification lives in the policy reconciliation service
and is exposed here for legacy callers.
"""

from __future__ import annotations

from sandboxspec.adapters.native_runner import Runner
from sandboxspec.adapters.sbx_policy import SbxPolicyGateway
from sandboxspec.domain.network import ComposedRules, NativeRule, NetworkRule
from sandboxspec.domain.security import (
    _MANDATORY_SANDBOX_ASSERTIONS,
    _MANDATORY_SETTING_ASSERTIONS,
    HOSTED_INFERENCE_TARGETS,
    SecurityIssue,
    _deny_covers,
    _feature_ssh_enabled,
    _split_destination,
    assert_native_rules_have_no_raw_secrets,
    assert_no_secret_text,
    check_composition_security,
    check_local_only,
    check_mandatory_settings,
    check_platform_assertions,
    raise_for_issues,
    required_settings_document,
)
from sandboxspec.services.policy_reconciliation import PolicyReconciliationService


def check_policy_effective(
    runner: Runner,
    sandbox: str,
    composed: ComposedRules,
) -> list[SecurityIssue]:
    """Check effective native policy decisions for desired rules."""
    service = PolicyReconciliationService(SbxPolicyGateway(runner))
    return [
        SecurityIssue(
            "S04",
            f"policy verification failed for {violation.rule.destination}: {violation.reason}",
        )
        for violation in service.verify_policy(sandbox, composed)
    ]


__all__ = [
    "HOSTED_INFERENCE_TARGETS",
    "_MANDATORY_SANDBOX_ASSERTIONS",
    "_MANDATORY_SETTING_ASSERTIONS",
    "ComposedRules",
    "NativeRule",
    "NetworkRule",
    "Runner",
    "SecurityIssue",
    "_deny_covers",
    "_feature_ssh_enabled",
    "_split_destination",
    "assert_native_rules_have_no_raw_secrets",
    "assert_no_secret_text",
    "check_composition_security",
    "check_local_only",
    "check_mandatory_settings",
    "check_platform_assertions",
    "check_policy_effective",
    "raise_for_issues",
    "required_settings_document",
]
