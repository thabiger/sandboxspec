from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from sandboxspec.adapters.sbx_policy import SbxPolicyGateway
from sandboxspec.domain import network
from sandboxspec.domain.errors import ConfigError, ConflictError
from sandboxspec.domain.network import ComposedRules, NativeRule, NetworkRule
from sandboxspec.entrypoints import presentation
from sandboxspec.services.policy_reconciliation import PolicyReconciliationService
from tests.fake_runner import FakeRunner, native_rule, policy_payload, result
from tests.support import compose_profiles


def _handler_for_rules(rules: list[dict[str, Any]]):
    counter = {"n": 0}

    def handler(  # noqa: PLR0911  fake sbx policy dispatcher
        argv: list[str], _kwargs: dict[str, Any]
    ):
        if argv[:3] == ["sbx", "policy", "ls"]:
            return result(argv, stdout=json.dumps(policy_payload(rules)))
        if argv[:4] == ["sbx", "policy", "allow", "network"] or argv[:4] == [
            "sbx",
            "policy",
            "deny",
            "network",
        ]:
            decision = argv[2]
            sandbox = argv[argv.index("--sandbox") + 1]
            destination = argv[-1]
            counter["n"] += 1
            rules.append(
                native_rule(
                    f"generated-{counter['n']}",
                    decision,
                    destination,
                    scope=f"sandbox:{sandbox}",
                    applies_to=f"sandbox:{sandbox}",
                    sandbox_id=sandbox,
                )
            )
            return result(argv)
        if argv[:4] == ["sbx", "policy", "rm", "network"]:
            rule_id = argv[argv.index("--id") + 1]
            rules[:] = [rule for rule in rules if rule["id"] != rule_id]
            return result(argv)
        if argv[:4] == ["sbx", "policy", "check", "network"]:
            target = argv[-1]
            allowed = any(
                target in rule["resources"] and rule["decision"] == "allow" for rule in rules
            )
            payload = {
                "allowed": allowed,
                "target": target,
                "context": "sandbox:demo-api",
                "rule": "test-rule",
                "reason": "" if allowed else "No matching allow rule (default deny)",
            }
            return result(argv, stdout=json.dumps(payload))
        return None

    return handler


def test_compose_actual_profiles_suppresses_allow_under_deny(repo_root: Path) -> None:
    composed = compose_profiles(repo_root, ["opencode", "local-only"], [], [])
    assert any(rule.destination == "opencode.ai:443" for rule in composed.suppressed_allows)
    assert any(rule.destination == "opencode.ai:443" for rule in composed.denies)
    assert not any(rule.destination == "opencode.ai:443" for rule in composed.allows)


def test_profile_extends_cycle_rejected(tmp_path: Path) -> None:
    profiles = tmp_path / "config" / "profiles"
    profiles.mkdir(parents=True)
    (profiles / "a.yaml").write_text("schema_version: 1\nextends: [b]\n", encoding="utf-8")
    (profiles / "b.yaml").write_text("schema_version: 1\nextends: [a]\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="cycle"):
        compose_profiles(tmp_path, ["a"], [], [])


def test_native_rule_parse() -> None:
    runner = FakeRunner(
        lambda argv, _kwargs: result(
            argv,
            stdout=json.dumps(policy_payload([native_rule("r1", "allow", "pypi.org:443")])),
        )
    )
    rules = SbxPolicyGateway(runner).list_rules()
    assert len(rules) == 1
    assert rules[0].id == "r1"
    assert rules[0].matches(NetworkRule("pypi.org:443", "allow"))


def test_policy_plan_add_satisfied_unmanaged_revoke() -> None:
    desired = ComposedRules(
        allows=[NetworkRule("pypi.org:443", "allow")],
        denies=[NetworkRule("openrouter.ai:443", "deny")],
    )
    rules = [
        native_rule("satisfied", "allow", "pypi.org:443"),
        native_rule("owned-old", "allow", "old.example.com:443", origin="local"),
        native_rule("manual", "allow", "manual.example.com:443", origin="local"),
    ]
    plan = network.plan_policy(
        sandbox="demo-api",
        desired=desired,
        native_rules=SbxPolicyGateway(
            FakeRunner(lambda argv, _kwargs: result(argv, stdout=json.dumps(policy_payload(rules))))
        ).list_rules(),
        owned_rule_ids=["owned-old"],
    )
    assert any(
        operation.action == "add" and operation.rule.destination == "openrouter.ai:443"
        for operation in plan.operations
    )
    assert any(
        operation.action == "revoke" and operation.native_rule_id == "owned-old"
        for operation in plan.operations
    )
    assert [rule.id for rule in plan.unmanaged] == ["manual"]


def test_policy_apply_adds_and_records_rule_id() -> None:
    rules: list[dict[str, Any]] = []
    runner = FakeRunner(_handler_for_rules(rules))
    desired = ComposedRules(allows=[NetworkRule("pypi.org:443", "allow")])
    plan = network.plan_policy(
        sandbox="demo-api", desired=desired, native_rules=[], owned_rule_ids=[]
    )
    applied = PolicyReconciliationService(SbxPolicyGateway(runner)).apply_policy(plan)
    assert applied.added_rule_ids == ["generated-1"]
    assert rules[0]["resources"] == ["pypi.org:443"]


def test_policy_apply_revokes_owned_only() -> None:
    rules = [
        native_rule("owned-old", "allow", "old.example.com:443"),
        native_rule("manual", "allow", "manual.example.com:443", editable=False),
    ]
    runner = FakeRunner(_handler_for_rules(rules))
    plan = network.plan_policy(
        sandbox="demo-api",
        desired=ComposedRules(),
        native_rules=SbxPolicyGateway(runner).list_rules(),
        owned_rule_ids=["owned-old"],
    )
    assert [
        operation.native_rule_id for operation in plan.operations if operation.action == "revoke"
    ] == ["owned-old"]
    PolicyReconciliationService(SbxPolicyGateway(runner)).apply_policy(plan)
    assert [rule["id"] for rule in rules] == ["manual"]


def test_policy_apply_requires_confirmation() -> None:
    calls: list[list[str]] = []

    def handler(argv: list[str], _kwargs: dict[str, Any]):
        calls.append(argv)
        return result(argv)

    plan = network.PolicyPlan(sandbox="demo-api", conflicts=["managed rule conflict"])
    with pytest.raises(ConflictError, match="conflicts must be resolved"):
        PolicyReconciliationService(SbxPolicyGateway(FakeRunner(handler))).apply_policy(plan)
    assert calls == []


def test_check_network_parser_deny_exit_status() -> None:
    runner = FakeRunner(
        lambda argv, _kwargs: result(
            argv,
            1,
            stdout=json.dumps(
                {
                    "allowed": False,
                    "target": "openrouter.ai:443",
                    "context": "sandbox:demo-api",
                    "rule": "default-deny",
                    "reason": "Denied by local rule",
                }
            ),
        )
    )
    check = SbxPolicyGateway(runner).check("demo-api", "openrouter.ai:443")
    assert check.allowed is False
    assert check.decision == "deny"


def test_matching_owned_rule_ids_handles_scoped_origin() -> None:
    rules = SbxPolicyGateway(
        FakeRunner(
            lambda argv, _kwargs: result(
                argv,
                stdout=json.dumps(
                    policy_payload(
                        [
                            native_rule(
                                "scoped-owned",
                                "deny",
                                "opencode.ai:443",
                                origin="scoped",
                                editable=True,
                            ),
                            native_rule(
                                "kit-rule",
                                "allow",
                                "opencode.ai:443",
                                origin="scoped",
                                editable=False,
                            ),
                        ]
                    )
                ),
            )
        )
    ).list_rules()
    desired = ComposedRules(denies=[NetworkRule("opencode.ai:443", "deny")])
    assert network.matching_owned_rule_ids(rules, desired, "demo-api") == ["scoped-owned"]
    rule = NativeRule(
        id="r",
        name="r",
        policy_id="p",
        scope="sandbox:demo-api",
        applies_to="sandbox:demo-api",
        decision="allow",
        resources=("pypi.org:443",),
        resource_type="network",
        origin="local",
        layer="local",
        status="active",
        editable=True,
        sandbox_id="demo-api",
        protocol="tcp",
    )
    assert rule.matches(NetworkRule("pypi.org:443", "allow", protocol="tcp4"))
    assert not rule.matches(NetworkRule("pypi.org:443", "allow", protocol="udp"))


def test_format_policy_plan_lists_all_inherited_kit_rules() -> None:
    rules = [
        native_rule(
            f"kit-{index}",
            "allow",
            f"kit{index}.example.com:443",
            origin="kit",
            editable=False,
        )
        for index in range(12)
    ]
    native = SbxPolicyGateway(
        FakeRunner(lambda argv, _kwargs: result(argv, stdout=json.dumps(policy_payload(rules))))
    ).list_rules()
    composed = ComposedRules()
    plan = network.plan_policy(
        sandbox="demo-api", desired=composed, native_rules=native, owned_rule_ids=[]
    )
    rendered = presentation.format_policy_plan(plan)
    for index in range(12):
        assert f"kit-{index}" in rendered
    assert "more" not in rendered
