"""Focused tests for the network policy domain, service, adapter and compatibility shim."""

from __future__ import annotations

import ast
import dataclasses
import inspect
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from sandboxspec import policy, security
from sandboxspec.adapters.sbx_policy import SbxPolicyGateway
from sandboxspec.domain import network
from sandboxspec.domain import security as domain_security
from sandboxspec.domain.catalog import ProfileRuleSpec, ProfileSpec
from sandboxspec.domain.errors import (
    CapabilityError,
    ConfigError,
    ConflictError,
    SecurityBlock,
)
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
)
from sandboxspec.entrypoints import presentation
from sandboxspec.services import policy_reconciliation
from sandboxspec.services.policy_reconciliation import (
    PolicyReconciliationService,
    ProfileCompositionRequest,
)
from sandboxspec.services.ports import NativePolicyGateway, ProfileCatalog
from tests.fake_runner import FakeRunner, native_rule, policy_payload, result

_ROOT = Path(__file__).resolve().parents[2] / "src" / "sandboxspec"
_SAMPLE_VALUE = "sk-abcdefghijklmnopqrstuvwxyz"


def _rule(rule_id: str, decision: str, resource: str, **overrides: Any) -> NativeRule:
    values: dict[str, Any] = {
        "origin": "local",
        "editable": True,
        "sandbox_id": "demo-api",
        "scope": "sandbox:demo-api",
        "applies_to": "sandbox:demo-api",
        "resource_type": "network",
    }
    values.update(overrides)
    return NativeRule(
        id=rule_id,
        name=rule_id,
        policy_id="local-policy",
        scope=values["scope"],
        applies_to=values["applies_to"],
        decision=decision,
        resources=(resource,),
        resource_type=values["resource_type"],
        origin=values["origin"],
        layer="local",
        status="active",
        editable=values["editable"],
        sandbox_id=values["sandbox_id"],
        protocol="tcp",
    )


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            if node.module == "sandboxspec":
                modules.update(f"sandboxspec.{alias.name}" for alias in node.names)
            else:
                modules.add(node.module)
    return modules


def test_domain_network_enums_models_and_string_compatibility() -> None:
    assert [item.value for item in RuleDecision] == ["allow", "deny"]
    assert [item.value for item in RuleOrigin] == [
        "local",
        "scoped",
        "kit",
        "global",
        "organization",
    ]
    assert [item.value for item in PolicyAction] == ["add", "revoke"]
    for member in (*RuleDecision, *RuleOrigin, *PolicyAction):
        assert isinstance(member, str)
        assert str(member) == member.value
        assert f"{member}" == member.value

    rule = NetworkRule("Pypi.org:443.", "allow", protocol="tcp4", method="GET", path="/x")
    assert rule.decision is RuleDecision.ALLOW
    assert rule.identity()[0] == "allow"
    assert type(rule.identity()[0]) is str
    assert rule.target_identity()[0] == "pypi.org:443"
    assert rule.native_argv("demo-api") == [
        "sbx",
        "policy",
        "allow",
        "network",
        "--sandbox",
        "demo-api",
        "--protocol",
        "tcp",
        "--method",
        "GET",
        "--path",
        "/x",
        "Pypi.org:443.",
    ]
    assert rule.display() == "allow Pypi.org:443. [protocol=tcp4, method=GET, path=/x]"
    assert all(type(item) is str for item in rule.native_argv("demo-api"))

    legacy_rule = NetworkRule("legacy.example", "legacy-decision")
    assert legacy_rule.decision == "legacy-decision"
    assert legacy_rule.native_argv("demo-api")[2] == "legacy-decision"

    native = _rule("r1", "allow", "pypi.org:443", origin="kit")
    assert native.decision is RuleDecision.ALLOW
    assert native.origin is RuleOrigin.KIT
    legacy_native = _rule("r2", "allow", "pypi.org:443", origin="legacy-origin")
    assert legacy_native.origin == "legacy-origin"

    operation = PolicyOperation("revoke", None, "r1", "reason", ("sbx", "policy"))
    assert operation.action is PolicyAction.REVOKE
    legacy_operation = PolicyOperation("legacy-action", None, "r1", "reason", ("sbx", "policy"))
    assert legacy_operation.action == "legacy-action"

    check = PolicyCheck("pypi.org:443", "deny", allowed=False, rule="r", context="ctx")
    assert check.decision is RuleDecision.DENY
    legacy_check = PolicyCheck("pypi.org:443", "legacy", allowed=False, rule="r", context="ctx")
    assert legacy_check.decision == "legacy"


def test_domain_network_models_preserve_frozen_and_mutable_shapes() -> None:
    rule = NetworkRule("pypi.org:443", "allow")
    native = _rule("r1", "allow", "pypi.org:443")
    operation = PolicyOperation("add", rule, None, "reason", ("sbx",))
    check = PolicyCheck("pypi.org:443", "allow", allowed=True, rule="r", context="ctx")
    violation = PolicyViolation(rule, check, "reason")
    with pytest.raises(dataclasses.FrozenInstanceError):
        rule.destination = "other"
    with pytest.raises(dataclasses.FrozenInstanceError):
        native.id = "other"
    with pytest.raises(dataclasses.FrozenInstanceError):
        operation.action = "revoke"
    with pytest.raises(dataclasses.FrozenInstanceError):
        check.allowed = False
    with pytest.raises(dataclasses.FrozenInstanceError):
        violation.reason = "other"

    composed = ComposedRules()
    composed.allows.append(rule)
    plan = PolicyPlan(sandbox="demo-api")
    plan.operations.append(operation)
    applied = PolicyApplyResult()
    applied.added_rule_ids.append("r1")
    assert composed.allows == [rule]
    assert plan.operations == [operation]
    assert applied.added_rule_ids == ["r1"]
    assert rule == NetworkRule("pypi.org:443", RuleDecision.ALLOW)
    assert NativeRule(**{**dataclasses.asdict(native), "decision": "allow"}).decision is (
        RuleDecision.ALLOW
    )


def test_domain_network_destination_helpers_and_probe_targets() -> None:
    assert policy._normalize_destination("  Example.COM. ") == "example.com"
    assert policy._split_target("api.example.com:443.") == ("api.example.com", "443")
    assert policy._split_target("[::1]:8443") == ("::1", "8443")
    assert policy._split_target("[::1]") == ("::1", None)
    assert policy._split_target("[broken") == ("[broken", None)
    assert policy._split_target("example.com") == ("example.com", None)
    assert policy.destination_covers("*.example.com:443", "api.example.com:443")
    assert not policy.destination_covers("*.example.com:443", "example.com:443")
    assert not policy.destination_covers("*.example.com:443", "api.example.com:80")
    assert policy.destination_covers("**.example.com:443", "a.b.example.com:443")
    assert policy.destination_covers("example.com:443", "EXAMPLE.com:443.")
    assert not policy.destination_covers("example.com:443", "other.example.com:443")
    assert policy._probe_target("*.example.com:443") == "probe.example.com:443"
    assert policy._probe_target("**.example.com") == "probe.example.com"
    assert policy._probe_target("pypi.org:443") == "pypi.org:443"


def test_domain_plan_policy_preserves_ordering_and_observations() -> None:
    desired = ComposedRules(
        allows=[NetworkRule("pypi.org:443", "allow")],
        denies=[NetworkRule("blocked.example.com:443", "deny")],
        suppressed_allows=[NetworkRule("suppressed.example.com:443", "allow")],
    )
    native = [
        _rule("satisfied", "allow", "pypi.org:443"),
        _rule("kit-allow", "allow", "blocked.example.com:443", origin="kit", editable=False),
        _rule(
            "local-allow",
            "allow",
            "blocked.example.com:443",
            origin="local",
            editable=True,
        ),
        _rule("owned-old", "allow", "old.example.com:443", origin="local"),
        _rule("manual", "allow", "manual.example.com:443", origin="local"),
        _rule(
            "global",
            "allow",
            "global.example.com:443",
            origin="global",
            scope="global",
            applies_to="all",
            sandbox_id=None,
        ),
        _rule(
            "other-sandbox",
            "allow",
            "pypi.org:80",
            sandbox_id="other",
            scope="sandbox:other",
            applies_to="sandbox:other",
        ),
        _rule("non-network", "allow", "x", resource_type="filesystem"),
    ]
    plan = network.plan_policy(
        sandbox="demo-api",
        desired=desired,
        native_rules=native,
        owned_rule_ids=["owned-old"],
    )
    assert plan.sandbox == "demo-api"
    assert plan.suppressed_allows == desired.suppressed_allows
    assert [rule.destination for rule in plan.satisfied] == ["pypi.org:443"]
    assert [
        (op.action, op.rule.destination if op.rule else op.native_rule_id) for op in plan.operations
    ] == [
        ("add", "blocked.example.com:443"),
        ("revoke", "owned-old"),
    ]
    assert plan.operations[0].argv == (
        "sbx",
        "policy",
        "deny",
        "network",
        "--sandbox",
        "demo-api",
        "blocked.example.com:443",
    )
    assert plan.overrides == [
        "deny blocked.example.com:443 will supersede inherited rule(s): kit-allow (kit)"
    ]
    assert plan.conflicts == [
        "deny blocked.example.com:443 conflicts with editable local rule(s): local-allow (local)"
    ]
    assert [rule.id for rule in plan.inherited] == ["kit-allow", "global"]
    assert [rule.id for rule in plan.unmanaged] == ["local-allow", "manual"]

    matched = network.matching_owned_rule_ids(native, desired, "demo-api")
    assert matched == ["satisfied"]
    assert network.matching_owned_rule_ids(
        [
            _rule("scoped-owned", "deny", "x", origin="scoped", editable=True),
            _rule("kit-rule", "deny", "x", origin="scoped", editable=False),
        ],
        ComposedRules(denies=[NetworkRule("x", "deny")]),
        "demo-api",
    ) == ["scoped-owned"]


class _FakeCatalog:
    def __init__(self, profiles: dict[str, ProfileSpec], shadow_error: str | None = None) -> None:
        self.profiles = profiles
        self.shadow_error = shadow_error
        self.calls: list[tuple[str, str | Path | None]] = []

    def profile(self, reference: str, project_root: str | Path | None = None) -> ProfileSpec:
        self.calls.append((reference, project_root))
        if self.shadow_error is not None:
            raise ConfigError(self.shadow_error)
        return self.profiles[reference]


def test_service_compose_profiles_preserves_extends_variables_origins_and_suppression(
    tmp_path: Path,
) -> None:
    base = ProfileSpec(
        schema_version=1,
        description="",
        allow=(ProfileRuleSpec("pypi.org:443", "allow", reason="base"),),
        deny=(ProfileRuleSpec("*.example.com:443", "deny"),),
    )
    child = ProfileSpec(
        schema_version=1,
        description="",
        extends=("base",),
        allow=(
            ProfileRuleSpec("pypi.org:443", "allow", reason="duplicate"),
            ProfileRuleSpec("api.example.com:${PORT}", "allow"),
        ),
    )
    catalog = _FakeCatalog({"base": base, "child": child, "loop-a": base, "loop-b": child})
    assert isinstance(catalog, ProfileCatalog)
    project_root = tmp_path / "project"
    composed = policy_reconciliation.compose_profiles(
        ProfileCompositionRequest(
            profiles=catalog,
            profile_names=["child", "child"],
            project_allow=[
                ProfileRuleSpec("pypi.org:443", "allow"),
                ProfileRuleSpec("project.example.com:${PORT}", "allow"),
                ProfileRuleSpec("blocked.example.com:443", "allow"),
                ProfileRuleSpec("safe.example.org:443", "allow"),
            ],
            project_deny=[
                ProfileRuleSpec("pypi.org:443", "deny"),
                {"destination": "blocked.example.com:443"},
            ],
            project_root=project_root,
            variables={"PORT": "443"},
        )
    )
    assert catalog.calls == [("child", project_root), ("base", project_root)]
    assert [(rule.decision, rule.destination) for rule in composed.allows] == [
        ("allow", "safe.example.org:443")
    ]
    assert [(rule.decision, rule.destination) for rule in composed.denies] == [
        ("deny", "*.example.com:443"),
        ("deny", "pypi.org:443"),
        ("deny", "blocked.example.com:443"),
    ]
    assert [(rule.decision, rule.destination) for rule in composed.suppressed_allows] == [
        ("allow", "pypi.org:443"),
        ("allow", "api.example.com:443"),
        ("allow", "project.example.com:443"),
        ("allow", "blocked.example.com:443"),
    ]
    assert composed.origins[("allow", "pypi.org:443", "tcp", None, None, ())] == [
        "child",
        "child",
    ]
    assert composed.origins[("deny", "*.example.com:443", "tcp", None, None, ())] == ["child"]
    assert composed.origins[("deny", "blocked.example.com:443", "tcp", None, None, ())] == [
        "project"
    ]
    assert composed.origins[("allow", "safe.example.org:443", "tcp", None, None, ())] == ["project"]
    assert [(where, resolution.resolved) for where, resolution in composed.resolutions] == [
        ("profile child.allow[1]", "api.example.com:443"),
        ("project.network.allow[1]", "project.example.com:443"),
    ]

    service = PolicyReconciliationService(_FakePolicyGateway(), profiles=catalog)
    assert service.compose_profiles(
        ["child"],
        [],
        [],
        project_root=project_root,
        variables={"PORT": "443"},
    ) == policy_reconciliation.compose_profiles(
        ProfileCompositionRequest(
            profiles=catalog,
            profile_names=["child"],
            project_allow=[],
            project_deny=[],
            project_root=project_root,
            variables={"PORT": "443"},
        )
    )
    with pytest.raises(ConfigError) as excinfo:
        PolicyReconciliationService(_FakePolicyGateway()).compose_profiles([], [], [])
    assert str(excinfo.value) == "profile catalog is required for network policy composition"


def test_service_compose_profiles_extends_cycle_and_catalog_errors() -> None:
    loop_a = ProfileSpec(schema_version=1, description="", extends=("loop-b",))
    loop_b = ProfileSpec(schema_version=1, description="", extends=("loop-a",))
    catalog = _FakeCatalog({"loop-a": loop_a, "loop-b": loop_b})
    with pytest.raises(ConfigError) as excinfo:
        policy_reconciliation.compose_profiles(
            ProfileCompositionRequest(
                profiles=catalog,
                profile_names=["loop-a"],
                project_allow=[],
                project_deny=[],
            )
        )
    assert str(excinfo.value) == "profile extends cycle: loop-a -> loop-b -> loop-a"

    shadowing = _FakeCatalog({}, shadow_error="project-local profile shadows catalog")
    with pytest.raises(ConfigError) as excinfo:
        policy_reconciliation.compose_profiles(
            ProfileCompositionRequest(
                profiles=shadowing,
                profile_names=["local"],
                project_allow=[],
                project_deny=[],
            )
        )
    assert str(excinfo.value) == "project-local profile shadows catalog"


def test_adapter_list_rules_parses_native_payload_and_errors() -> None:
    payload = policy_payload(
        [
            {
                "id": 7,
                "name": "rule",
                "policy_id": "policy",
                "scope": "sandbox:demo-api",
                "applies_to": "sandbox:demo-api",
                "resource_type": "network",
                "decision": "allow",
                "resources": ["pypi.org:443"],
                "protocols": ["tcp", "udp"],
                "origin": "scoped",
                "layer": "local",
                "status": "active",
                "editable": True,
                "sandbox_id": "demo-api",
                "method": "GET",
                "path": "/x",
                "query": {"b": "2", "a": 1},
                "actions": ["net:connect:tcp", 3],
            },
            {"id": "ignored-filesystem", "resource_type": "filesystem"},
            "not-an-object",
        ]
    )
    runner = FakeRunner(lambda argv, _kwargs: result(argv, stdout=json.dumps(payload)))
    gateway = SbxPolicyGateway(runner)
    assert isinstance(gateway, NativePolicyGateway)
    rules = gateway.list_rules()
    assert runner.calls == [["sbx", "policy", "ls", "--json"]]
    assert len(rules) == 1
    rule = rules[0]
    assert rule.id == "7"
    assert rule.decision is RuleDecision.ALLOW
    assert rule.origin is RuleOrigin.SCOPED
    assert rule.resources == ("pypi.org:443",)
    assert rule.protocol == "tcp,udp"
    assert rule.method == "GET"
    assert rule.path == "/x"
    assert rule.query == (("a", "1"), ("b", "2"))
    assert rule.actions == ("net:connect:tcp",)
    assert rule.sandbox_id == "demo-api"
    assert rule.editable is True


@pytest.mark.parametrize(
    ("stdout", "message"),
    [
        ("not-json", "could not parse `sbx policy ls --json`"),
        ("[]", "unexpected `sbx policy ls --json` shape"),
        ('{"rules": "bad"}', "unexpected `sbx policy ls --json` shape"),
        (
            json.dumps({"rules": [{"resource_type": "network", "resources": "bad"}]}),
            "network rule has malformed resources",
        ),
        (
            json.dumps({"rules": [{"resource_type": "network", "resources": [1]}]}),
            "network rule has malformed resources",
        ),
    ],
)
def test_adapter_list_rules_error_paths_are_exact(stdout: str, message: str) -> None:
    runner = FakeRunner(lambda argv, _kwargs: result(argv, stdout=stdout))
    with pytest.raises(CapabilityError) as excinfo:
        SbxPolicyGateway(runner).list_rules()
    assert str(excinfo.value) == message
    if stdout == "not-json":
        assert isinstance(excinfo.value.__cause__, json.JSONDecodeError)


def test_adapter_execute_runs_reviewed_argv_without_extra_flags() -> None:
    runner = FakeRunner()
    operation = PolicyOperation(
        "add",
        NetworkRule("pypi.org:443", "allow"),
        None,
        "reason",
        ("sbx", "policy", "allow", "network", "--sandbox", "demo-api", "pypi.org:443"),
    )
    SbxPolicyGateway(runner).execute(operation)
    assert runner.calls == [
        ["sbx", "policy", "allow", "network", "--sandbox", "demo-api", "pypi.org:443"]
    ]


def test_adapter_check_builds_argv_parses_decision_and_redacts_errors() -> None:
    captured: list[tuple[list[str], dict[str, Any]]] = []

    def handler(argv: list[str], kwargs: dict[str, Any]):
        captured.append((argv, kwargs))
        if argv[-1] == "denied.example:443":
            return result(argv, 1, stdout="", stderr="token sk-abcdefghijklmnopqrstuvwxyz")
        return result(
            argv,
            stdout=json.dumps(
                {
                    "allowed": True,
                    "target": "pypi.org:443",
                    "rule": "r1",
                    "context": "sandbox:demo-api",
                    "reason": "",
                }
            ),
        )

    gateway = SbxPolicyGateway(FakeRunner(handler))
    check = gateway.check("demo-api", "pypi.org:443")
    assert check == PolicyCheck(
        "pypi.org:443", RuleDecision.ALLOW, allowed=True, rule="r1", context="sandbox:demo-api"
    )
    assert captured[0][0] == [
        "sbx",
        "policy",
        "check",
        "network",
        "--sandbox",
        "demo-api",
        "--json",
        "pypi.org:443",
    ]
    assert captured[0][1]["check"] is False

    gateway.check("demo-api", "dns.example:53", protocol="udp")
    assert captured[1][0] == [
        "sbx",
        "policy",
        "check",
        "network",
        "--sandbox",
        "demo-api",
        "--json",
        "--protocol",
        "udp",
        "dns.example:53",
    ]
    with pytest.raises(CapabilityError) as excinfo:
        gateway.check("demo-api", "denied.example:443")
    assert str(excinfo.value) == "policy check failed for denied.example:443: token <redacted>"
    assert "sk-abcdefghijklmnopqrstuvwxyz" not in str(excinfo.value)


class _FakePolicyGateway:
    def __init__(
        self,
        rules: list[NativeRule] | None = None,
        *,
        add_ids: bool = True,
        keep_revoke: bool = False,
        checks: dict[tuple[str, str], PolicyCheck] | None = None,
    ) -> None:
        self.rules = list(rules or [])
        self.add_ids = add_ids
        self.keep_revoke = keep_revoke
        self.checks = checks or {}
        self.list_calls = 0
        self.executed: list[PolicyOperation] = []
        self.check_calls: list[tuple[str, str, str]] = []
        self._generated = 0

    def list_rules(self) -> list[NativeRule]:
        self.list_calls += 1
        return list(self.rules)

    def execute(self, operation: PolicyOperation) -> None:
        self.executed.append(operation)
        if operation.action == PolicyAction.REVOKE and not self.keep_revoke:
            self.rules = [rule for rule in self.rules if rule.id != operation.native_rule_id]
        if operation.action == PolicyAction.ADD and operation.rule is not None and self.add_ids:
            self._generated += 1
            rule = operation.rule
            self.rules.append(
                _rule(
                    f"generated-{self._generated}",
                    str(rule.decision),
                    rule.destination,
                )
            )

    def check(self, sandbox: str, target: str, *, protocol: str = "tcp") -> PolicyCheck:
        self.check_calls.append((sandbox, target, protocol))
        return self.checks[(target, protocol)]


def test_service_apply_revokes_before_adds_and_skips_stale_precheck() -> None:
    signature = inspect.signature(PolicyReconciliationService.apply_policy)
    assert "confirmed" not in signature.parameters
    assert list(signature.parameters) == ["self", "plan"]

    desired = ComposedRules(allows=[NetworkRule("pypi.org:443", "allow")])
    plan = network.plan_policy(
        sandbox="demo-api",
        desired=desired,
        native_rules=[_rule("owned-old", "allow", "old.example.com:443")],
        owned_rule_ids=["owned-old"],
    )
    assert [operation.action for operation in plan.operations] == ["add", "revoke"]
    gateway = _FakePolicyGateway(
        [
            _rule("owned-old", "allow", "old.example.com:443"),
            _rule("external", "allow", "pypi.org:443"),
        ]
    )
    service = PolicyReconciliationService(gateway)
    applied = service.apply_policy(plan)
    assert [operation.action for operation in gateway.executed] == ["revoke", "add"]
    assert applied.added_rule_ids == ["generated-1"]
    assert applied.revoked_rule_ids == ["owned-old"]
    assert {rule.id for rule in applied.native_rules} == {"external", "generated-1"}

    # Intentionally preserved: a stale reviewed plan still executes.
    stale = network.plan_policy(
        sandbox="demo-api",
        desired=ComposedRules(allows=[NetworkRule("stale.example.com:443", "allow")]),
        native_rules=[],
        owned_rule_ids=[],
    )
    stale_gateway = _FakePolicyGateway([_rule("external", "allow", "stale.example.com:443")])
    stale_applied = PolicyReconciliationService(stale_gateway).apply_policy(stale)
    assert stale_gateway.executed[0].action == PolicyAction.ADD
    assert stale_applied.added_rule_ids == ["generated-1"]
    assert {rule.id for rule in stale_applied.native_rules} == {"external", "generated-1"}


def test_service_apply_raises_conflict_errors_in_original_order() -> None:
    gateway = _FakePolicyGateway()
    plan = PolicyPlan(sandbox="demo-api", conflicts=["desired allow conflicts with local rule"])
    with pytest.raises(ConflictError) as excinfo:
        PolicyReconciliationService(gateway).apply_policy(plan)
    assert str(excinfo.value) == "network policy conflicts must be resolved before applying"
    assert gateway.list_calls == 0
    assert gateway.executed == []

    unobservable = PolicyPlan(
        sandbox="demo-api",
        operations=[
            PolicyOperation(
                "add",
                NetworkRule("pypi.org:443", "allow"),
                None,
                "desired rule is not effective",
                ("sbx", "policy", "allow", "network", "--sandbox", "demo-api", "pypi.org:443"),
            )
        ],
    )
    with pytest.raises(ConflictError) as excinfo:
        PolicyReconciliationService(_FakePolicyGateway(add_ids=False)).apply_policy(unobservable)
    assert str(excinfo.value) == (
        "added rule was not observable by ID after apply: allow pypi.org:443"
    )

    revoke = PolicyPlan(
        sandbox="demo-api",
        operations=[
            PolicyOperation(
                "revoke",
                None,
                "owned-old",
                "managed rule is no longer desired",
                ("sbx", "policy", "rm", "network", "--sandbox", "demo-api", "--id", "owned-old"),
            )
        ],
    )
    with pytest.raises(ConflictError) as excinfo:
        PolicyReconciliationService(
            _FakePolicyGateway(
                [_rule("owned-old", "allow", "old.example.com:443")],
                keep_revoke=True,
            )
        ).apply_policy(revoke)
    assert str(excinfo.value) == "managed rule still present after revoke: owned-old"


def test_service_plan_and_verify_use_gateway_and_preserve_probe_protocols() -> None:
    rules = [_rule("r1", "allow", "pypi.org:443")]
    checks = {
        ("pypi.org:443", "tcp"): PolicyCheck(
            "pypi.org:443", "allow", allowed=True, rule="r1", context="ctx"
        ),
        ("dns.example:53", "udp"): PolicyCheck(
            "dns.example:53", "allow", allowed=True, rule="default", context="ctx"
        ),
        ("probe.example.com:443", "tcp"): PolicyCheck(
            "probe.example.com:443",
            "deny",
            allowed=False,
            rule="default-deny",
            context="ctx",
            reason="Denied",
        ),
    }
    gateway = _FakePolicyGateway(rules, checks=checks)
    service = PolicyReconciliationService(gateway)
    desired = ComposedRules(
        allows=[NetworkRule("*.example.com:443", "allow"), NetworkRule("pypi.org:443", "allow")],
        denies=[NetworkRule("dns.example:53", "deny", protocol="udp")],
    )
    planned = service.plan_policy(sandbox="demo-api", desired=desired)
    assert gateway.list_calls == 1
    assert planned.sandbox == "demo-api"
    planned_without_load = service.plan_policy(
        sandbox="demo-api", desired=desired, native_rules=rules
    )
    assert gateway.list_calls == 1
    assert planned_without_load.satisfied == planned.satisfied

    violations = service.verify_policy("demo-api", desired)
    assert gateway.check_calls == [
        ("demo-api", "dns.example:53", "udp"),
        ("demo-api", "probe.example.com:443", "tcp"),
        ("demo-api", "pypi.org:443", "tcp"),
    ]
    assert len(violations) == 2
    assert violations[0].reason == "expected deny, native decision is allow (rule: default)"
    assert violations[1].reason == ("expected allow, native decision is deny (rule: default-deny)")
    assert service.check_network("demo-api", "pypi.org:443") == checks[("pypi.org:443", "tcp")]


def test_policy_shim_reexports_domain_models_helpers_and_formatter() -> None:
    assert policy.NetworkRule is network.NetworkRule
    assert policy.ComposedRules is network.ComposedRules
    assert policy.NativeRule is network.NativeRule
    assert policy.PolicyOperation is network.PolicyOperation
    assert policy.PolicyPlan is network.PolicyPlan
    assert policy.PolicyApplyResult is network.PolicyApplyResult
    assert policy.PolicyCheck is network.PolicyCheck
    assert policy.PolicyViolation is network.PolicyViolation
    assert policy.RuleDecision is network.RuleDecision
    assert policy.RuleOrigin is network.RuleOrigin
    assert policy.PolicyAction is network.PolicyAction
    assert policy._normalize_destination is network._normalize_destination
    assert policy._split_target is network._split_target
    assert policy._rule_from_config is network._rule_from_config
    assert policy._rule_mapping is network._rule_mapping
    assert policy._resolve_rule_entry is network._resolve_rule_entry
    assert policy._probe_target is network._probe_target
    assert policy.destination_covers is network.destination_covers
    assert policy.plan_policy is network.plan_policy
    assert policy.matching_owned_rule_ids is network.matching_owned_rule_ids
    assert policy.format_policy_plan is presentation.format_policy_plan


def test_security_shim_reexports_domain_security_names() -> None:
    assert security.SecurityIssue is domain_security.SecurityIssue
    assert security._deny_covers is domain_security._deny_covers
    assert security._split_destination is domain_security._split_destination
    assert security.check_mandatory_settings is domain_security.check_mandatory_settings
    assert security.check_platform_assertions is domain_security.check_platform_assertions
    assert security.raise_for_issues is domain_security.raise_for_issues
    assert security.check_local_only is domain_security.check_local_only
    assert security.check_composition_security is domain_security.check_composition_security
    assert security.assert_no_secret_text is domain_security.assert_no_secret_text
    assert (
        security.assert_native_rules_have_no_raw_secrets
        is domain_security.assert_native_rules_have_no_raw_secrets
    )
    assert security.required_settings_document is domain_security.required_settings_document
    assert security.NetworkRule is network.NetworkRule
    assert security.HOSTED_INFERENCE_TARGETS == domain_security.HOSTED_INFERENCE_TARGETS


def test_shim_wrappers_delegate_and_preserve_confirmation_and_s04_messages() -> None:
    runner = FakeRunner()
    with pytest.raises(SecurityBlock) as excinfo:
        policy.apply_policy(runner, PolicyPlan(sandbox="demo-api"), confirmed=False)
    assert str(excinfo.value) == (
        "explicit confirmation is required before changing network policy"
    )
    assert runner.calls == []

    def handler(argv: list[str], _kwargs: dict[str, Any]):
        if argv[:3] == ["sbx", "policy", "ls"]:
            return result(
                argv,
                stdout=json.dumps(policy_payload([native_rule("r1", "allow", "pypi.org:443")])),
            )
        if argv[:4] == ["sbx", "policy", "check", "network"]:
            return result(
                argv,
                stdout=json.dumps(
                    {
                        "allowed": False,
                        "target": argv[-1],
                        "rule": "default-deny",
                        "context": "sandbox:demo-api",
                        "reason": "Denied",
                    }
                ),
            )
        raise AssertionError(argv)

    native_runner = FakeRunner(handler)
    assert [rule.id for rule in policy.load_native_rules(native_runner)] == ["r1"]
    check = policy.check_network(native_runner, "demo-api", "pypi.org:443")
    assert check.decision is RuleDecision.DENY
    issues = security.check_policy_effective(
        native_runner,
        "demo-api",
        ComposedRules(allows=[NetworkRule("pypi.org:443", "allow")]),
    )
    assert [(issue.code, issue.message) for issue in issues] == [
        (
            "S04",
            "policy verification failed for pypi.org:443: "
            "expected allow, native decision is deny (rule: default-deny)",
        )
    ]


def test_presentation_format_policy_plan_is_exact_text_and_redacts() -> None:
    add_rule = NetworkRule("pypi.org:443", "allow", protocol="tcp4")
    plan = PolicyPlan(
        sandbox="demo-api",
        operations=[
            PolicyOperation(
                "add",
                add_rule,
                None,
                "desired rule is not effective",
                (
                    "sbx",
                    "policy",
                    "allow",
                    "network",
                    "--protocol",
                    "tcp",
                    "--sandbox",
                    "demo-api",
                    "pypi.org:443",
                ),
            ),
            PolicyOperation(
                "revoke",
                None,
                "owned-1",
                "managed rule is no longer desired",
                ("sbx", "policy", "rm", "network", "--sandbox", "demo-api", "--id", "owned-1"),
            ),
        ],
        satisfied=[NetworkRule("api.example.com:443", "allow")],
        suppressed_allows=[NetworkRule("blocked.example.com:443", "allow")],
        unmanaged=[_rule("manual", "allow", "manual.example.com:443")],
        inherited=[_rule("kit-1", "allow", "kit.example.com:443", origin="kit")],
        conflicts=["allow evil conflicts"],
        overrides=["deny x will supersede inherited rule(s): kit-1 (kit)"],
    )
    expected = "\n".join(
        [
            "Network policy plan for sandbox demo-api:",
            "  + allow pypi.org:443 [protocol=tcp4]  (desired rule is not effective)",
            "      sbx policy allow network --protocol tcp --sandbox demo-api pypi.org:443",
            "  - revoke owned-1  (managed rule is no longer desired)",
            "      sbx policy rm network --sandbox demo-api --id owned-1",
            "  Already effective:",
            "    = allow api.example.com:443",
            "  Allowed by a profile but suppressed by an explicit deny:",
            "    ! allow blocked.example.com:443",
            "  Unmanaged sandbox-scoped rules (drift, not auto-adopted or deleted):",
            "    ? manual allow manual.example.com:443",
            "  Inherited/kit rules observed (not owned by this automation):",
            "    i kit-1 [kit]: allow kit.example.com:443",
            "  Conflicts requiring review:",
            "    ! allow evil conflicts",
            "  Explicit denies that supersede inherited/kit allows:",
            "    > deny x will supersede inherited rule(s): kit-1 (kit)",
        ]
    )
    assert policy.format_policy_plan(plan) == expected
    assert presentation.format_policy_plan(PolicyPlan(sandbox="demo-api")) == (
        "Network policy plan for sandbox demo-api:\n  No managed policy changes."
    )

    redacted = presentation.format_policy_plan(
        PolicyPlan(
            sandbox="demo-api",
            operations=[
                PolicyOperation(
                    "revoke",
                    None,
                    "owned-1",
                    f"token {_SAMPLE_VALUE}",
                    ("sbx", "policy", "rm", "sample", _SAMPLE_VALUE),
                )
            ],
            conflicts=[_SAMPLE_VALUE],
            overrides=[_SAMPLE_VALUE],
        )
    )
    assert _SAMPLE_VALUE not in redacted
    assert "<redacted>" in redacted


def test_domain_and_service_layers_are_pure_and_use_only_ports() -> None:
    domain_network_imports = _imports(_ROOT / "domain" / "network.py")
    domain_security_imports = _imports(_ROOT / "domain" / "security.py")
    for imports in (domain_network_imports, domain_security_imports):
        sandbox_imports = {module for module in imports if module.startswith("sandboxspec.")}
        assert sandbox_imports
        assert all(module.startswith("sandboxspec.domain") for module in sandbox_imports)
        forbidden = {
            "os",
            "urllib",
            "yaml",
            "subprocess",
            "shutil",
            "tempfile",
            "tarfile",
            "fcntl",
            "socket",
            "http",
        }
        external = imports - sandbox_imports
        assert all(module.split(".", 1)[0] in sys.stdlib_module_names for module in external)
        assert not {module for module in external if module.split(".", 1)[0] in forbidden}

    service_imports = _imports(_ROOT / "services" / "policy_reconciliation.py")
    sandbox_service_imports = {
        module for module in service_imports if module.startswith("sandboxspec.")
    }
    assert sandbox_service_imports
    for module in sandbox_service_imports:
        assert module.startswith("sandboxspec.domain") or module == "sandboxspec.services.ports"
    assert "sandboxspec.config" not in service_imports
    assert "sandboxspec.adapters" not in service_imports
    assert "sandboxspec.entrypoints" not in service_imports

    adapter_imports = _imports(_ROOT / "adapters" / "sbx_policy.py")
    sandbox_adapter_imports = {
        module for module in adapter_imports if module.startswith("sandboxspec.")
    }
    assert sandbox_adapter_imports
    assert sandbox_adapter_imports <= {
        "sandboxspec.domain.errors",
        "sandboxspec.domain.network",
        "sandboxspec.domain.secrets",
        "sandboxspec.services.ports",
    }
    assert "sandboxspec.config" not in adapter_imports
    assert "sandboxspec.policy" not in adapter_imports

    presentation_imports = _imports(_ROOT / "entrypoints" / "presentation.py")
    sandbox_presentation_imports = {
        module for module in presentation_imports if module.startswith("sandboxspec.")
    }
    assert all(module.startswith("sandboxspec.domain") for module in sandbox_presentation_imports)
    assert "sandboxspec.adapters" not in presentation_imports
    assert "sandboxspec.services" not in presentation_imports


def test_src_has_no_legacy_policy_or_security_shim_imports_outside_shims() -> None:
    offenders: list[str] = []
    for path in sorted(_ROOT.rglob("*.py")):
        if path in {_ROOT / "policy.py", _ROOT / "security.py"}:
            continue
        imports = _imports(path)
        if "sandboxspec.policy" in imports or "sandboxspec.security" in imports:
            offenders.append(path.relative_to(_ROOT).as_posix())
    assert offenders == []
