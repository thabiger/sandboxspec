"""Tests for policy, security and network rule behavior."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from sandboxspec.adapters.sbx_policy import SbxPolicyGateway
from sandboxspec.domain import network, security, settings
from sandboxspec.domain.catalog import PlatformSbxAssertionsSpec
from sandboxspec.domain.errors import CapabilityError, ConflictError
from sandboxspec.domain.network import (
    ComposedRules,
    NativeRule,
    NetworkRule,
    PolicyAction,
    PolicyCheck,
    PolicyOperation,
    PolicyPlan,
    RuleDecision,
    destination_covers,
    split_destination,
)
from sandboxspec.domain.operations import (
    CommandFailureMode,
    CommandOptions,
    WhitespaceHandling,
)
from sandboxspec.domain.plan import Plan
from sandboxspec.domain.project import SecretsSpec
from sandboxspec.entrypoints import presentation
from sandboxspec.services import policy_reconciliation
from tests.fake_runner import FakeRunner, result
from tests.support import repository

_SAMPLE_VALUE = "sk-abcdefghijklmnopqrstuvwxyz"
_MANDATORY_VALUES: dict[str, Any] = {
    "feature.ssh": {"enabled": True},
    "ssh.agentForwardingEnabled": False,
    "ssh.autoCreate": False,
    "browser.enabled": False,
    "clipboard.imagePaste": False,
    "skills.defaultMode": "off",
    "sandbox.fuse": False,
    "mounts.allowSensitiveState": False,
    "env.rememberHostCommands": False,
}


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


def _metadata(
    values: dict[str, Any],
    *,
    source: str = "override",
) -> dict[str, settings.SettingMeta]:
    return {
        key: settings.SettingMeta(
            key=key,
            type=settings.SettingType.JSON,
            value=value,
            default=None,
            source=source,
        )
        for key, value in values.items()
    }


def test_shared_destination_splitting_and_coverage_parity() -> None:
    assert split_destination("api.example.com:443.") == ("api.example.com", "443")
    assert split_destination("[::1]:8443") == ("::1", "8443")
    assert split_destination("[::1]") == ("::1", None)
    assert split_destination("[broken") == ("[broken", None)
    assert split_destination("EXAMPLE.com") == ("example.com", None)
    assert network._split_target("  EXAMPLE.com:443. ") == ("example.com", "443")
    assert split_destination(" example.com:443 ", whitespace=WhitespaceHandling.PRESERVE) == (
        " example.com",
        "443 ",
    )

    assert destination_covers("*.example.com:443", "api.example.com:443")
    assert not destination_covers("*.example.com:443", "example.com:443")
    assert not destination_covers("*.example.com:443", "api.example.com:80")
    assert destination_covers("**.example.com:443", "a.b.example.com:443")
    assert not destination_covers("**.example.com:443", "example.com:443")
    assert destination_covers("*.example.com", "api.example.com:443")
    assert destination_covers("example.com:443", "EXAMPLE.com:443.")
    assert not destination_covers("example.com:443", "other.example.com:443")
    assert destination_covers("[::1]:443", "[::1]:443.")
    assert not destination_covers("[::1]:443", "[::1]:8443")
    assert destination_covers("[::1]", "[::1]:443")

    denies = [
        NetworkRule("*.example.com:443", "deny"),
        NetworkRule("[::1]:8443", "deny"),
    ]
    for target in (
        "api.example.com:443",
        "example.com:443",
        "api.example.com:80",
        "sub.api.example.com:443",
        "[::1]:8443",
        "[::1]:443",
    ):
        assert security._deny_covers(denies, target) == any(
            destination_covers(rule.destination, target, whitespace=WhitespaceHandling.PRESERVE)
            for rule in denies
        )

    spaced = [NetworkRule(" example.com:443 ", "deny")]
    assert destination_covers(spaced[0].destination, "example.com:443")
    assert not security._deny_covers(spaced, "example.com:443")
    assert security._deny_covers([NetworkRule(" example.com ", "deny")], " example.com ")


def test_native_rule_predicates_preserve_legacy_and_override_semantics() -> None:
    kit = _rule("kit", "allow", "kit.example", origin="kit", editable=False)
    global_scope = _rule(
        "global-scope",
        "allow",
        "global.example",
        origin="local",
        editable=True,
        scope="global",
        applies_to="all",
        sandbox_id=None,
    )
    scoped_locked = _rule(
        "scoped-locked", "allow", "scoped.example", origin="scoped", editable=False
    )
    scoped_editable = _rule(
        "scoped-editable",
        "allow",
        "scoped.example",
        origin="scoped",
        editable=True,
    )
    local_locked = _rule("local-locked", "allow", "local.example", origin="local", editable=False)
    legacy_editable = _rule(
        "legacy",
        "allow",
        "legacy.example",
        origin="legacy-origin",
        editable=True,
    )

    assert kit.is_inherited()
    assert global_scope.is_inherited()
    assert scoped_locked.is_inherited()
    assert not scoped_editable.is_inherited()
    assert not local_locked.is_inherited()
    assert not legacy_editable.is_inherited()

    assert scoped_editable.is_editable_local()
    assert not kit.is_editable_local()
    assert not scoped_locked.is_editable_local()
    assert not local_locked.is_editable_local()
    assert not legacy_editable.is_editable_local()

    assert kit.is_inherited_override()
    assert local_locked.is_inherited_override()
    assert not legacy_editable.is_inherited_override()
    assert type(legacy_editable.origin) is str

    desired_allow = NetworkRule("api.example.com:443", "allow")
    assert _rule("opposite", "deny", "api.example.com:443").denies_conflict(desired_allow)
    assert not _rule("same", "allow", "api.example.com:443").denies_conflict(desired_allow)
    assert not _rule("other", "deny", "other.example.com:443").denies_conflict(desired_allow)
    legacy_decision = _rule("legacy-decision", "legacy-decision", "api.example.com:443")
    assert legacy_decision.denies_conflict(desired_allow)


def test_plan_observations_preserve_override_and_conflict_split() -> None:
    desired_deny = ComposedRules(denies=[NetworkRule("blocked.example.com:443", "deny")])
    opposite = [
        _rule("kit-override", "allow", "blocked.example.com:443", origin="kit", editable=True),
        _rule("local-locked", "allow", "blocked.example.com:443", origin="local", editable=False),
        _rule(
            "legacy-opp",
            "allow",
            "blocked.example.com:443",
            origin="legacy-origin",
            editable=True,
        ),
        _rule("local-opp", "allow", "blocked.example.com:443", origin="local", editable=True),
    ]
    plan = network.plan_policy(sandbox="demo-api", desired=desired_deny, native_rules=opposite)
    assert plan.overrides == [
        "deny blocked.example.com:443 will supersede inherited rule(s): "
        "kit-override (kit), local-locked (local)"
    ]
    assert plan.conflicts == [
        "deny blocked.example.com:443 conflicts with editable local rule(s): "
        "legacy-opp (legacy-origin), local-opp (local)"
    ]


def test_argv_builders_and_plan_operation_ordering() -> None:
    rule = NetworkRule(
        "Pypi.org:443.",
        "allow",
        protocol="tcp4",
        method="GET",
        path="/x",
        query=(("a", "1"), ("b", "2")),
    )
    argv = network.policy_add_argv(rule, "demo-api")
    assert argv == (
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
        "--query",
        "a=1",
        "--query",
        "b=2",
        "Pypi.org:443.",
    )
    native_argv = rule.native_argv("demo-api")
    assert native_argv == list(argv)
    assert isinstance(native_argv, list)
    assert all(type(item) is str for item in native_argv)

    for protocol, flags in (
        ("", []),
        ("tcp", []),
        ("tcp4", ["--protocol", "tcp"]),
        ("tcp6", ["--protocol", "tcp"]),
        ("udp4", ["--protocol", "udp4"]),
    ):
        candidate = NetworkRule("example.com:443", "allow", protocol=protocol)
        assert list(network.policy_add_argv(candidate, "demo-api")) == [
            "sbx",
            "policy",
            "allow",
            "network",
            "--sandbox",
            "demo-api",
            *flags,
            "example.com:443",
        ]
    assert network.policy_revoke_argv("demo-api", "owned-1") == (
        "sbx",
        "policy",
        "rm",
        "network",
        "--sandbox",
        "demo-api",
        "--id",
        "owned-1",
    )

    desired = ComposedRules(
        denies=[
            NetworkRule("z.example.com:443", "deny"),
            NetworkRule("a.example.com:443", "deny"),
        ],
        allows=[
            NetworkRule("pypi.org:443", "allow"),
            NetworkRule("new.example.com:443", "allow"),
        ],
    )
    native = [
        _rule("satisfied", "allow", "pypi.org:443"),
        _rule("owned-1", "allow", "old.example.com:443"),
        _rule("owned-2", "deny", "stale.example.com:443"),
        _rule("manual", "allow", "manual.example.com:443"),
    ]
    plan = network.plan_policy(
        sandbox="demo-api",
        desired=desired,
        native_rules=native,
        owned_rule_ids=["owned-1", "owned-2"],
    )
    assert [(op.action, op.reason, op.argv) for op in plan.operations] == [
        (
            PolicyAction.ADD,
            "desired rule is not effective",
            ("sbx", "policy", "deny", "network", "--sandbox", "demo-api", "z.example.com:443"),
        ),
        (
            PolicyAction.ADD,
            "desired rule is not effective",
            ("sbx", "policy", "deny", "network", "--sandbox", "demo-api", "a.example.com:443"),
        ),
        (
            PolicyAction.ADD,
            "desired rule is not effective",
            ("sbx", "policy", "allow", "network", "--sandbox", "demo-api", "new.example.com:443"),
        ),
        (
            PolicyAction.REVOKE,
            "managed rule is no longer desired",
            ("sbx", "policy", "rm", "network", "--sandbox", "demo-api", "--id", "owned-1"),
        ),
        (
            PolicyAction.REVOKE,
            "managed rule is no longer desired",
            ("sbx", "policy", "rm", "network", "--sandbox", "demo-api", "--id", "owned-2"),
        ),
    ]
    assert [rule.destination for rule in plan.satisfied] == ["pypi.org:443"]
    assert [rule.id for rule in plan.unmanaged] == ["manual"]
    assert plan.inherited == []


def test_service_apply_id_observation_helpers_preserve_order_and_errors() -> None:
    desired_rule = NetworkRule("pypi.org:443", "allow")
    add_operation = PolicyOperation("add", desired_rule, None, "reason", ("sbx",))
    after = [
        _rule("old-id", "allow", "pypi.org:443"),
        _rule("new-id", "allow", "pypi.org:443"),
    ]
    single_plan = PolicyPlan(sandbox="demo-api", operations=[add_operation])
    assert policy_reconciliation._added_rule_ids(single_plan, after, {"old-id"}) == ["new-id"]

    duplicate_plan = PolicyPlan(sandbox="demo-api", operations=[add_operation, add_operation])
    with pytest.raises(ConflictError) as excinfo:
        policy_reconciliation._added_rule_ids(duplicate_plan, after, {"old-id"})
    assert str(excinfo.value) == (
        "added rule was not observable by ID after apply: allow pypi.org:443"
    )

    revoke_plan = PolicyPlan(
        sandbox="demo-api",
        operations=[
            PolicyOperation("revoke", None, "owned-1", "reason", ("sbx",)),
            PolicyOperation("add", desired_rule, None, "reason", ("sbx",)),
        ],
    )
    assert policy_reconciliation._revoked_rule_ids(revoke_plan, {}) == ["owned-1"]
    with pytest.raises(ConflictError) as excinfo:
        policy_reconciliation._revoked_rule_ids(
            revoke_plan,
            {"owned-1": _rule("owned-1", "allow", "old.example.com:443")},
        )
    assert str(excinfo.value) == "managed rule still present after revoke: owned-1"


def test_security_issue_collectors_preserve_order_and_messages(repo_root: Path) -> None:
    assert security.check_mandatory_settings(_metadata(_MANDATORY_VALUES)) == []

    without_ssh = {key: value for key, value in _MANDATORY_VALUES.items() if key != "feature.ssh"}
    assert security.check_mandatory_settings(_metadata(without_ssh)) == [
        security.SecurityIssue(
            "S03",
            "native setting feature.ssh is missing; the required SSH server control "
            "cannot be verified",
        )
    ]
    disabled_ssh = {**_MANDATORY_VALUES, "feature.ssh": True}
    assert security.check_mandatory_settings(_metadata(disabled_ssh, source="default")) == [
        security.SecurityIssue("S03", "feature.ssh is not enabled: True (source: default)")
    ]

    broken_values = {
        key: value for key, value in _MANDATORY_VALUES.items() if key != "ssh.autoCreate"
    }
    broken_values["clipboard.imagePaste"] = 0
    broken_values["sandbox.fuse"] = True
    assert security.check_mandatory_settings(_metadata(broken_values)) == [
        security.SecurityIssue("S03", "mandatory native setting is missing: ssh.autoCreate"),
        security.SecurityIssue(
            "S03",
            "clipboard.imagePaste must be False; observed 0 (source: override)",
        ),
        security.SecurityIssue(
            "S03", "sandbox.fuse must be False; observed True (source: override)"
        ),
    ]

    platform = repository(repo_root).platform()
    assertions = replace(
        platform.security.assertions,
        sbx=PlatformSbxAssertionsSpec(
            settings={
                "feature.ssh": {"enabled": True},
                "browser.enabled": True,
                "model.server.enabled": True,
            }
        ),
        sandbox={
            "local_only": False,
            "mountless": False,
            "loopback_ports_only": True,
            "host_mcp": True,
            "shared_skills": False,
        },
    )
    broken_platform = replace(
        platform,
        security=replace(platform.security, assertions=assertions),
    )
    platform_metadata = _metadata({**_MANDATORY_VALUES, "sandbox.fuse": True})
    assert security.check_platform_assertions(broken_platform, platform_metadata) == [
        security.SecurityIssue(
            "S03", "sandbox.fuse must be False; observed True (source: override)"
        ),
        security.SecurityIssue(
            "S03",
            "assertion failed for browser.enabled: expected True, observed False "
            "(effective value differs, source: override)",
        ),
        security.SecurityIssue(
            "S03",
            "assertion failed for model.server.enabled: expected True, observed None "
            "(native setting is not installed, source: missing)",
        ),
        security.SecurityIssue(
            "S01",
            "platform sandbox assertion local_only must be True; got False",
        ),
        security.SecurityIssue(
            "S03",
            "platform sandbox assertion mountless must be True; got False",
        ),
        security.SecurityIssue(
            "S03",
            "platform sandbox assertion host_mcp must be False; got True",
        ),
    ]

    project = repository(repo_root).project("demo-api")
    with_secrets = replace(
        project,
        secrets=SecretsSpec(
            references=("missing", "provider-example", "local-gateway-example", "missing-two")
        ),
    )
    catalog = repository(repo_root).secrets_catalog()
    assert security._secret_scope_issues(with_secrets, catalog) == [
        security.SecurityIssue("S11", "unknown secret catalog entry: missing"),
        security.SecurityIssue(
            "S11",
            "local-only project references non-local secret service: provider-example",
        ),
        security.SecurityIssue("S11", "unknown secret catalog entry: missing-two"),
    ]
    assert security._secret_scope_issues(with_secrets, None) == [
        security.SecurityIssue(
            "S11",
            "local-only project references secrets without a resolved catalog",
        )
    ]
    assert security._secret_scope_issues(replace(project, secrets=SecretsSpec()), None) == []

    local = project.inference.local
    assert local is not None
    hosted = replace(
        project,
        inference=replace(
            project.inference, local=replace(local, endpoint="https://api.openai.com/v1")
        ),
    )
    assert security._local_endpoint_issues(hosted) == [
        security.SecurityIssue(
            "S11",
            "local-only project local endpoint targets hosted inference host api.openai.com",
        )
    ]
    assert security._local_endpoint_issues(project) == []


def test_adapter_check_preserves_argv_decisions_and_errors() -> None:
    captured: list[tuple[list[str], dict[str, Any]]] = []

    def handler(argv: list[str], kwargs: dict[str, Any]):
        captured.append((argv, kwargs))
        return result(argv, stdout=json.dumps({"allowed": 0}))

    gateway = SbxPolicyGateway(FakeRunner(handler))
    check = gateway.check("demo-api", "pypi.org:443")
    assert check == PolicyCheck(
        "pypi.org:443",
        RuleDecision.DENY,
        allowed=False,
        rule="",
        context="",
    )
    assert gateway.check("demo-api", "dns.example:53", protocol="").allowed is False
    assert gateway.check("demo-api", "dns.example:53", protocol="tcp").allowed is False
    assert gateway.check("demo-api", "dns.example:53", protocol="udp").allowed is False
    base = ["sbx", "policy", "check", "network", "--sandbox", "demo-api", "--json"]
    assert [argv for argv, _kwargs in captured] == [
        [*base, "pypi.org:443"],
        [*base, "dns.example:53"],
        [*base, "dns.example:53"],
        [*base, "--protocol", "udp", "dns.example:53"],
    ]
    assert all(
        kwargs["options"] == CommandOptions(failure_mode=CommandFailureMode.RETURN)
        for _argv, kwargs in captured
    )

    rich_payload = {
        "allowed": "yes",
        "target": 123,
        "rule": None,
        "context": False,
        "reason": 4,
    }
    rich_gateway = SbxPolicyGateway(
        FakeRunner(lambda argv, _kwargs: result(argv, stdout=json.dumps(rich_payload)))
    )
    assert rich_gateway.check("demo-api", "fallback:443") == PolicyCheck(
        target="123",
        decision=RuleDecision.ALLOW,
        allowed=True,
        rule="None",
        context="False",
        reason="4",
    )


@pytest.mark.parametrize(
    ("stdout", "stderr", "message", "cause"),
    [
        (
            "",
            f"token {_SAMPLE_VALUE}",
            "policy check failed for pypi.org:443: token <redacted>",
            None,
        ),
        ("   \n", "", "policy check failed for pypi.org:443: ", None),
        (
            "not json",
            "",
            "could not parse policy check for pypi.org:443",
            json.JSONDecodeError,
        ),
        ("[]", "", "unexpected policy check response for pypi.org:443", None),
        (
            '{"target": "pypi.org:443"}',
            "",
            "unexpected policy check response for pypi.org:443",
            None,
        ),
    ],
)
def test_adapter_check_error_paths_preserve_messages_and_causes(
    stdout: str,
    stderr: str,
    message: str,
    cause: type[BaseException] | None,
) -> None:
    runner = FakeRunner(lambda argv, _kwargs: result(argv, stdout=stdout, stderr=stderr))
    with pytest.raises(CapabilityError) as excinfo:
        SbxPolicyGateway(runner).check("demo-api", "pypi.org:443")
    assert str(excinfo.value) == message
    if cause is None:
        assert excinfo.value.__cause__ is None
    else:
        assert isinstance(excinfo.value.__cause__, cause)


def test_policy_plan_text_and_digest_parity() -> None:
    desired = ComposedRules(
        allows=[
            NetworkRule("pypi.org:443", "allow"),
            NetworkRule(
                "new.example.com:443",
                "allow",
                protocol="tcp4",
                method="GET",
                path="/x",
                query=(("a", "1"), ("b", "2")),
            ),
        ],
        denies=[
            NetworkRule("conflict.example.com:443", "deny"),
            NetworkRule("override.example.com:443", "deny"),
            NetworkRule("legacy.example.com:443", "deny"),
        ],
        suppressed_allows=[NetworkRule("blocked.example.com:443", "allow")],
    )
    native = [
        _rule("satisfied", "allow", "pypi.org:443"),
        _rule("kit-allow", "allow", "override.example.com:443", origin="kit", editable=False),
        _rule("local-allow", "allow", "conflict.example.com:443", origin="local", editable=True),
        _rule(
            "legacy-allow",
            "allow",
            "legacy.example.com:443",
            origin="legacy-origin",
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
    ]
    plan = network.plan_policy(
        sandbox="demo-api",
        desired=desired,
        native_rules=native,
        owned_rule_ids=["owned-old"],
    )
    assert [rule.destination for rule in plan.satisfied] == ["pypi.org:443"]
    assert [rule.id for rule in plan.inherited] == ["kit-allow", "global"]
    assert [rule.id for rule in plan.unmanaged] == ["local-allow", "manual"]
    assert plan.overrides == [
        "deny override.example.com:443 will supersede inherited rule(s): kit-allow (kit)"
    ]
    assert plan.conflicts == [
        "deny conflict.example.com:443 conflicts with editable local rule(s): local-allow (local)",
        "deny legacy.example.com:443 conflicts with editable local rule(s): "
        "legacy-allow (legacy-origin)",
    ]
    expected_body = "\n".join(
        [
            "Network policy plan for sandbox demo-api:",
            "  + deny conflict.example.com:443  (desired rule is not effective)",
            "      sbx policy deny network --sandbox demo-api conflict.example.com:443",
            "  + deny override.example.com:443  (desired rule is not effective)",
            "      sbx policy deny network --sandbox demo-api override.example.com:443",
            "  + deny legacy.example.com:443  (desired rule is not effective)",
            "      sbx policy deny network --sandbox demo-api legacy.example.com:443",
            "  + allow new.example.com:443 [protocol=tcp4, method=GET, path=/x, "
            "query=a=1,b=2]  (desired rule is not effective)",
            "      sbx policy allow network --sandbox demo-api --protocol tcp --method GET "
            "--path /x --query a=1 --query b=2 new.example.com:443",
            "  - revoke owned-old  (managed rule is no longer desired)",
            "      sbx policy rm network --sandbox demo-api --id owned-old",
            "  Already effective:",
            "    = allow pypi.org:443",
            "  Allowed by a profile but suppressed by an explicit deny:",
            "    ! allow blocked.example.com:443",
            "  Unmanaged sandbox-scoped rules (drift, not auto-adopted or deleted):",
            "    ? local-allow allow conflict.example.com:443",
            "    ? manual allow manual.example.com:443",
            "  Inherited/kit rules observed (not owned by this automation):",
            "    i kit-allow [kit]: allow override.example.com:443",
            "    i global [global]: allow global.example.com:443",
            "  Conflicts requiring review:",
            "    ! deny conflict.example.com:443 conflicts with editable local rule(s): "
            "local-allow (local)",
            "    ! deny legacy.example.com:443 conflicts with editable local rule(s): "
            "legacy-allow (legacy-origin)",
            "  Explicit denies that supersede inherited/kit allows:",
            "    > deny override.example.com:443 will supersede inherited rule(s): kit-allow (kit)",
        ]
    )
    body = presentation.format_policy_plan(plan)
    assert body == expected_body
    assert Plan.build("Network policy plan", body.splitlines(), plan.sandbox).digest == (
        "59192cf4b36eb79247d648ede47dbd4411a35c88a5004fc991c018eb75647021"
    )
