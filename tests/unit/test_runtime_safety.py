"""Tests for runner safety, OpenCode deployment and policy apply/verify."""

from __future__ import annotations

import json
import stat
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from sandboxspec.adapters.native_runner import Runner
from sandboxspec.adapters.sbx_guest import SbxGuestGateway
from sandboxspec.adapters.sbx_policy import SbxPolicyGateway
from sandboxspec.domain import network
from sandboxspec.domain.errors import CapabilityError, ConflictError, RuntimeFailure, SecurityBlock
from sandboxspec.domain.network import ComposedRules, NetworkRule, PolicyPlan
from sandboxspec.domain.operations import CommandOptions
from sandboxspec.services import project_commissioning
from sandboxspec.services.policy_reconciliation import PolicyReconciliationService
from tests.fake_runner import FakeRunner, native_rule, policy_payload, result
from tests.support import compose_opencode_config


def _fake_tool(directory: Path, name: str, body: str) -> Path:
    path = directory / name
    path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def test_runner_timeout_raises_runtime_failure(tmp_path: Path) -> None:
    _fake_tool(tmp_path, "sbx", "exec /bin/sleep 5\n")
    runner = Runner(path_env=str(tmp_path), env={"PATH": str(tmp_path)}, timeout=0.05)

    with pytest.raises(RuntimeFailure, match="command timed out"):
        runner.run(["sbx", "ls"])
    with pytest.raises(RuntimeFailure, match="command timed out"):
        runner.run(["sbx", "ls"], options=CommandOptions(timeout=0))


@pytest.mark.parametrize("name", ["SBX_CLOUD", "DOCKER_SANDBOXES_CLOUD", "DOCKER_CLOUD"])
@pytest.mark.parametrize("value", ["1", "yes", "TRUE"])
def test_runner_rejects_truthy_cloud_environment(name: str, value: str) -> None:
    with pytest.raises(SecurityBlock, match="cloud selection is forbidden"):
        Runner(env={name: value})


@pytest.mark.parametrize("value", ["", "0", "false", "no", "  "])
def test_runner_allows_falsey_cloud_environment(value: str) -> None:
    runner = Runner(path_env="", env={"SBX_CLOUD": value, "PATH": ""})
    assert runner.base_env["SBX_CLOUD"] == value


def test_runner_rejects_cloud_argv_and_runtime_environment_override(tmp_path: Path) -> None:
    _fake_tool(tmp_path, "sbx", "exit 0\n")
    runner = Runner(path_env=str(tmp_path), env={"PATH": str(tmp_path)})

    for argv in (
        ["sbx", "--cloud", "ls"],
        ["sbx", "ls", "--cloud"],
        ["sbx", "--cloud-region", "us", "ls"],
        ["sbx", "ls", "--cloudy"],
    ):
        with pytest.raises(SecurityBlock):
            runner.run(argv)

    with pytest.raises(SecurityBlock, match="cloud selection is forbidden"):
        runner.run(["sbx", "ls"], options=CommandOptions(env={"DOCKER_CLOUD": "true"}))


@pytest.mark.parametrize(
    ("filename", "content", "message"),
    [
        ("config.jsonc", '{"model": "local/llama"}', "JSONC is not enabled"),
        ("array.json", "[]", "must be a JSON object"),
        (
            "secret.json",
            '{"providers": {"local": {"settings": {"apiKey": "oc_sk_abcdefgh123"}}}}',
            "credential-shaped value",
        ),
    ],
)
def test_compose_config_rejects_unsupported_documents(
    tmp_path: Path,
    filename: str,
    content: str,
    message: str,
) -> None:
    root = tmp_path / "root"
    path = root / "config/opencode" / filename
    path.parent.mkdir(parents=True)
    path.write_text(content, encoding="utf-8")

    with pytest.raises(SecurityBlock, match=message):
        compose_opencode_config(root, [f"config/opencode/{filename}"], inference_mode="hosted")


def test_compose_config_merges_files_and_resolves_nested_settings_variables(tmp_path: Path) -> None:
    root = tmp_path / "root"
    directory = root / "config/opencode"
    directory.mkdir(parents=True)
    (directory / "base.json").write_text(
        json.dumps(
            {
                "model": "external/base",
                "providers": {
                    "p": {
                        "settings": {
                            "baseURL": "http://${HOST}:1/v1",
                            "headers": {"X-Test": "${TOKEN}"},
                            "list": ["${TOKEN}", "fixed"],
                        }
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    (directory / "override.json").write_text(
        json.dumps(
            {"model": "external/override", "providers": {"p": {"settings": {"extra": True}}}}
        ),
        encoding="utf-8",
    )

    composed = compose_opencode_config(
        root,
        ["config/opencode/base.json", "config/opencode/override.json"],
        inference_mode="hosted",
        variables={"HOST": "127.0.0.1", "TOKEN": "local-token"},
    )

    assert composed["model"] == "external/override"
    settings = composed["providers"]["p"]["settings"]
    assert settings["baseURL"] == "http://127.0.0.1:1/v1"
    assert settings["headers"] == {"X-Test": "local-token"}
    assert settings["list"] == ["local-token", "fixed"]
    assert settings["extra"] is True


def test_compose_config_local_only_requires_endpoint_model_and_base_url(tmp_path: Path) -> None:
    root = tmp_path / "root"
    directory = root / "config/opencode"
    directory.mkdir(parents=True)
    (directory / "no-model.json").write_text(
        json.dumps(
            {
                "model": "other/model",
                "providers": {"local": {"settings": {"baseURL": "http://127.0.0.1:11434/v1"}}},
            }
        ),
        encoding="utf-8",
    )
    (directory / "no-base.json").write_text(json.dumps({"model": "local/llama"}), encoding="utf-8")

    with pytest.raises(SecurityBlock, match=r"no project inference.local.endpoint"):
        compose_opencode_config(
            root, ["config/opencode/no-model.json"], inference_mode="local-only"
        )
    with pytest.raises(
        SecurityBlock, match="must select a model under the native 'local' provider"
    ):
        compose_opencode_config(
            root,
            ["config/opencode/no-model.json"],
            local_endpoint="http://127.0.0.1:11434/v1",
            inference_mode="local-only",
        )
    with pytest.raises(SecurityBlock, match="no native local provider baseURL"):
        compose_opencode_config(
            root,
            ["config/opencode/no-base.json"],
            local_endpoint="http://127.0.0.1:11434/v1",
            inference_mode="local-only",
        )


def test_compose_config_does_not_rescan_variable_resolved_secret(
    tmp_path: Path,
) -> None:
    root = tmp_path / "root"
    directory = root / "config/opencode"
    directory.mkdir(parents=True)
    (directory / "provider.json").write_text(
        json.dumps(
            {
                "providers": {
                    "local": {
                        "settings": {
                            "baseURL": "http://127.0.0.1:1/v1",
                            "apiKey": "${API_KEY}",
                        }
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    secret = "sk-abcdefghijklmnopqrstuvwx"  # noqa: S105  synthetic redaction fixture

    composed = compose_opencode_config(
        root,
        ["config/opencode/provider.json"],
        inference_mode="hosted",
        variables={"API_KEY": secret},
    )

    # compose_config scans raw text before ${NAME} substitution, so resolved
    # values are not rescanned.
    assert composed["providers"]["local"]["settings"]["apiKey"] == secret


def _composed_file(tmp_path: Path, content: dict[str, Any] | None = None) -> Path:
    path = tmp_path / "opencode.json"
    path.write_text(
        json.dumps(
            content
            or {
                "model": "local/llama",
                "providers": {"local": {"settings": {"baseURL": "http://127.0.0.1:11434/v1"}}},
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return path


def test_deploy_config_service_delegates_through_ports(tmp_path: Path) -> None:
    composed = _composed_file(tmp_path)
    evidence_path = tmp_path / "opencode-demo-api.json"
    calls: list[tuple[object, ...]] = []

    class FakeStore:
        def write_composed_config(self, path: object, config: object) -> None:
            calls.append(("write", path, config))

    class FakeGuest:
        def deploy_opencode_config(self, sandbox: str, path: object) -> None:
            calls.append(("deploy", sandbox, path))

    context = SimpleNamespace(
        project=SimpleNamespace(name="demo-api"),
        state=SimpleNamespace(path=lambda *parts: evidence_path),
        opencode_config={"model": "local/llama"},
    )
    ports = SimpleNamespace(opencode=FakeStore(), guest=FakeGuest())
    project_commissioning.deploy_config(context, ports)
    assert calls == [
        ("write", evidence_path, {"model": "local/llama"}),
        ("deploy", "demo-api", evidence_path),
    ]
    assert composed.is_file()


def test_deploy_config_merges_existing_guest_config_and_preserves_native_keys(
    tmp_path: Path,
) -> None:
    composed = _composed_file(tmp_path)
    state = {
        "guest": json.dumps({"model": "other/model", "mcp": {"mcp-gateway": {"type": "remote"}}}),
        "copied": None,
    }

    def handler(argv: list[str], _kwargs: dict[str, Any]):
        if argv[:2] == ["sbx", "cp"]:
            state["copied"] = argv[2]
            state["guest"] = Path(argv[2]).read_text(encoding="utf-8")
            return result(argv)
        if argv[:2] == ["sbx", "exec"]:
            command = argv[argv.index("--") + 1 :]
            if command[:1] == ["cat"]:
                return result(argv, stdout=state["guest"])
        return result(argv)

    deployed = SbxGuestGateway(FakeRunner(handler)).deploy_opencode_config("demo-api", composed)

    merged_path = composed.with_name("opencode-merged.json")
    assert state["copied"] == str(merged_path)
    assert merged_path.is_file()
    assert merged_path.stat().st_mode & 0o777 == 0o600
    merged = json.loads(merged_path.read_text(encoding="utf-8"))
    assert merged["model"] == "local/llama"
    assert merged["mcp"] == {"mcp-gateway": {"type": "remote"}}
    assert deployed.returncode == 0


@pytest.mark.parametrize(
    ("existing", "message"),
    [
        ("not json", "not valid JSON"),
        ("[]", "not a JSON object"),
        ('{"apiKey": "sk-abcdefghijklmnopqrstuvwx"}', "credential-shaped value"),
    ],
)
def test_deploy_config_rejects_invalid_or_secret_existing_guest_config(
    tmp_path: Path,
    existing: str,
    message: str,
) -> None:
    composed = _composed_file(tmp_path)

    def handler(argv: list[str], _kwargs: dict[str, Any]):
        if argv[:2] == ["sbx", "exec"]:
            command = argv[argv.index("--") + 1 :]
            if command[:1] == ["cat"]:
                return result(argv, stdout=existing)
        return result(argv)

    with pytest.raises(SecurityBlock, match=message):
        SbxGuestGateway(FakeRunner(handler)).deploy_opencode_config("demo-api", composed)


def test_deploy_config_reports_copy_and_readback_failures(tmp_path: Path) -> None:
    composed = _composed_file(tmp_path)

    def copy_failure(argv: list[str], _kwargs: dict[str, Any]):
        if argv[:2] == ["sbx", "cp"]:
            return result(argv, code=1, stderr="copy failed")
        if argv[:2] == ["sbx", "exec"]:
            command = argv[argv.index("--") + 1 :]
            if command[:1] == ["cat"]:
                return result(argv, code=1, stderr="missing")
        return result(argv)

    with pytest.raises(ConflictError, match="native file copy failed: copy failed"):
        SbxGuestGateway(FakeRunner(copy_failure)).deploy_opencode_config("demo-api", composed)

    def readback_failure(argv: list[str], _kwargs: dict[str, Any]):
        if argv[:2] == ["sbx", "exec"]:
            command = argv[argv.index("--") + 1 :]
            if command[:1] == ["cat"]:
                return result(argv, code=1, stderr="missing")
        return result(argv)

    with pytest.raises(ConflictError, match="could not read back deployed OpenCode config"):
        SbxGuestGateway(FakeRunner(readback_failure)).deploy_opencode_config("demo-api", composed)


def test_deploy_config_ignores_guest_chown_and_chmod_failures(
    tmp_path: Path,
) -> None:
    composed = _composed_file(tmp_path)
    state = {"copied": False}

    def handler(  # noqa: PLR0911  fake native CLI dispatcher
        argv: list[str], _kwargs: dict[str, Any]
    ):
        if argv[:2] == ["sbx", "cp"]:
            state["copied"] = True
            return result(argv)
        if argv[:2] == ["sbx", "exec"]:
            command = argv[argv.index("--") + 1 :]
            if command[:1] == ["cat"]:
                if not state["copied"]:
                    return result(argv, code=1, stderr="missing")
                return result(argv, stdout=composed.read_text(encoding="utf-8"))
            if command[:1] in (["chown"], ["chmod"]):
                return result(argv, code=1, stderr=f"{command[0]} failed")
        return result(argv)

    deployed = SbxGuestGateway(FakeRunner(handler)).deploy_opencode_config("demo-api", composed)

    # guest chown/chmod return codes are ignored, so deployment still reports
    # success.
    assert deployed.returncode == 0
    assert json.loads(deployed.stdout)["model"] == "local/llama"


class _PolicyNative:
    """Stateful in-memory fake for `sbx policy` apply flows."""

    def __init__(self, rules: list[dict[str, Any]] | None = None) -> None:
        self.rules = list(rules or [])
        self.suppress_add = False
        self.keep_revoke = False
        self._generated = 0
        self.runner = FakeRunner(self.handle)

    @staticmethod
    def _option(argv: list[str], option: str) -> str | None:
        if option not in argv:
            return None
        index = argv.index(option)
        return argv[index + 1] if index + 1 < len(argv) else None

    def handle(self, argv: list[str], _kwargs: dict[str, Any]):
        if argv[:3] == ["sbx", "policy", "ls"]:
            return result(argv, stdout=json.dumps(policy_payload(self.rules)))
        if argv[:4] in (
            ["sbx", "policy", "allow", "network"],
            ["sbx", "policy", "deny", "network"],
        ):
            if not self.suppress_add:
                self._generated += 1
                sandbox = self._option(argv, "--sandbox") or "demo-api"
                protocols = (
                    [self._option(argv, "--protocol") or "tcp"] if "--protocol" in argv else ["tcp"]
                )
                record = native_rule(
                    f"generated-{self._generated}",
                    argv[2],
                    argv[-1],
                    scope=f"sandbox:{sandbox}",
                    applies_to=f"sandbox:{sandbox}",
                    sandbox_id=sandbox,
                )
                record["protocols"] = protocols
                self.rules.append(record)
            return result(argv)
        if argv[:4] == ["sbx", "policy", "rm", "network"] and not self.keep_revoke:
            rule_id = self._option(argv, "--id")
            self.rules = [rule for rule in self.rules if rule["id"] != rule_id]
            return result(argv)
        return result(argv)


def test_apply_policy_revokes_before_adds_and_reports_observed_ids() -> None:
    rules = [
        native_rule("owned-old", "allow", "old.example.com:443"),
        native_rule("manual", "allow", "manual.example.com:443", editable=False),
    ]
    native = _PolicyNative(rules)
    plan = network.plan_policy(
        sandbox="demo-api",
        desired=ComposedRules(allows=[NetworkRule("pypi.org:443", "allow")]),
        native_rules=SbxPolicyGateway(native.runner).list_rules(),
        owned_rule_ids=["owned-old"],
    )

    applied = PolicyReconciliationService(SbxPolicyGateway(native.runner)).apply_policy(plan)

    revoke_index = next(
        index
        for index, call in enumerate(native.runner.calls)
        if call[:4] == ["sbx", "policy", "rm", "network"]
    )
    add_index = next(
        index
        for index, call in enumerate(native.runner.calls)
        if call[:4] == ["sbx", "policy", "allow", "network"]
    )
    assert revoke_index < add_index
    assert applied.revoked_rule_ids == ["owned-old"]
    assert applied.added_rule_ids == ["generated-1"]
    assert {rule.id for rule in applied.native_rules} == {"manual", "generated-1"}


def test_apply_policy_rejects_unobservable_add_and_surviving_revoke() -> None:
    native = _PolicyNative()
    native.suppress_add = True
    plan = network.plan_policy(
        sandbox="demo-api",
        desired=ComposedRules(allows=[NetworkRule("pypi.org:443", "allow")]),
        native_rules=[],
        owned_rule_ids=[],
    )
    with pytest.raises(ConflictError, match="not observable by ID"):
        PolicyReconciliationService(SbxPolicyGateway(native.runner)).apply_policy(plan)

    sticking = _PolicyNative([native_rule("owned-old", "allow", "old.example.com:443")])
    sticking.keep_revoke = True
    revoke_plan = network.plan_policy(
        sandbox="demo-api",
        desired=ComposedRules(),
        native_rules=SbxPolicyGateway(sticking.runner).list_rules(),
        owned_rule_ids=["owned-old"],
    )
    with pytest.raises(ConflictError, match="still present after revoke"):
        PolicyReconciliationService(SbxPolicyGateway(sticking.runner)).apply_policy(revoke_plan)


def test_apply_policy_rejects_conflicts_without_native_calls() -> None:
    runner = FakeRunner()
    plan = PolicyPlan(sandbox="demo-api", conflicts=["desired allow conflicts with local rule"])
    with pytest.raises(ConflictError, match="conflicts must be resolved"):
        PolicyReconciliationService(SbxPolicyGateway(runner)).apply_policy(plan)
    assert runner.calls == []


def test_apply_policy_does_not_reject_stale_reviewed_plan() -> None:
    native = _PolicyNative()
    desired = ComposedRules(allows=[NetworkRule("pypi.org:443", "allow")])
    plan = network.plan_policy(
        sandbox="demo-api", desired=desired, native_rules=[], owned_rule_ids=[]
    )
    assert [operation.action for operation in plan.operations] == ["add"]
    native.rules.append(native_rule("external", "allow", "pypi.org:443"))

    applied = PolicyReconciliationService(SbxPolicyGateway(native.runner)).apply_policy(plan)

    # apply_policy does not reject a stale reviewed plan; external drift is not
    # checked.
    assert any(call[:4] == ["sbx", "policy", "allow", "network"] for call in native.runner.calls)
    assert applied.added_rule_ids == ["generated-1"]
    assert {rule.id for rule in applied.native_rules} == {"external", "generated-1"}


def test_verify_policy_matches_expected_decisions_and_probe_targets() -> None:
    calls: list[list[str]] = []

    def handler(argv: list[str], _kwargs: dict[str, Any]):
        calls.append(argv)
        target = argv[-1]
        protocol = argv[argv.index("--protocol") + 1] if "--protocol" in argv else "tcp"
        allowed = target in {"probe.example.com:443", "pypi.org:443"} and protocol == "tcp"
        payload = {
            "allowed": allowed,
            "target": target,
            "context": "sandbox:demo-api",
            "rule": "test-rule",
            "reason": "" if allowed else "Denied by test rule",
        }
        return result(argv, code=0 if allowed else 1, stdout=json.dumps(payload))

    desired = ComposedRules(
        allows=[NetworkRule("*.example.com:443", "allow"), NetworkRule("pypi.org:443", "allow")],
        denies=[NetworkRule("dns.example:53", "deny", protocol="udp")],
    )

    violations = PolicyReconciliationService(SbxPolicyGateway(FakeRunner(handler))).verify_policy(
        "demo-api", desired
    )

    assert violations == []
    assert [call[-1] for call in calls] == [
        "dns.example:53",
        "probe.example.com:443",
        "pypi.org:443",
    ]
    assert calls[0][calls[0].index("--protocol") + 1] == "udp"
    assert "--protocol" not in calls[1]


def test_verify_policy_reports_mismatch_reason() -> None:
    def handler(argv: list[str], _kwargs: dict[str, Any]):
        payload = {
            "allowed": False,
            "target": argv[-1],
            "context": "sandbox:demo-api",
            "rule": "default-deny",
            "reason": "Denied",
        }
        return result(argv, code=1, stdout=json.dumps(payload))

    desired = ComposedRules(allows=[NetworkRule("pypi.org:443", "allow")])
    violations = PolicyReconciliationService(SbxPolicyGateway(FakeRunner(handler))).verify_policy(
        "demo-api", desired
    )

    assert len(violations) == 1
    violation = violations[0]
    assert violation.rule.destination == "pypi.org:443"
    assert violation.actual.decision == "deny"
    assert violation.reason == "expected allow, native decision is deny (rule: default-deny)"


@pytest.mark.parametrize(
    ("stdout", "message"),
    [
        ("", "policy check failed for pypi.org:443: denied"),
        ("not json", "could not parse policy check for pypi.org:443"),
        ('{"target": "pypi.org:443"}', "unexpected policy check response for pypi.org:443"),
    ],
)
def test_check_network_error_paths(stdout: str, message: str) -> None:
    def handler(argv: list[str], _kwargs: dict[str, Any]):
        return result(argv, code=1, stdout=stdout, stderr="denied")

    with pytest.raises(CapabilityError, match=message):
        SbxPolicyGateway(FakeRunner(handler)).check("demo-api", "pypi.org:443")
