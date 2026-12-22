"""Focused tests for typed verification reports and the verification service."""

from __future__ import annotations

import ast
import json
import logging
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from sandboxspec import bootstrap
from sandboxspec.adapters.config_files import ConfigFileHasher
from sandboxspec.adapters.sbx_environment import SbxEnvironmentGateway
from sandboxspec.adapters.sbx_guest import SbxGuestGateway
from sandboxspec.adapters.sbx_policy import SbxPolicyGateway
from sandboxspec.adapters.sbx_secrets import SbxSecretGateway
from sandboxspec.adapters.sbx_settings import SbxSettingsGateway, _parse_metadata
from sandboxspec.adapters.state_store import StateStore
from sandboxspec.domain import verification as verification_domain
from sandboxspec.domain.environment import SandboxInfo
from sandboxspec.domain.errors import CapabilityError
from sandboxspec.domain.guardrails import GuardrailFinding
from sandboxspec.domain.network import (
    ComposedRules,
    NativeRule,
    NetworkRule,
    PolicyCheck,
    PolicyPlan,
    PolicyViolation,
    RuleDecision,
    _probe_target,
)
from sandboxspec.domain.project import Receipt, receipt_config_hashes
from sandboxspec.domain.security import SecurityIssue
from sandboxspec.domain.templates import GuestCommandResult
from sandboxspec.domain.verification import (
    Check,
    CheckStatus,
    VerifyReport,
    composition_security_checks,
    configuration_drift_check,
    effective_policy_check,
    guest_config_check,
    opencode_intent_check,
    policy_ownership_check,
    policy_plan_checks,
    provenance_check,
    secret_scope_warnings,
    workspace_receipt_check,
)
from sandboxspec.entrypoints import presentation
from sandboxspec.entrypoints.commands import verify as verify_command
from sandboxspec.services import verify_project as verify_service
from sandboxspec.services.project_context import ProjectContext, recreation_reasons
from sandboxspec.services.verify_project import VerificationPorts, VerifyProjectService
from tests.fake_runner import (
    FakeRunner,
    inspect_payload,
    result,
    sandbox_list,
    settings_payload,
)
from tests.support import load_project_context, write_receipt

_ROOT = Path(__file__).resolve().parents[2] / "src" / "sandboxspec"
_FIXED_TIMESTAMP = "2031-02-03T04:05:06Z"
_SAMPLE = "sk-abcdefghijklmnopqrstuvwxyz"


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


def _context(
    repo_root: Path,
    state: StateStore,
    runner: FakeRunner,
    *,
    project_root: Path | None = None,
) -> ProjectContext:
    return load_project_context(
        "demo-api",
        root=repo_root,
        state=state,
        runner=runner,
        project_root=project_root,
    )


def _commissioned_context(
    repo_root: Path,
    tmp_path: Path,
) -> tuple[StateStore, ProjectContext]:
    state = StateStore(tmp_path / "state")
    neutral = FakeRunner(lambda argv, _kwargs: result(argv))
    context = _context(repo_root, state, neutral)
    write_receipt(
        context,
        sandbox_id="sandbox-id-123",
        policy_result=None,
        bootstrap=None,
        status="commissioned",
    )
    return state, _context(repo_root, state, neutral)


def _sandbox_info(**overrides: Any) -> SandboxInfo:
    values: dict[str, Any] = {
        "name": "demo-api",
        "id": "sandbox-id-123",
        "agent": "opencode",
        "state": "running",
        "detached": True,
        "cpus": 4,
        "memory": "8g",
        "ports": (),
        "workspace": None,
        "host_mounts": (),
        "runtime_mounts": (),
        "effective_working_dir": "/home/agent/workspace",
        "secrets": (),
        "mcp_servers": (),
        "network_scope": "sandbox",
        "raw": {},
    }
    values.update(overrides)
    return SandboxInfo(**values)


def _allowed_map(composed: ComposedRules) -> dict[str, bool]:
    return {
        _probe_target(rule.destination): rule.decision == RuleDecision.ALLOW
        for rule in composed.all_rules()
    }


class _FullPassHandler:
    def __init__(self, composed: ComposedRules, opencode_config: dict[str, object]) -> None:
        self.expected = _allowed_map(composed)
        self.opencode_config = opencode_config

    def __call__(self, argv: list[str], kwargs: dict[str, Any]):
        routes = (
            self._environment,
            self._settings,
            self._policy,
            self._secret,
            self._guest,
        )
        for route in routes:
            routed = route(argv, kwargs)
            if routed is not None:
                return routed
        return None

    def _environment(self, argv: list[str], _kwargs: dict[str, Any]):
        if argv[:2] == ["sbx", "ls"]:
            return result(argv, stdout=json.dumps(sandbox_list("demo-api")))
        if argv[:2] == ["sbx", "inspect"]:
            return result(argv, stdout=json.dumps(inspect_payload("demo-api")))
        return None

    def _settings(self, argv: list[str], _kwargs: dict[str, Any]):
        if argv[:2] == ["sbx", "settings"]:
            return result(argv, stdout=json.dumps(settings_payload()))
        return None

    def _policy(self, argv: list[str], _kwargs: dict[str, Any]):
        if argv[:3] == ["sbx", "policy", "ls"]:
            return result(argv, stdout=json.dumps({"rules": []}))
        if argv[:4] != ["sbx", "policy", "check", "network"]:
            return None
        target = argv[-1]
        allowed = self.expected.get(target, False)
        payload = {
            "allowed": allowed,
            "target": target,
            "context": "sandbox:demo-api",
            "rule": "test",
            "reason": "",
        }
        return result(argv, stdout=json.dumps(payload))

    def _secret(self, argv: list[str], _kwargs: dict[str, Any]):
        if argv[:3] == ["sbx", "secret", "ls"]:
            return result(argv, stdout=json.dumps({"custom_secrets": []}))
        return None

    def _guest(self, argv: list[str], _kwargs: dict[str, Any]):
        if argv[:2] != ["sbx", "exec"]:
            return None
        command = argv[argv.index("--") + 1 :] if "--" in argv else []
        if command == ["cat", "/home/agent/.config/opencode/opencode.json"]:
            return result(argv, stdout=json.dumps(self.opencode_config, sort_keys=True))
        return result(argv, code=1, stderr="not running")


def _pass_runner(repo_root: Path, tmp_path: Path) -> ProjectContext:
    state, base = _commissioned_context(repo_root, tmp_path)
    handler = _FullPassHandler(base.composed, base.opencode_config)
    return _context(repo_root, state, FakeRunner(handler))


class _FakeEnvironment:
    def __init__(
        self,
        events: list[str],
        *,
        exists: bool = True,
        info: SandboxInfo | None = None,
        find_error: Exception | None = None,
        inspect_error: Exception | None = None,
    ) -> None:
        self.events = events
        self.exists = exists
        self.info = info or _sandbox_info()
        self.find_error = find_error
        self.inspect_error = inspect_error

    def find_sandbox(self, name: str) -> dict[str, object] | None:
        self.events.append("environment.find")
        if self.find_error is not None:
            raise self.find_error
        return {"name": name} if self.exists else None

    def inspect_sandbox(self, name: str) -> SandboxInfo:
        self.events.append("environment.inspect")
        if self.inspect_error is not None:
            raise self.inspect_error
        return self.info


class _FakeSettings:
    def __init__(
        self,
        events: list[str],
        *,
        error: Exception | None = None,
    ) -> None:
        self.events = events
        self.error = error

    def load_metadata(self, extra_keys: tuple[str, ...] = ()) -> dict[str, Any]:
        self.events.append("settings.load_metadata")
        if self.error is not None:
            raise self.error
        return _parse_metadata(settings_payload())


class _FakePolicy:
    def __init__(
        self,
        events: list[str],
        allowed: dict[str, bool] | None = None,
        *,
        list_error: Exception | None = None,
        check_error: Exception | None = None,
    ) -> None:
        self.events = events
        self.allowed = allowed or {}
        self.list_error = list_error
        self.check_error = check_error

    def list_rules(self) -> list[NativeRule]:
        self.events.append("policy.list_rules")
        if self.list_error is not None:
            raise self.list_error
        return []

    def check(self, sandbox: str, target: str, *, protocol: str = "tcp") -> PolicyCheck:
        self.events.append(f"policy.check:{target}:{protocol}")
        if self.check_error is not None:
            raise self.check_error
        allowed = self.allowed.get(target, False)
        return PolicyCheck(
            target=target,
            decision=RuleDecision.ALLOW if allowed else RuleDecision.DENY,
            allowed=allowed,
            rule="test",
            context=f"sandbox:{sandbox}",
            reason="",
        )


class _FakeGuest:
    def __init__(
        self,
        events: list[str],
        *,
        returncode: int = 0,
        stdout: str = "{}",
        error: Exception | None = None,
    ) -> None:
        self.events = events
        self.returncode = returncode
        self.stdout = stdout
        self.error = error

    def read_opencode_config(self, sandbox: str) -> GuestCommandResult:
        self.events.append("guest.read_opencode_config")
        if self.error is not None:
            raise self.error
        return GuestCommandResult(
            argv=("sbx", "exec", sandbox, "--", "cat"),
            returncode=self.returncode,
            stdout=self.stdout,
            stderr="",
        )


class _FakeSecrets:
    def __init__(
        self,
        events: list[str],
        *,
        returncode: int = 0,
        stdout: str = '{"custom_secrets": []}',
        error: Exception | None = None,
    ) -> None:
        self.events = events
        self.returncode = returncode
        self.stdout = stdout
        self.error = error

    def read_secret_metadata(self):
        self.events.append("secrets.read_secret_metadata")
        if self.error is not None:
            raise self.error
        return result(
            ["sbx", "secret", "ls", "--json"],
            code=self.returncode,
            stdout=self.stdout,
        )


class _RecordingHasher:
    def __init__(self, events: list[str]) -> None:
        self.events = events
        self.inner = ConfigFileHasher()

    def file_sha256(self, path: str | Path) -> str:
        self.events.append("hasher.file")
        return self.inner.file_sha256(path)

    def file_sha256_str(self, text: str) -> str:
        self.events.append("hasher.text")
        return self.inner.file_sha256_str(text)


class _RecordingState:
    def __init__(self, events: list[str]) -> None:
        self.events = events
        self.writes: list[tuple[str, object]] = []

    def now(self) -> str:
        self.events.append("state.now")
        return _FIXED_TIMESTAMP

    def write_evidence(self, name: str, value: object) -> Path:
        self.events.append("state.write_evidence")
        self.writes.append((name, value))
        return Path("/evidence") / name


class _CommandState:
    def __init__(self) -> None:
        self.writes: list[tuple[str, object]] = []

    def now(self) -> str:
        return _FIXED_TIMESTAMP

    def write_evidence(self, name: str, payload: object) -> Path:
        self.writes.append((name, payload))
        return Path("/state/evidence") / name


def _ports(events: list[str], context: ProjectContext, **overrides: object) -> VerificationPorts:
    return VerificationPorts(
        environment=overrides.get("environment") or _FakeEnvironment(events),
        settings=overrides.get("settings") or _FakeSettings(events),
        policy=overrides.get("policy") or _FakePolicy(events, _allowed_map(context.composed)),
        guest=overrides.get("guest")
        or _FakeGuest(events, stdout=json.dumps(context.opencode_config)),
        secrets=overrides.get("secrets") or _FakeSecrets(events),
        hasher=_RecordingHasher(events),
        state=overrides.get("state") or _RecordingState(events),
    )


def test_domain_verification_is_pure_typed_and_serializes_compatibly() -> None:
    imports = _imports(_ROOT / "domain" / "verification.py")
    sandbox_imports = {name for name in imports if name.startswith("sandboxspec.")}
    assert sandbox_imports
    assert all(name.startswith("sandboxspec.domain") for name in sandbox_imports)
    assert not imports & {
        "json",
        "logging",
        "os",
        "pathlib",
        "subprocess",
        "yaml",
        "sandboxspec.adapters",
        "sandboxspec.services",
        "sandboxspec.entrypoints",
    }
    external = imports - sandbox_imports
    assert all(
        name == "__future__" or name.split(".", 1)[0] in sys.stdlib_module_names
        for name in external
    )

    assert [status.value for status in CheckStatus] == ["PASS", "FAIL", "SKIP"]
    check = Check("sandbox identity", "PASS", "detail")
    assert check.status is CheckStatus.PASS
    assert check.status == "PASS"
    assert check.to_dict() == {"name": "sandbox identity", "status": "PASS", "detail": "detail"}
    assert json.loads(json.dumps(check.__dict__)) == check.to_dict()
    check.name = "renamed check"
    check.status = CheckStatus.SKIP
    check.detail = "updated detail"
    assert check.to_dict() == {
        "name": "renamed check",
        "status": "SKIP",
        "detail": "updated detail",
    }
    assert json.loads(json.dumps(check.__dict__)) == check.to_dict()

    report = VerifyReport(project="demo-api")
    report.add("one", CheckStatus.PASS, "ok")
    report.add("two", "FAIL", "bad")
    assert report.failed is True
    assert report.checks[0] == Check("one", CheckStatus.PASS, "ok")
    assert report.evidence_name("2031-02-03T04:05:06Z") == "verify-demo-api-2031-02-03T040506Z.json"
    assert report.to_evidence("2031-02-03T04:05:06Z") == {
        "project": "demo-api",
        "at": "2031-02-03T04:05:06Z",
        "checks": [
            {"name": "one", "status": "PASS", "detail": "ok"},
            {"name": "two", "status": "FAIL", "detail": "bad"},
        ],
        "warnings": [],
    }


def test_domain_drift_opencode_ownership_and_security_rules() -> None:
    current = {
        "project": "p",
        "environment": {"a": "1"},
        "template": "t",
        "network": "n",
        "opencode": "o",
    }
    assert configuration_drift_check(dict(current), current).to_dict() == {
        "name": "configuration drift",
        "status": "PASS",
        "detail": "project, environment, template and network hashes match the receipt",
    }
    legacy = {key: value for key, value in current.items() if key not in {"template", "network"}}
    assert configuration_drift_check(legacy, current).status is CheckStatus.PASS
    assert (
        configuration_drift_check({**current, "project": "other"}, current).detail
        == "project composition file hash changed"
    )
    assert (
        configuration_drift_check({**current, "environment": {}}, current).detail
        == "native environment layer hash changed"
    )
    assert (
        configuration_drift_check({**current, "template": "old"}, current).detail
        == "resolved guest template chain changed"
    )
    assert (
        configuration_drift_check({**current, "network": "old"}, current).detail
        == "resolved network profile composition changed"
    )
    assert opencode_intent_check(current, current).status is CheckStatus.PASS
    failed_intent = opencode_intent_check({**current, "opencode": "old"}, current)
    assert failed_intent.to_dict() == {
        "name": "OpenCode intent",
        "status": "FAIL",
        "detail": "desired OpenCode config hash changed since commission",
    }

    assert policy_ownership_check(["r1"], ["r1"]).to_dict() == {
        "name": "policy ownership",
        "status": "PASS",
        "detail": "all effective managed rules are recorded",
    }
    assert policy_ownership_check(["r1", "r2"], ["r1"]).to_dict() == {
        "name": "policy ownership",
        "status": "FAIL",
        "detail": "1 effective managed rule(s) are absent from the receipt",
    }

    assert composition_security_checks([], "local-only") == [
        Check(
            "composition security",
            CheckStatus.PASS,
            "local-only and scope assertions satisfied",
        )
    ]
    assert composition_security_checks([], "hosted") == [
        Check("composition security", CheckStatus.PASS, "composition assertions satisfied")
    ]
    issues = [SecurityIssue("S01", "bad one"), SecurityIssue("S06", "bad two")]
    assert composition_security_checks(issues, "local-only") == [
        Check("composition security", CheckStatus.FAIL, "[S01] bad one"),
        Check("composition security", CheckStatus.FAIL, "[S06] bad two"),
    ]


def test_domain_policy_provenance_workspace_and_guest_config_rules() -> None:
    inherited = NativeRule(
        id="r1",
        name="",
        policy_id="",
        scope="sandbox:demo-api",
        applies_to="sandbox:demo-api",
        decision="allow",
        resources=("pypi.org:443", "files.pythonhosted.org:443"),
        resource_type="network",
        origin="kit",
        layer="local",
        status="active",
        editable=False,
        sandbox_id=None,
        protocol="tcp",
    )
    assert policy_plan_checks(PolicyPlan(sandbox="demo-api")) == [
        Check("network policy", CheckStatus.PASS, "no conflicts or managed-rule drift"),
        Check("inherited/kit policy rules", CheckStatus.PASS, "none observed"),
    ]
    conflicted = PolicyPlan(
        sandbox="demo-api",
        conflicts=["conflict one"],
        unmanaged=[inherited],
        inherited=[inherited],
    )
    checks = policy_plan_checks(conflicted)
    assert checks[0] == Check("network policy", CheckStatus.FAIL, "conflict one")
    assert checks[1] == Check(
        "inherited/kit policy rules",
        CheckStatus.PASS,
        "1 observed (not owned): r1 [kit]: allow pypi.org:443, files.pythonhosted.org:443",
    )
    unmanaged = PolicyPlan(sandbox="demo-api", unmanaged=[inherited])
    assert policy_plan_checks(unmanaged)[0] == Check(
        "network policy",
        CheckStatus.FAIL,
        "1 unmanaged sandbox-scoped rule(s) require review",
    )

    violation = PolicyViolation(
        rule=NetworkRule("pypi.org:443", RuleDecision.ALLOW),
        actual=PolicyCheck(
            target="pypi.org:443",
            decision=RuleDecision.DENY,
            allowed=False,
            rule="test",
            context="ctx",
        ),
        reason="expected allow, native decision is deny (rule: test)",
    )
    assert effective_policy_check([]) == Check(
        "effective policy decisions",
        CheckStatus.PASS,
        "all desired allow/deny decisions match",
    )
    assert effective_policy_check([violation]) == Check(
        "effective policy decisions",
        CheckStatus.FAIL,
        "expected allow, native decision is deny (rule: test)",
    )

    current_source = {"layout": "legacy", "project_root": "/catalog"}
    assert provenance_check(None, current_source) == Check(
        "project provenance",
        CheckStatus.SKIP,
        "receipt predates project provenance tracking",
    )
    assert provenance_check(current_source, current_source) == Check(
        "project provenance",
        CheckStatus.PASS,
        "legacy configuration at /catalog",
    )
    other_source = {"layout": "workspace", "project_root": "/other"}
    assert provenance_check(other_source, current_source) == Check(
        "project provenance",
        CheckStatus.FAIL,
        "receipt source {'layout': 'workspace', 'project_root': '/other'} differs from current "
        "{'layout': 'legacy', 'project_root': '/catalog'}",
    )

    current_workspace = {"mount": "none", "directory": "/home/agent/workspace/demo-api"}
    assert workspace_receipt_check(None, current_workspace) == Check(
        "workspace contract",
        CheckStatus.SKIP,
        "receipt predates workspace contract tracking",
    )
    assert workspace_receipt_check(None, {"mount": "host", "directory": "/host/project"}) == Check(
        "workspace contract",
        CheckStatus.FAIL,
        "receipt has no host workspace contract; review and reconcile",
    )
    assert workspace_receipt_check(current_workspace, current_workspace) == Check(
        "workspace contract",
        CheckStatus.PASS,
        "none workspace at /home/agent/workspace/demo-api",
    )
    assert workspace_receipt_check(
        {"mount": "host", "directory": "/host/old"}, current_workspace
    ) == Check(
        "workspace contract",
        CheckStatus.FAIL,
        "receipt workspace {'mount': 'host', 'directory': '/host/old'} differs from current "
        "{'mount': 'none', 'directory': '/home/agent/workspace/demo-api'}",
    )

    desired = {"a": 1, "b": {"c": 2}}
    assert guest_config_check(desired, {"a": 1, "b": {"c": 2}, "extra": True}) == Check(
        "guest OpenCode config",
        CheckStatus.PASS,
        "managed keys match; preserved native keys: extra",
    )
    assert guest_config_check(desired, {"a": 2}) == Check(
        "guest OpenCode config",
        CheckStatus.FAIL,
        "managed configuration drift: $.a: expected 1, observed 2; $.b: missing",
    )


def test_domain_secret_scope_warning_rules_preserve_exact_text() -> None:
    warning = (
        "a global opencode.ai custom secret still exists; local-only access relies on "
        "sandbox-scoped deny rules and should be rescoped with impact review"
    )
    payload = {
        "custom_secrets": [
            {"scope": "global", "targets": ["opencode.ai"]},
            {"scope": "sandbox", "targets": ["opencode.ai"]},
            {"scope": "global", "targets": ["github.com"]},
            "ignored",
            {"scope": "global", "targets": "https://opencode.ai"},
        ]
    }
    assert secret_scope_warnings(payload) == [warning, warning]
    assert secret_scope_warnings(["not", "a", "mapping"]) == []
    assert secret_scope_warnings("not a mapping") == []


def test_service_port_usage_order_and_evidence_payload(repo_root: Path, tmp_path: Path) -> None:
    _state, context = _commissioned_context(repo_root, tmp_path)
    events: list[str] = []
    recording_state = _RecordingState(events)
    ports = _ports(events, context, state=recording_state)
    service = VerifyProjectService(ports)

    report = service.verify(context)
    assert report.failed is False
    check_events = {event for event in events if event.startswith("policy.check:")}
    assert check_events == {
        f"policy.check:{target}:tcp" for target in _allowed_map(context.composed)
    }
    core_events = [
        event.split(":", 1)[0] if event.startswith("policy.check:") else event for event in events
    ]
    assert core_events[:4] == [
        "environment.find",
        "environment.inspect",
        "settings.load_metadata",
        "policy.list_rules",
    ]
    assert core_events[-6:] == [
        "hasher.file",
        "hasher.text",
        "hasher.text",
        "hasher.text",
        "guest.read_opencode_config",
        "secrets.read_secret_metadata",
    ]
    assert "state.now" not in events

    path = service.record_evidence(report)
    assert path == Path("/evidence/verify-demo-api-2031-02-03T040506Z.json")
    assert recording_state.writes == [
        (
            "verify-demo-api-2031-02-03T040506Z.json",
            {
                "project": "demo-api",
                "at": _FIXED_TIMESTAMP,
                "checks": [check.to_dict() for check in report.checks],
                "warnings": [],
            },
        )
    ]
    assert json.loads(json.dumps(recording_state.writes[0][1])) == recording_state.writes[0][1]


def test_service_missing_sandbox_returns_early_with_only_identity_check(
    repo_root: Path,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _state, context = _commissioned_context(repo_root, tmp_path)
    events: list[str] = []
    environment = _FakeEnvironment(events, exists=False)
    ports = _ports(events, context, environment=environment)
    with caplog.at_level(logging.INFO, logger="sandboxspec.services.verify_project"):
        report = VerifyProjectService(ports).verify(context)
    assert report.checks == [Check("sandbox identity", CheckStatus.FAIL, "sandbox does not exist")]
    assert report.warnings == []
    assert events == ["environment.find"]
    assert any(
        record.getMessage() == "verification completed: project=demo-api failed=true"
        for record in caplog.records
    )


def test_service_unwrapped_errors_propagate(repo_root: Path, tmp_path: Path) -> None:
    _state, context = _commissioned_context(repo_root, tmp_path)
    events: list[str] = []
    environment = _FakeEnvironment(events, find_error=RuntimeError("find exploded"))
    with pytest.raises(RuntimeError, match="find exploded"):
        VerifyProjectService(_ports(events, context, environment=environment)).verify(context)

    check_error = _FakePolicy(
        events,
        _allowed_map(context.composed),
        check_error=RuntimeError("check exploded"),
    )
    with pytest.raises(RuntimeError, match="check exploded"):
        VerifyProjectService(_ports(events, context, policy=check_error)).verify(context)


def test_service_maps_workspace_and_settings_failures_to_redacted_checks(
    repo_root: Path,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _state, context = _commissioned_context(repo_root, tmp_path)
    events: list[str] = []
    environment = _FakeEnvironment(events, info=_sandbox_info(name=_SAMPLE))
    with caplog.at_level(logging.WARNING, logger="sandboxspec.services.verify_project"):
        report = VerifyProjectService(_ports(events, context, environment=environment)).verify(
            context
        )
    checks = {check.name: check for check in report.checks}
    assert checks["sandbox identity"].status is CheckStatus.PASS
    assert checks["workspace contract and loopback"].status is CheckStatus.FAIL
    assert _SAMPLE not in checks["workspace contract and loopback"].detail
    assert "<redacted>" in checks["workspace contract and loopback"].detail
    assert any(
        "workspace contract check failed: project=demo-api error=" in record.getMessage()
        for record in caplog.records
    )

    caplog.clear()
    events.clear()
    settings = _FakeSettings(events, error=CapabilityError(f"settings failed {_SAMPLE}"))
    with caplog.at_level(logging.WARNING, logger="sandboxspec.services.verify_project"):
        report = VerifyProjectService(_ports(events, context, settings=settings)).verify(context)
    checks = {check.name: check for check in report.checks}
    assert checks["host baseline"] == Check(
        "host baseline", CheckStatus.FAIL, "settings failed <redacted>"
    )
    assert any(
        record.getMessage()
        == "host baseline check failed: project=demo-api error=settings failed <redacted>"
        for record in caplog.records
    )


def test_service_maps_policy_failures_and_preserves_partial_checks(
    repo_root: Path,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _state, context = _commissioned_context(repo_root, tmp_path)
    events: list[str] = []
    policy = _FakePolicy(
        events,
        _allowed_map(context.composed),
        list_error=CapabilityError(f"policy failed {_SAMPLE}"),
    )
    with caplog.at_level(logging.WARNING, logger="sandboxspec.services.verify_project"):
        report = VerifyProjectService(_ports(events, context, policy=policy)).verify(context)
    assert [check for check in report.checks if check.name == "network policy"] == [
        Check("network policy", CheckStatus.FAIL, "policy failed <redacted>")
    ]
    assert any(
        record.getMessage()
        == "network policy check failed: project=demo-api error=policy failed <redacted>"
        for record in caplog.records
    )

    events.clear()
    late_policy = _FakePolicy(
        events,
        _allowed_map(context.composed),
        check_error=CapabilityError(f"policy failed {_SAMPLE}"),
    )
    report = VerifyProjectService(_ports(events, context, policy=late_policy)).verify(context)
    assert [check.name for check in report.checks[:4]] == [
        "sandbox identity",
        "workspace contract and loopback",
        "host baseline",
        "network policy",
    ]
    assert [check.name for check in report.checks[4:7]] == [
        "inherited/kit policy rules",
        "network policy",
        "project provenance",
    ]
    assert report.checks[5] == Check("network policy", CheckStatus.FAIL, "policy failed <redacted>")


def test_service_guest_config_skip_paths_and_receipt_missing_check(
    repo_root: Path, tmp_path: Path
) -> None:
    _state, context = _commissioned_context(repo_root, tmp_path)
    events: list[str] = []
    guest = _FakeGuest(events, returncode=1, stdout="ignored")
    report = VerifyProjectService(_ports(events, context, guest=guest)).verify(context)
    checks = {check.name: check for check in report.checks}
    assert checks["guest OpenCode config"] == Check(
        "guest OpenCode config",
        CheckStatus.SKIP,
        "guest config unreadable or sandbox stopped",
    )

    events.clear()
    invalid = _FakeGuest(events, stdout="{not-json")
    report = VerifyProjectService(_ports(events, context, guest=invalid)).verify(context)
    checks = {check.name: check for check in report.checks}
    assert checks["guest OpenCode config"] == Check(
        "guest OpenCode config", CheckStatus.SKIP, "guest config is not valid JSON"
    )

    events.clear()
    array = _FakeGuest(events, stdout="[]")
    report = VerifyProjectService(_ports(events, context, guest=array)).verify(context)
    checks = {check.name: check for check in report.checks}
    assert checks["guest OpenCode config"] == Check(
        "guest OpenCode config", CheckStatus.SKIP, "guest config is not a JSON object"
    )

    state_for_missing = StateStore(tmp_path / "other-state")
    missing = _context(
        repo_root,
        state_for_missing,
        FakeRunner(lambda argv, _kwargs: result(argv)),
    )
    events.clear()
    report = VerifyProjectService(_ports(events, missing)).verify(missing)
    assert [check.name for check in report.checks[:4]] == [
        "sandbox identity",
        "workspace contract and loopback",
        "host baseline",
        "network policy",
    ]
    assert (
        Check(
            "ownership receipt",
            CheckStatus.FAIL,
            "no receipt; identity cannot be established",
        )
        in report.checks
    )
    assert not any(
        check.name in {"project provenance", "configuration drift", "OpenCode intent"}
        for check in report.checks
    )


def test_service_secret_warning_paths_log_and_preserve_text(
    repo_root: Path,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _state, context = _commissioned_context(repo_root, tmp_path)
    events: list[str] = []
    secrets_failed = _FakeSecrets(events, returncode=1)
    with caplog.at_level(logging.WARNING, logger="sandboxspec.services.verify_project"):
        report = VerifyProjectService(_ports(events, context, secrets=secrets_failed)).verify(
            context
        )
    assert report.warnings == ["could not inspect native secret scopes"]
    assert any(
        record.getMessage() == "could not inspect native secret scopes: project=demo-api"
        for record in caplog.records
    )

    caplog.clear()
    events.clear()
    invalid_json = _FakeSecrets(events, stdout="{bad")
    with caplog.at_level(logging.WARNING, logger="sandboxspec.services.verify_project"):
        report = VerifyProjectService(_ports(events, context, secrets=invalid_json)).verify(context)
    assert report.warnings == ["could not parse native secret metadata"]
    assert any(
        record.getMessage() == "could not parse native secret metadata: project=demo-api"
        for record in caplog.records
    )

    events.clear()
    payload = {"custom_secrets": [{"scope": "global", "targets": ["opencode.ai"]}]}
    global_secret = _FakeSecrets(events, stdout=json.dumps(payload))
    report = VerifyProjectService(_ports(events, context, secrets=global_secret)).verify(context)
    assert report.warnings == [
        "a global opencode.ai custom secret still exists; local-only access relies on "
        "sandbox-scoped deny rules and should be rescoped with impact review"
    ]


def test_service_reports_context_warnings_and_composition_security_issues(
    repo_root: Path, tmp_path: Path
) -> None:
    _state, context = _commissioned_context(repo_root, tmp_path)
    context.warnings.append(
        GuardrailFinding("S02", "workspace", f"host mount {_SAMPLE}", "environment")
    )
    context.security_issues = [SecurityIssue("S01", "local-only violated")]
    events: list[str] = []
    report = VerifyProjectService(_ports(events, context)).verify(context)
    assert report.warnings[0] == "[S02] workspace: host mount <redacted> (environment)"
    assert report.checks[-1] == Check(
        "composition security", CheckStatus.FAIL, "[S01] local-only violated"
    )
    assert report.failed is True


def test_golden_full_pass_report_and_shim_parity(repo_root: Path, tmp_path: Path) -> None:
    context = _pass_runner(repo_root, tmp_path)
    report = verify_service.VerifyProjectService(
        bootstrap.build_verification_ports(context)
    ).verify(context)
    assert report.checks == [
        Check("sandbox identity", CheckStatus.PASS, "demo-api (sandbox-id-123), state running"),
        Check(
            "workspace contract and loopback",
            CheckStatus.PASS,
            "no host/runtime mounts; loopback ports only",
        ),
        Check("host baseline", CheckStatus.PASS, "mandatory effective settings satisfied"),
        Check("network policy", CheckStatus.PASS, "no conflicts or managed-rule drift"),
        Check("inherited/kit policy rules", CheckStatus.PASS, "none observed"),
        Check(
            "effective policy decisions",
            CheckStatus.PASS,
            "all desired allow/deny decisions match",
        ),
        Check(
            "policy ownership",
            CheckStatus.PASS,
            "all effective managed rules are recorded",
        ),
        Check(
            "project provenance",
            CheckStatus.PASS,
            f"legacy configuration at {repo_root.resolve()}",
        ),
        Check("security mode", CheckStatus.PASS, "receipt matches guardrail mode enforced"),
        Check(
            "workspace contract",
            CheckStatus.PASS,
            "none workspace at /home/agent/workspace/demo-api",
        ),
        Check("declared kits", CheckStatus.PASS, "none"),
        Check(
            "configuration drift",
            CheckStatus.PASS,
            "project, environment, template and network hashes match the receipt",
        ),
        Check(
            "OpenCode intent",
            CheckStatus.PASS,
            "desired OpenCode config hash matches the receipt",
        ),
        Check("guest OpenCode config", CheckStatus.PASS, "managed keys match"),
        Check(
            "composition security",
            CheckStatus.PASS,
            "local-only and scope assertions satisfied",
        ),
    ]
    assert report.warnings == []
    assert report.failed is False
    golden = "\n".join(
        [
            "Verification report for demo-api:",
            "  [PASS] sandbox identity: demo-api (sandbox-id-123), state running",
            "  [PASS] workspace contract and loopback: no host/runtime mounts; loopback ports only",
            "  [PASS] host baseline: mandatory effective settings satisfied",
            "  [PASS] network policy: no conflicts or managed-rule drift",
            "  [PASS] inherited/kit policy rules: none observed",
            "  [PASS] effective policy decisions: all desired allow/deny decisions match",
            "  [PASS] policy ownership: all effective managed rules are recorded",
            f"  [PASS] project provenance: legacy configuration at {repo_root.resolve()}",
            "  [PASS] security mode: receipt matches guardrail mode enforced",
            "  [PASS] workspace contract: none workspace at /home/agent/workspace/demo-api",
            "  [PASS] declared kits: none",
            "  [PASS] configuration drift: project, environment, template and network "
            "hashes match the receipt",
            "  [PASS] OpenCode intent: desired OpenCode config hash matches the receipt",
            "  [PASS] guest OpenCode config: managed keys match",
            "  [PASS] composition security: local-only and scope assertions satisfied",
        ]
    )
    assert presentation.format_report(report) == golden
    assert presentation.format_report(report) == golden
    revealed = VerifyReport(
        project="demo-api",
        checks=[Check("sandbox identity", CheckStatus.FAIL, "sandbox does not exist")],
        warnings=[f"leaked token {_SAMPLE}"],
    )
    assert presentation.format_report(revealed) == (
        "Verification report for demo-api:\n"
        "  [FAIL] sandbox identity: sandbox does not exist\n"
        "  WARNING: leaked token <redacted>"
    )
    assert bootstrap.build_verify_project_service(context).verify(context) == report


def test_verification_models_ports_and_build_ports_wiring(
    repo_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert Check is verification_domain.Check
    assert CheckStatus is verification_domain.CheckStatus
    assert VerifyReport is verification_domain.VerifyReport
    assert VerificationPorts is verify_service.VerificationPorts
    assert VerifyProjectService is verify_service.VerifyProjectService
    check = Check("sandbox identity", "PASS", "ok")
    assert check.status is CheckStatus.PASS
    assert check.to_dict() == {"name": "sandbox identity", "status": "PASS", "detail": "ok"}
    assert VerifyReport(project="demo-api").failed is False
    assert not (_ROOT / "verify.py").exists()
    assert "sandboxspec.verify" not in _imports(_ROOT / "services" / "verify_project.py")

    _state, context = _commissioned_context(repo_root, tmp_path)
    ports = bootstrap.build_verification_ports(context)
    assert isinstance(ports, VerificationPorts)
    assert isinstance(ports.environment, SbxEnvironmentGateway)
    assert isinstance(ports.settings, SbxSettingsGateway)
    assert isinstance(ports.policy, SbxPolicyGateway)
    assert isinstance(ports.guest, SbxGuestGateway)
    assert isinstance(ports.secrets, SbxSecretGateway)
    assert isinstance(ports.hasher, ConfigFileHasher)
    assert ports.state is context.state
    service = VerifyProjectService(ports)
    assert isinstance(service, VerifyProjectService)

    rendered: list[VerifyReport] = []
    monkeypatch.setattr(
        presentation,
        "format_report",
        lambda report: rendered.append(report) or "rendered report",
    )
    assert presentation.format_report(VerifyReport(project="demo-api")) == "rendered report"
    assert rendered == [VerifyReport(project="demo-api")]


def test_malformed_receipt_config_hashes_do_not_break_recreation_or_verification(
    repo_root: Path,
    tmp_path: Path,
) -> None:
    assert receipt_config_hashes(None) == {}
    assert receipt_config_hashes(Receipt.from_dict({"config_hashes": None})) == {}
    assert receipt_config_hashes(Receipt.from_dict({"config_hashes": []})) == {}
    valid = Receipt.from_dict({"config_hashes": {"project": "abc"}})
    assert receipt_config_hashes(valid) == {"project": "abc"}

    _state, context = _commissioned_context(repo_root, tmp_path)
    for malformed in (None, []):
        context.receipt = Receipt.from_dict(
            {
                "schema_version": 1,
                "project": "demo-api",
                "status": "commissioned",
                "config_hashes": malformed,
            }
        )
        reasons = recreation_reasons(context)
        assert "native environment layers changed (creation-time options or ports)" in reasons

    passing = _pass_runner(repo_root, tmp_path)
    for malformed in (None, []):
        passing.receipt = Receipt.from_dict(
            {
                "schema_version": 1,
                "project": "demo-api",
                "status": "commissioned",
                "config_hashes": malformed,
            }
        )
        report = bootstrap.build_verify_project_service(passing).verify(passing)
        checks = {check.name: check for check in report.checks}
        assert checks["configuration drift"] == Check(
            "configuration drift",
            CheckStatus.FAIL,
            "project composition file hash changed",
        )
        assert checks["OpenCode intent"] == Check(
            "OpenCode intent",
            CheckStatus.FAIL,
            "desired OpenCode config hash changed since commission",
        )


def test_thin_verify_command_output_evidence_and_exit_code(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = Path("/state/evidence/verify-demo-api-2031-02-03T040506Z.json")
    failed = VerifyReport(
        project="demo-api",
        checks=[Check("sandbox identity", CheckStatus.FAIL, "sandbox does not exist")],
        warnings=["a warning"],
    )
    passed = VerifyReport(
        project="demo-api",
        checks=[Check("sandbox identity", CheckStatus.PASS, "ok")],
    )
    state = _CommandState()
    writes = state.writes
    context = SimpleNamespace(project=SimpleNamespace(name="demo-api"), state=state)
    requested: list[str | None] = []

    def project_context(name: str | None) -> object:
        requested.append(name)
        return context

    reports: list[VerifyReport] = [failed]
    verified: list[object] = []

    def verify_project(active: object) -> VerifyReport:
        verified.append(active)
        return reports[0]

    app = SimpleNamespace(
        settings=bootstrap.load_settings({}),
        project_from_environment=lambda: None,
        project_context=project_context,
    )
    monkeypatch.setattr(bootstrap, "build_app", lambda *args, **kwargs: app)
    fake_service = SimpleNamespace(verify=verify_project)
    monkeypatch.setattr(bootstrap, "build_verify_project_service", lambda _context: fake_service)

    assert verify_command.main([]) == 5
    captured = capsys.readouterr()
    assert (captured.err, captured.out) == (
        "",
        (
            "Verification report for demo-api:\n"
            "  [FAIL] sandbox identity: sandbox does not exist\n"
            "  WARNING: a warning\n"
            f"Evidence: {path}\n"
        ),
    )
    expected_failed_payload = {
        "project": "demo-api",
        "at": _FIXED_TIMESTAMP,
        "checks": [
            {"name": "sandbox identity", "status": "FAIL", "detail": "sandbox does not exist"}
        ],
        "warnings": ["a warning"],
    }
    assert writes == [("verify-demo-api-2031-02-03T040506Z.json", expected_failed_payload)]
    assert json.loads(json.dumps(writes[0][1])) == expected_failed_payload

    reports[0] = passed
    assert verify_command.main(["--project", "demo-api"]) == 0
    captured = capsys.readouterr()
    assert (captured.err, captured.out) == (
        "",
        f"Verification report for demo-api:\n  [PASS] sandbox identity: ok\nEvidence: {path}\n",
    )
    assert writes[-1] == (
        "verify-demo-api-2031-02-03T040506Z.json",
        {
            "project": "demo-api",
            "at": _FIXED_TIMESTAMP,
            "checks": [{"name": "sandbox identity", "status": "PASS", "detail": "ok"}],
            "warnings": [],
        },
    )
    assert requested == [None, "demo-api"]
    assert verified == [context, context]


def test_thin_verify_command_and_service_import_boundaries() -> None:
    command_imports = _imports(_ROOT / "entrypoints" / "commands" / "verify.py")
    assert "sandboxspec.bootstrap" in command_imports
    assert "sandboxspec.entrypoints" in command_imports
    assert (
        not {
            "sandboxspec.project",
            "sandboxspec.verify",
            "sandboxspec.services.verify_project",
        }
        & command_imports
    )
    assert not any(name.startswith("sandboxspec.adapters") for name in command_imports)

    service_imports = _imports(_ROOT / "services" / "verify_project.py")
    service_sandbox = {name for name in service_imports if name.startswith("sandboxspec.")}
    assert service_sandbox
    assert all(
        name.startswith(("sandboxspec.domain", "sandboxspec.services")) for name in service_sandbox
    )
    assert not any(
        name.startswith(
            (
                "sandboxspec.adapters",
                "sandboxspec.bootstrap",
                "sandboxspec.cli",
                "sandboxspec.commands",
                "sandboxspec.entrypoints",
            )
        )
        for name in service_sandbox
    )
