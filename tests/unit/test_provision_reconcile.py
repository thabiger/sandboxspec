"""Focused tests for provision/reconcile services, plan parity and thin commands."""

from __future__ import annotations

import ast
import json
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from sandboxspec import bootstrap
from sandboxspec.adapters.sbx_settings import _parse_metadata
from sandboxspec.adapters.state_store import StateStore
from sandboxspec.domain.environment import SandboxInfo
from sandboxspec.domain.errors import Cancelled, ConflictError
from sandboxspec.domain.network import (
    ComposedRules,
    NativeRule,
    NetworkRule,
    PolicyCheck,
)
from sandboxspec.domain.operations import (
    LockWaitMode,
    NativePlanApproval,
    ProvisionMode,
)
from sandboxspec.domain.plan import Plan
from sandboxspec.domain.templates import BootstrapResult, GuestCommandResult, GuestInfo
from sandboxspec.entrypoints import presentation
from sandboxspec.entrypoints.commands import provision as provision_command
from sandboxspec.entrypoints.commands import reconcile as reconcile_command
from sandboxspec.services import project_commissioning
from sandboxspec.services import provision_project as provision_service
from sandboxspec.services import reconcile_project as reconcile_service
from sandboxspec.services.ports import EnvironmentCreateRequest
from sandboxspec.services.project_commissioning import ProjectCommissioningPorts
from sandboxspec.services.provision_project import (
    ProvisionProjectService,
    ProvisionRequest,
    ProvisionResult,
)
from sandboxspec.services.reconcile_project import (
    ReconcileProjectService,
    ReconcileResult,
)
from tests.fake_runner import (
    FakeRunner,
    inspect_payload,
    result,
    settings_payload,
)
from tests.support import (
    load_project_context,
    write_receipt,
)
from tests.support import provision_plan as build_provision_plan
from tests.support import reconcile_plan as build_reconcile_plan

_ROOT = Path(__file__).resolve().parents[2] / "src" / "sandboxspec"
_DIGEST = "a" * 64


def _runner() -> FakeRunner:
    def handler(argv: list[str], _kwargs: dict[str, Any]):
        if argv[:3] == ["sbx", "env", "plan"]:
            return result(argv, stdout="ENVIRONMENT\n  Name: demo-api\n")
        if argv[:3] == ["sbx", "policy", "ls"]:
            return result(argv, stdout=json.dumps({"rules": []}))
        if argv[:2] in (["sbx", "ls"], ["sbx", "inspect"]):
            payload: object = [] if argv[1] == "ls" else inspect_payload("demo-api")
            return result(argv, stdout=json.dumps(payload))
        return result(argv)

    return FakeRunner(handler)


def _sandbox_info(name: str) -> SandboxInfo:
    return SandboxInfo(
        name=name,
        id="sandbox-id-123",
        agent="opencode",
        state="running",
        detached=True,
        cpus=4,
        memory="8g",
        ports=(),
        workspace=None,
        host_mounts=(),
        runtime_mounts=(),
        effective_working_dir="/home/agent/workspace",
        secrets=(),
        mcp_servers=(),
        network_scope="sandbox",
        raw={},
    )


def _guest_info() -> GuestInfo:
    return GuestInfo(
        user="agent",
        uid="1000",
        home="/home/agent",
        cwd="/home/agent/workspace",
        arch="aarch64",
        os_id="debian",
        os_version="13",
        os_pretty="Debian GNU/Linux 13",
        tools={},
    )


class _RecordingState:
    def __init__(self, inner: StateStore, events: list[str]) -> None:
        self.inner = inner
        self.events = events

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)

    @contextmanager
    def lock(
        self, name: str, *, wait_mode: LockWaitMode = LockWaitMode.BLOCKING
    ) -> Generator[None, None, None]:
        self.events.append("state.lock.start")
        try:
            with self.inner.lock(name, wait_mode=wait_mode):
                yield
        finally:
            self.events.append("state.lock.end")

    def journal(self, event: str, details: dict[str, object]) -> None:
        self.events.append(f"state.journal:{event}")
        self.inner.journal(event, details)

    def write_receipt(self, project_name: str, receipt: object) -> Path:
        self.events.append("state.write_receipt")
        return self.inner.write_receipt(project_name, receipt)


class _FakeEnvironment:
    def __init__(self, events: list[str], *, sandbox_exists: bool = False) -> None:
        self.events = events
        self.exists = sandbox_exists

    def plan_environment(self, files: object, name: str) -> tuple[list[str], str]:
        self.events.append("environment.plan")
        return ["sbx", "env", "plan", "--name", name], "ENVIRONMENT"

    def find_sandbox(self, name: str) -> dict[str, object] | None:
        self.events.append("environment.find")
        return {"name": name} if self.exists else None

    def create_environment(self, request: EnvironmentCreateRequest) -> list[object]:
        del request
        self.events.append("environment.create")
        self.exists = True
        return []

    def inspect_sandbox(self, name: str) -> SandboxInfo:
        self.events.append("environment.inspect")
        return _sandbox_info(name)


class _FakeSettings:
    def __init__(self, events: list[str]) -> None:
        self.events = events

    def load_metadata(self, extra_keys: object = ()) -> dict[str, Any]:
        self.events.append("settings.load")
        return _parse_metadata(settings_payload())


class _FakeDisk:
    def __init__(self, events: list[str]) -> None:
        self.events = events

    def free_gib(self, path: object) -> float:
        self.events.append("disk.free")
        return 50.0


class _FakeHasher:
    def __init__(self, events: list[str]) -> None:
        self.events = events

    def file_sha256(self, path: object) -> str:
        self.events.append("hasher.file")
        return "a" * 64

    def file_sha256_str(self, text: str) -> str:
        self.events.append("hasher.text")
        return "b" * 64


class _FakeOpenCode:
    def __init__(self, events: list[str]) -> None:
        self.events = events

    def write_composed_config(self, path: str | Path, composed: object) -> Path:
        self.events.append("opencode.write")
        return Path(path)


class _FakeGuest:
    def __init__(self, events: list[str]) -> None:
        self.events = events

    def probe(self, sandbox: str) -> GuestInfo:
        self.events.append("guest.probe")
        return _guest_info()

    def run_bootstrap(self, sandbox: str, plan: object) -> BootstrapResult:
        self.events.append("guest.run_bootstrap")
        return BootstrapResult(guest=_guest_info(), checks=[{"argv": "check", "output": "ok"}])

    def run(self, sandbox: str, argv: list[str], *, user: str = "agent") -> GuestCommandResult:
        self.events.append(f"guest.run:{argv[0]}")
        return GuestCommandResult(tuple(argv), 0, "", "")

    def deploy_opencode_config(self, sandbox: str, path: str | Path) -> GuestCommandResult:
        self.events.append("guest.deploy")
        return GuestCommandResult(("sbx", "cp"), 0, "", "")


class _FakePolicy:
    def __init__(self, events: list[str], sandbox: str = "demo-api") -> None:
        self.events = events
        self.sandbox = sandbox
        self.rules: list[Any] = []
        self._next = 0

    def list_rules(self) -> list[Any]:
        self.events.append("policy.list")
        return list(self.rules)

    def execute(self, operation: Any) -> None:
        action = str(operation.action)
        self.events.append(f"policy.execute:{action}")
        if action == "add" and operation.rule is not None:
            self._next += 1
            rule = operation.rule
            self.rules.append(
                NativeRule(
                    id=f"added-{self._next}",
                    name="",
                    policy_id="",
                    scope=f"sandbox:{self.sandbox}",
                    applies_to=f"sandbox:{self.sandbox}",
                    decision=rule.decision,
                    resources=(rule.destination,),
                    resource_type="network",
                    origin="local",
                    layer="local",
                    status="active",
                    editable=True,
                    sandbox_id=self.sandbox,
                    protocol=rule.protocol or "tcp",
                )
            )
        elif action == "revoke":
            self.rules = [rule for rule in self.rules if rule.id != operation.native_rule_id]

    def check(self, sandbox: str, target: str, *, protocol: str = "tcp") -> PolicyCheck:
        self.events.append("policy.check")
        return PolicyCheck(
            target=target,
            decision="allow",
            allowed=True,
            rule="test",
            context=f"sandbox:{sandbox}",
            reason="",
        )


def _fake_ports(
    events: list[str],
    *,
    sandbox_exists: bool = False,
) -> ProjectCommissioningPorts:
    return ProjectCommissioningPorts(
        environment=_FakeEnvironment(events, sandbox_exists=sandbox_exists),
        settings=_FakeSettings(events),
        policy=_FakePolicy(events),
        guest=_FakeGuest(events),
        opencode=_FakeOpenCode(events),
        hasher=_FakeHasher(events),
        disk=_FakeDisk(events),
    )


def _context_with_ports(
    repo_root: Path,
    tmp_path: Path,
    events: list[str],
    *,
    sandbox_exists: bool = False,
) -> tuple[Any, StateStore, ProjectCommissioningPorts]:
    state = StateStore(tmp_path / "state")
    context = load_project_context("demo-api", root=repo_root, state=state, runner=_runner())
    context.composed = ComposedRules(allows=[NetworkRule("127.0.0.1:11434", "allow")])
    context.state = _RecordingState(state, events)
    ports = _fake_ports(events, sandbox_exists=sandbox_exists)
    return context, state, ports


def test_provision_plan_and_reconcile_plan_shim_parity(repo_root: Path, tmp_path: Path) -> None:
    state = StateStore(tmp_path / "state")
    context = load_project_context("demo-api", root=repo_root, state=state, runner=_runner())
    provision_service = bootstrap.build_provision_project_service(context)
    provision_plan = presentation.build_provision_plan(provision_service.plan(context))
    assert provision_plan == build_provision_plan(context)
    assert provision_plan.digest == build_provision_plan(context).digest
    assert "== Project provisioning plan ==" not in provision_plan.body
    assert "Project: demo-api" in provision_plan.body
    assert "Existing sandbox: no" in provision_plan.body

    reconcile_service = bootstrap.build_reconcile_project_service(context)
    reconcile_plan, reasons = presentation.build_reconcile_plan(reconcile_service.plan(context))
    composition_plan, composition_reasons = build_reconcile_plan(context)
    assert reconcile_plan == composition_plan
    assert reasons == composition_reasons
    assert reconcile_plan.title == "Project reconciliation plan"
    assert reasons


def test_service_plan_collection_port_order(repo_root: Path, tmp_path: Path) -> None:
    events: list[str] = []
    context, _state, ports = _context_with_ports(repo_root, tmp_path, events)
    ProvisionProjectService(ports).plan(context)
    assert events == [
        "environment.plan",
        "policy.list",
        "environment.find",
        "hasher.file",
        "hasher.text",
        "hasher.file",
    ]

    events.clear()
    context, _state, ports = _context_with_ports(repo_root, tmp_path, events)
    ReconcileProjectService(ports).plan(context)
    assert events == [
        "environment.inspect",
        "policy.list",
        "hasher.text",
        "hasher.file",
    ]


def test_provision_service_orchestrates_commissioning_order(
    repo_root: Path, tmp_path: Path
) -> None:
    events: list[str] = []
    context, state, ports = _context_with_ports(repo_root, tmp_path, events)
    result_obj = ProvisionProjectService(ports).provision(ProvisionRequest(context=context))
    assert isinstance(result_obj, ProvisionResult)
    assert result_obj.sandbox_id == "sandbox-id-123"
    assert result_obj.adopted_rule_ids == ["added-1"]
    assert events == [
        "settings.load",
        "disk.free",
        "environment.find",
        "state.lock.start",
        "state.journal:provision.start",
        "environment.create",
        "environment.inspect",
        "policy.list",
        "policy.list",
        "policy.execute:add",
        "policy.list",
        "guest.probe",
        "guest.run_bootstrap",
        "guest.run:mkdir",
        "guest.run:git",
        "opencode.write",
        "guest.deploy",
        "policy.check",
        "hasher.file",
        "hasher.text",
        "hasher.text",
        "hasher.text",
        "state.write_receipt",
        "state.journal:provision.complete",
        "state.lock.end",
    ]
    assert state.read_receipt("demo-api")["status"] == "commissioned"


def test_reconcile_service_orchestrates_mutable_order(repo_root: Path, tmp_path: Path) -> None:
    events: list[str] = []
    context, state, _ports = _context_with_ports(repo_root, tmp_path, events, sandbox_exists=True)
    write_receipt(
        context,
        sandbox_id="sandbox-id-123",
        policy_result=None,
        bootstrap=None,
        status="commissioned",
    )
    context.receipt = state.read_receipt("demo-api")
    events.clear()
    ports = _fake_ports(events, sandbox_exists=True)
    result_obj = ReconcileProjectService(ports).reconcile(context)
    assert isinstance(result_obj, ReconcileResult)
    assert result_obj.status == "reconciled"
    assert result_obj.adopted_rule_ids == ["added-1"]
    assert events == [
        "settings.load",
        "disk.free",
        "environment.find",
        "state.lock.start",
        "environment.inspect",
        "policy.list",
        "policy.list",
        "policy.execute:add",
        "policy.list",
        "guest.probe",
        "guest.run_bootstrap",
        "opencode.write",
        "guest.deploy",
        "policy.check",
        "hasher.file",
        "hasher.text",
        "hasher.text",
        "hasher.text",
        "state.write_receipt",
        "state.journal:reconcile.complete",
        "state.lock.end",
    ]
    assert state.read_receipt("demo-api")["status"] == "reconciled"


class _FakeProvisionService:
    def __init__(self) -> None:
        self.plan_calls = 0
        self.provision_calls: list[tuple[str, bool, bool]] = []

    def plan(self, context: Any) -> object:
        self.plan_calls += 1
        return object()

    def provision(self, request: ProvisionRequest) -> Any:
        self.provision_calls.append(
            (
                request.context.project.name,
                request.native_plan is NativePlanApproval.APPROVED,
                request.mode is ProvisionMode.RESUME,
            )
        )
        return SimpleNamespace(
            sandbox_id="sandbox-id-123",
            warnings=[],
            inherited_rule_ids=[],
        )


def _fake_context(name: str = "demo-api") -> Any:
    return SimpleNamespace(
        project=SimpleNamespace(
            name=name,
            workspace=SimpleNamespace(mount="none"),
        )
    )


def test_provision_command_delegates_confirmation_and_result_output(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    service = _FakeProvisionService()
    confirmations: list[dict[str, object]] = []
    settings = bootstrap.load_settings({})
    app = bootstrap.build_app(settings)
    monkeypatch.setattr(app, "project_context", lambda _name: _fake_context())
    monkeypatch.setattr(bootstrap, "build_app", lambda *args, **kwargs: app)
    monkeypatch.setattr(bootstrap, "build_provision_project_service", lambda _context: service)
    monkeypatch.setattr(
        presentation,
        "build_provision_plan",
        lambda _data: Plan("Project provisioning plan", "reviewed body", _DIGEST),
    )
    monkeypatch.setattr(
        presentation,
        "require_confirmation",
        lambda **kwargs: confirmations.append(kwargs),
    )
    assert (
        provision_command.main_apply(
            "demo-api",
            confirm_hash=_DIGEST,
            native_plan_approved=True,
            resume=True,
        )
        == 0
    )
    assert service.plan_calls == 1
    assert service.provision_calls == [("demo-api", True, True)]
    assert confirmations == [
        {
            "digest": _DIGEST,
            "provided_hash": _DIGEST,
            "prompt": "Create and commission this mountless project environment? "
            "The reviewed native `sbx env create` plan is approved for this invocation.",
            "typed_value": "demo-api",
        }
    ]
    output = capsys.readouterr().out
    assert "\nProvisioned demo-api (sandbox-id-123)." in output
    assert "Live GUI and functional acceptance remain operator-run steps." in output

    monkeypatch.setattr(
        app,
        "project_context",
        lambda _name: pytest.fail("context must not load without confirm hash"),
    )
    with pytest.raises(
        Cancelled, match="--native-plan-approved requires --confirm-hash for the reviewed plan"
    ):
        provision_command.main(["--project", "demo-api", "--native-plan-approved"])


class _FakeReconcileService:
    def __init__(self) -> None:
        self.plan_calls = 0
        self.reconcile_calls: list[str] = []

    def plan(self, context: Any) -> object:
        self.plan_calls += 1
        return object()

    def reconcile(self, context: Any) -> Any:
        self.reconcile_calls.append(context.project.name)
        return SimpleNamespace(
            sandbox_id="sandbox-id-123",
            warnings=[],
            inherited_rule_ids=[],
        )


def test_reconcile_command_confirms_and_refuses_recreation_reasons(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    service = _FakeReconcileService()
    confirmations: list[dict[str, object]] = []
    settings = bootstrap.load_settings({})
    app = bootstrap.build_app(settings)
    monkeypatch.setattr(app, "project_context", lambda _name: _fake_context())
    monkeypatch.setattr(bootstrap, "build_app", lambda *args, **kwargs: app)
    monkeypatch.setattr(bootstrap, "build_reconcile_project_service", lambda _context: service)
    monkeypatch.setattr(
        presentation,
        "require_confirmation",
        lambda **kwargs: confirmations.append(kwargs),
    )
    monkeypatch.setattr(
        presentation,
        "build_reconcile_plan",
        lambda _data: (Plan("Project reconciliation plan", "reviewed body", _DIGEST), ["recreate"]),
    )
    with pytest.raises(ConflictError, match="recreation/migration is required"):
        reconcile_command.main_apply("demo-api", confirm_hash=_DIGEST)
    assert service.reconcile_calls == []
    assert confirmations[0]["prompt"] == "Apply these supported mutable project changes?"
    capsys.readouterr()

    monkeypatch.setattr(
        presentation,
        "build_reconcile_plan",
        lambda _data: (Plan("Project reconciliation plan", "reviewed body", _DIGEST), []),
    )
    assert reconcile_command.main_apply("demo-api", confirm_hash=_DIGEST) == 0
    assert service.reconcile_calls == ["demo-api"]
    assert "\nReconciled supported mutable changes for demo-api." in capsys.readouterr().out


def test_thin_project_commands_import_bootstrap_and_presentation_only() -> None:
    for relative in (
        "entrypoints/commands/provision.py",
        "entrypoints/commands/reconcile.py",
    ):
        imports = _imports(_ROOT / relative)
        assert "sandboxspec.bootstrap" in imports
        assert "sandboxspec.entrypoints" in imports
        assert "sandboxspec.project" not in imports
        assert "sandboxspec.adapters" not in imports
        assert not any(name.startswith("sandboxspec.adapters.") for name in imports)


def test_project_shim_reexports_and_delegates_to_services() -> None:
    assert ProvisionResult is provision_service.ProvisionResult
    assert ReconcileResult is reconcile_service.ReconcileResult
    assert ProvisionProjectService is provision_service.ProvisionProjectService
    assert ReconcileProjectService is reconcile_service.ReconcileProjectService
    bootstrap_result = BootstrapResult(guest=_guest_info())
    provisioned = ProvisionResult(
        sandbox_id="sandbox-id-123",
        policy_result=None,
        bootstrap=bootstrap_result,
    )
    assert provisioned.status == "commissioned"
    assert provisioned.adopted_rule_ids == []
    assert provisioned.warnings == []
    assert provisioned.inherited_rule_ids == []
    reconciled = ReconcileResult(
        sandbox_id="sandbox-id-123",
        policy_result=None,
        bootstrap=bootstrap_result,
    )
    assert reconciled.status == "reconciled"
    assert reconciled.adopted_rule_ids == []
    assert reconciled.warnings == []
    assert reconciled.inherited_rule_ids == []
    assert (
        project_commissioning.initialize_workspace.__module__
        == "sandboxspec.services.project_commissioning"
    )
    assert (
        project_commissioning.workspace_preflight.__module__
        == "sandboxspec.services.project_commissioning"
    )
    assert not (_ROOT / "project.py").exists()
    for relative in (
        "services/provision_project.py",
        "services/reconcile_project.py",
        "entrypoints/commands/provision.py",
        "entrypoints/commands/reconcile.py",
        "bootstrap.py",
    ):
        imports = _imports(_ROOT / relative)
        assert "sandboxspec.project" not in imports, relative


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
