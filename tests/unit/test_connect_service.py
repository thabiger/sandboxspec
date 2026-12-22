"""Focused tests for the connect service, SSH adapter, presentation and thin command."""

from __future__ import annotations

import ast
import dataclasses
import inspect
import io
import logging
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from sandboxspec import bootstrap
from sandboxspec.adapters.sbx_environment import SbxEnvironmentGateway
from sandboxspec.adapters.sbx_guest import SbxGuestGateway
from sandboxspec.adapters.sbx_settings import SbxSettingsGateway
from sandboxspec.adapters.ssh_config import SshConfigAdapter, parse_ssh_config
from sandboxspec.adapters.state_store import StateStore
from sandboxspec.domain import settings as settings_domain
from sandboxspec.domain.environment import SandboxInfo
from sandboxspec.domain.errors import Cancelled, ConflictError, SecurityBlock
from sandboxspec.domain.guardrails import GuardrailFinding
from sandboxspec.domain.operations import (
    CommandFailureMode,
    CommandOptions,
    ManagedServiceSelection,
)
from sandboxspec.domain.plan import digest_for
from sandboxspec.domain.settings import SettingMeta, SettingType
from sandboxspec.domain.templates import GuestCommandResult
from sandboxspec.entrypoints import presentation
from sandboxspec.entrypoints.commands import connect as connect_command
from sandboxspec.services.connect_project import (
    STRATEGY_DESKTOP,
    STRATEGY_MANAGED,
    ConnectInspection,
    ConnectPlan,
    ConnectProjectPorts,
    ConnectProjectService,
    ManagedServicePlan,
    ssh_config_issues,
)
from sandboxspec.services.ports import (
    SshConfigGateway,
    SshConfigSnapshot,
)
from sandboxspec.services.project_context import ProjectContext
from tests.fake_runner import FakeRunner, result
from tests.support import load_project_context, repository

_ROOT = Path(__file__).resolve().parents[2] / "src" / "sandboxspec"
_UNSET = object()
_TTY = io.StringIO()
_SERVICE_PROMPT = "Configure and start the guest OpenCode background service?"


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


def _info(**overrides: Any) -> SandboxInfo:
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


def _meta(
    key: str,
    *,
    value: object,
    setting_type: SettingType = SettingType.BOOL,
) -> SettingMeta:
    return SettingMeta(
        key=key,
        type=setting_type,
        value=value,
        default=value,
        source="override",
        description="test",
    )


def _passing_metadata() -> dict[str, SettingMeta]:
    return {
        "feature.ssh": _meta(
            "feature.ssh",
            value={"enabled": True, "variant": "", "variantPayload": ""},
            setting_type=SettingType.JSON,
        ),
        "ssh.agentForwardingEnabled": _meta("ssh.agentForwardingEnabled", value=False),
        "ssh.autoCreate": _meta("ssh.autoCreate", value=False),
        "browser.enabled": _meta("browser.enabled", value=False),
        "clipboard.imagePaste": _meta("clipboard.imagePaste", value=False),
        "skills.defaultMode": _meta(
            "skills.defaultMode", value="off", setting_type=SettingType.STRING
        ),
        "sandbox.fuse": _meta("sandbox.fuse", value=False),
        "mounts.allowSensitiveState": _meta("mounts.allowSensitiveState", value=False),
        "env.rememberHostCommands": _meta("env.rememberHostCommands", value=False),
    }


def _context(repo_root: Path, tmp_path: Path) -> ProjectContext:
    state = StateStore(tmp_path / "state")
    runner = FakeRunner(lambda argv, _kwargs: result(argv))
    return load_project_context("demo-api", root=repo_root, state=state, runner=runner)


class _FakeEnvironment:
    def __init__(self, sandbox: SandboxInfo | None, events: list[str] | None = None) -> None:
        self.sandbox = sandbox
        self.events = events if events is not None else []

    def find_sandbox(self, name: str) -> dict[str, object] | None:
        self.events.append("find")
        return {"name": name} if self.sandbox is not None else None

    def inspect_sandbox(self, name: str) -> SandboxInfo:
        self.events.append("inspect")
        assert self.sandbox is not None
        return self.sandbox


class _FakeSettings:
    def __init__(
        self,
        metadata: object = _UNSET,
        events: list[str] | None = None,
    ) -> None:
        self.metadata = _passing_metadata() if metadata is _UNSET else metadata
        self.events = events if events is not None else []
        self.load_calls: list[tuple[str, ...]] = []

    def load_metadata(self, extra_keys: tuple[str, ...] = ()) -> dict[str, SettingMeta]:
        self.events.append("settings")
        self.load_calls.append(tuple(extra_keys))
        assert isinstance(self.metadata, dict)
        return self.metadata


class _FakeGuest:
    def __init__(self, status: GuestCommandResult | None = None) -> None:
        self.status = status or GuestCommandResult(("sbx",), 0, "running\n", "")
        self.calls: list[tuple[str, str]] = []

    def configure_opencode_service(self, sandbox: str, port: str) -> GuestCommandResult:
        self.calls.append((sandbox, port))
        return self.status


class _FakeSsh:
    def __init__(
        self,
        snapshot: SshConfigSnapshot | None = None,
        error: Exception | None = None,
    ) -> None:
        self.snapshot = snapshot or SshConfigSnapshot(0, {"proxycommand": "ssh -W"})
        self.error = error
        self.calls: list[str] = []

    def inspect(self, sandbox_name: str) -> SshConfigSnapshot:
        self.calls.append(sandbox_name)
        if self.error is not None:
            raise self.error
        return self.snapshot


def _service(
    *,
    environment: _FakeEnvironment | None = None,
    settings: _FakeSettings | None = None,
    guest: _FakeGuest | None = None,
    ssh: _FakeSsh | None = None,
) -> ConnectProjectService:
    return ConnectProjectService(
        ConnectProjectPorts(
            environment=environment or _FakeEnvironment(_info()),
            settings=settings or _FakeSettings(),
            guest=guest or _FakeGuest(),
            ssh=ssh or _FakeSsh(),
        )
    )


def _managed_commands(port: int = 49374) -> tuple[tuple[str, ...], ...]:
    return (
        (
            "sbx",
            "exec",
            "--no-progress",
            "demo-api",
            "--",
            "opencode",
            "service",
            "set",
            "hostname",
            "127.0.0.1",
        ),
        (
            "sbx",
            "exec",
            "--no-progress",
            "demo-api",
            "--",
            "opencode",
            "service",
            "set",
            "port",
            str(port),
        ),
        (
            "sbx",
            "exec",
            "--no-progress",
            "demo-api",
            "--",
            "opencode",
            "service",
            "set",
            "remote",
            "false",
        ),
        (
            "sbx",
            "exec",
            "--no-progress",
            "demo-api",
            "--",
            "opencode",
            "service",
            "start",
        ),
        (
            "sbx",
            "exec",
            "--no-progress",
            "demo-api",
            "--",
            "opencode",
            "service",
            "status",
        ),
    )


def _managed_plan() -> ConnectPlan:
    return ConnectPlan(
        strategy=STRATEGY_MANAGED,
        name="demo-api",
        sandbox=_info(),
        workspace_directory="/home/agent/workspace/demo-api",
        workspace_mount="none",
        managed=ManagedServicePlan(
            sandbox="demo-api",
            guest_port=49374,
            host_port=49375,
            commands=_managed_commands(),
        ),
    )


def _desktop_plan() -> ConnectPlan:
    return ConnectPlan(
        strategy=STRATEGY_DESKTOP,
        name="demo-api",
        sandbox=_info(),
        workspace_directory="/home/agent/workspace/demo-api",
        workspace_mount="none",
    )


class _StubConnectService:
    def __init__(
        self,
        inspection: ConnectInspection,
        plan: ConnectPlan,
        *,
        status_text: str = "running",
        issues: list[str] | None = None,
    ) -> None:
        self.inspection = inspection
        self.plan_obj = plan
        self.status_text = status_text
        self.issues = issues or []
        self.fail_plan: Exception | None = None
        self.fail_desktop: Exception | None = None
        self.events: list[str] = []
        self.plan_calls: list[tuple[object, object, ManagedServiceSelection]] = []
        self.apply_calls: list[tuple[object, object]] = []
        self.desktop_calls: list[tuple[object, object]] = []

    def inspect(self, context: ProjectContext) -> ConnectInspection:
        self.events.append("inspect")
        return self.inspection

    def plan(
        self,
        context: ProjectContext,
        inspection: ConnectInspection,
        *,
        managed_service: ManagedServiceSelection,
    ) -> ConnectPlan:
        self.events.append("plan")
        self.plan_calls.append((context, inspection, managed_service))
        if self.fail_plan is not None:
            raise self.fail_plan
        return self.plan_obj

    def apply_managed(self, context: ProjectContext, plan: ConnectPlan) -> str:
        self.events.append("apply")
        self.apply_calls.append((context, plan))
        return self.status_text

    def desktop_issues(self, context: ProjectContext, inspection: ConnectInspection) -> list[str]:
        self.events.append("desktop_issues")
        self.desktop_calls.append((context, inspection))
        if self.fail_desktop is not None:
            raise self.fail_desktop
        return list(self.issues)


class _ConfirmRecorder:
    def __init__(self) -> None:
        self.calls: list[dict[str, object]] = []

    def __call__(self, **kwargs: object) -> None:
        self.calls.append(dict(kwargs))


class _TtyBuffer(io.StringIO):
    def isatty(self) -> bool:
        return True


def _wire_command(
    monkeypatch: pytest.MonkeyPatch,
    service: _StubConnectService,
) -> tuple[SimpleNamespace, list[str]]:
    context = SimpleNamespace(project=SimpleNamespace(name="demo-api"))
    context_calls: list[str] = []

    def load_context(name: str) -> SimpleNamespace:
        context_calls.append(name)
        return context

    settings = bootstrap.load_settings({"PROJECT": "demo-api"})
    app = bootstrap.build_app(settings)
    monkeypatch.setattr(app, "project_context", load_context)
    monkeypatch.setattr(bootstrap, "build_app", lambda *args, **kwargs: app)
    monkeypatch.setattr(bootstrap, "build_connect_project_service", lambda _ctx: service)
    return context, context_calls


def test_service_adapter_presentation_and_command_import_boundaries() -> None:
    service_imports = _imports(_ROOT / "services" / "connect_project.py")
    service_sandbox = {name for name in service_imports if name.startswith("sandboxspec.")}
    assert service_sandbox <= {
        "sandboxspec.domain",
        "sandboxspec.domain.environment",
        "sandboxspec.domain.errors",
        "sandboxspec.domain.guardrails",
        "sandboxspec.domain.operations",
        "sandboxspec.domain.security",
        "sandboxspec.domain.settings",
        "sandboxspec.services.ports",
        "sandboxspec.services.project_context",
    }
    assert not service_imports & {
        "sandboxspec.config",
        "sandboxspec.adapters",
        "sandboxspec.entrypoints",
        "sandboxspec.bootstrap",
    }
    external = service_imports - service_sandbox
    assert all(
        name == "__future__" or name.split(".", 1)[0] in sys.stdlib_module_names
        for name in external
    )

    adapter_imports = _imports(_ROOT / "adapters" / "ssh_config.py")
    adapter_sandbox = {name for name in adapter_imports if name.startswith("sandboxspec.")}
    assert adapter_sandbox <= {
        "sandboxspec.domain.operations",
        "sandboxspec.services.ports",
    }

    presentation_imports = _imports(_ROOT / "entrypoints" / "presentation.py")
    assert not any(
        name.startswith(
            (
                "sandboxspec.adapters",
                "sandboxspec.config",
                "sandboxspec.services",
                "sandboxspec.bootstrap",
            )
        )
        for name in presentation_imports
    )

    command_path = _ROOT / "entrypoints" / "commands" / "connect.py"
    command_imports = _imports(command_path)
    command_sandbox = {name for name in command_imports if name.startswith("sandboxspec.")}
    assert command_sandbox == {
        "sandboxspec.bootstrap",
        "sandboxspec.domain.operations",
        "sandboxspec.domain.plan",
        "sandboxspec.entrypoints",
        "sandboxspec.entrypoints.cli",
        "sandboxspec.services.connect_project",
        "sandboxspec.services.project_context",
    }
    text = command_path.read_text(encoding="utf-8")
    assert "Sbx" not in text
    assert "ConflictError" not in text
    assert "configure_opencode_service" not in text
    assert "check_platform_assertions" not in text


def test_ssh_config_adapter_exact_argv_parsing_and_failure() -> None:
    captured: list[tuple[list[str], dict[str, object]]] = []

    def handler(argv: list[str], kwargs: dict[str, object]) -> Any:
        captured.append((list(argv), dict(kwargs)))
        return result(
            argv,
            stdout=(
                "ProxyCommand first value\n"
                "StrictHostKeyChecking yes\n"
                "stricthostkeychecking no\n"
                "no-space\n"
                "Host example host\n"
            ),
        )

    adapter = SshConfigAdapter(FakeRunner(handler))
    assert isinstance(adapter, SshConfigGateway)
    snapshot = adapter.inspect("demo-api")
    assert captured == [
        (
            ["ssh", "-G", "demo-api.sbx"],
            {"options": CommandOptions(failure_mode=CommandFailureMode.RETURN)},
        )
    ]
    assert snapshot == SshConfigSnapshot(
        returncode=0,
        values={
            "proxycommand": "first value",
            "stricthostkeychecking": "yes",
            "host": "example host",
        },
    )
    assert parse_ssh_config("Key\tvalue\nNum 1\n") == {"num": "1"}

    failed_calls: list[list[str]] = []

    def failing(argv: list[str], _kwargs: dict[str, object]) -> Any:
        failed_calls.append(list(argv))
        return result(argv, code=7, stdout="ProxyCommand ignored\n")

    failed = SshConfigAdapter(FakeRunner(failing)).inspect("demo-api")
    assert failed_calls == [["ssh", "-G", "demo-api.sbx"]]
    assert failed == SshConfigSnapshot(returncode=7, values={})

    class _StructuralSsh:
        def inspect(self, sandbox_name: str) -> SshConfigSnapshot:
            return SshConfigSnapshot(returncode=0, values={"proxycommand": sandbox_name})

    assert isinstance(_StructuralSsh(), SshConfigGateway)


def test_service_inspect_missing_sandbox_conflict_before_inspect_and_host_check(
    repo_root: Path,
    tmp_path: Path,
) -> None:
    context = _context(repo_root, tmp_path)
    environment = _FakeEnvironment(None)
    settings = _FakeSettings({})
    service = _service(environment=environment, settings=settings)
    with pytest.raises(ConflictError) as exc:
        service.inspect(context)
    assert str(exc.value) == "sandbox 'demo-api' does not exist; provision it first"
    assert environment.events == ["find"]
    assert settings.load_calls == []


def test_service_inspect_returns_identity_warnings_and_order(
    repo_root: Path,
    tmp_path: Path,
) -> None:
    context = _context(repo_root, tmp_path)
    context.mode = "warn"
    info = _info(ports=("192.0.2.1:8080->8080/tcp4",))
    environment = _FakeEnvironment(info)
    settings = _FakeSettings()
    service = _service(environment=environment, settings=settings)
    inspection = service.inspect(context)
    assert environment.events == ["find", "inspect"]
    assert inspection.name == "demo-api"
    assert inspection.sandbox == info
    assert inspection.info == info
    assert [finding.code for finding in inspection.findings] == ["S05"]
    assert settings.load_calls == []


def test_service_plan_checks_host_baseline_before_strategy(
    repo_root: Path,
    tmp_path: Path,
) -> None:
    context = _context(repo_root, tmp_path)
    inspection = ConnectInspection(name="demo-api", sandbox=_info(), findings=[])
    guest = _FakeGuest()
    ssh = _FakeSsh()
    settings = _FakeSettings({})
    service = _service(settings=settings, guest=guest, ssh=ssh)
    with pytest.raises(SecurityBlock, match="security assertions failed"):
        service.plan(context, inspection, managed_service=ManagedServiceSelection.SELECTED)
    assert settings.load_calls == [tuple(settings_domain.platform_keys(context.platform))]
    assert guest.calls == []
    assert ssh.calls == []


@pytest.mark.parametrize(
    ("connection", "managed_service", "expected"),
    [
        ("desktop-ssh", False, STRATEGY_DESKTOP),
        ("desktop-ssh", True, STRATEGY_MANAGED),
        ("managed-server", False, STRATEGY_MANAGED),
        ("managed-server", True, STRATEGY_MANAGED),
    ],
)
def test_service_plan_strategy_selection_and_no_guest_or_ssh_calls(
    repo_root: Path,
    tmp_path: Path,
    *,
    connection: str,
    managed_service: bool,
    expected: str,
) -> None:
    context = _context(repo_root, tmp_path)
    opencode = dataclasses.replace(context.project.opencode, connection=connection, host_port=49375)
    context.project = dataclasses.replace(context.project, opencode=opencode)
    inspection = ConnectInspection(name="demo-api", sandbox=_info(), findings=[])
    guest = _FakeGuest()
    ssh = _FakeSsh()
    service = _service(guest=guest, ssh=ssh)
    selection = (
        ManagedServiceSelection.SELECTED
        if managed_service
        else ManagedServiceSelection.PROJECT_DEFAULT
    )
    plan = service.plan(context, inspection, managed_service=selection)
    assert plan.strategy == expected
    assert plan.name == "demo-api"
    assert plan.sandbox == inspection.sandbox
    assert plan.workspace_directory == "/home/agent/workspace/demo-api"
    assert plan.workspace_mount == "none"
    assert guest.calls == []
    assert ssh.calls == []
    if expected == STRATEGY_DESKTOP:
        assert plan.managed is None
        with pytest.raises(ConflictError, match="does not include a managed service"):
            plan.require_managed()
        return
    assert plan.managed is not None
    assert plan.require_managed() is plan.managed
    assert plan.managed.sandbox == "demo-api"
    assert plan.managed.name == "demo-api"
    assert plan.managed.guest_port == 49374
    assert plan.managed.host_port == 49375
    assert plan.managed.commands == _managed_commands()
    assert plan.managed.service_commands == _managed_commands()


def test_service_plan_managed_host_port_prefers_project_then_platform_range(
    repo_root: Path,
    tmp_path: Path,
) -> None:
    context = _context(repo_root, tmp_path)
    inspection = ConnectInspection(name="demo-api", sandbox=_info(), findings=[])
    service = _service()
    opencode = dataclasses.replace(
        context.project.opencode, connection="managed-server", host_port=49390
    )
    context.project = dataclasses.replace(context.project, opencode=opencode)
    configured = service.plan(
        context, inspection, managed_service=ManagedServiceSelection.PROJECT_DEFAULT
    )
    assert configured.managed is not None
    assert configured.managed.host_port == 49390
    assert configured.managed.guest_port == 49374

    fallback_opencode = dataclasses.replace(opencode, host_port=None)
    context.project = dataclasses.replace(context.project, opencode=fallback_opencode)
    connection = dataclasses.replace(context.platform.connection, host_port_range=(50100, 50199))
    context.platform = dataclasses.replace(context.platform, connection=connection)
    fallback = service.plan(
        context, inspection, managed_service=ManagedServiceSelection.PROJECT_DEFAULT
    )
    assert fallback.managed is not None
    assert fallback.managed.host_port == 50100
    assert fallback.managed.guest_port == 49374
    assert fallback.managed.commands == _managed_commands(49374)


@pytest.mark.parametrize(
    ("snapshot", "expected"),
    [
        (
            SshConfigSnapshot(1, {"proxycommand": "x", "stricthostkeychecking": "yes"}),
            ["`ssh -G` failed; run `sbx setup ssh` and retry"],
        ),
        (
            SshConfigSnapshot(0, {}),
            ["no Docker sandbox ProxyCommand was found in the resolved SSH config"],
        ),
        (
            SshConfigSnapshot(0, {"proxycommand": "x", "stricthostkeychecking": "NO"}),
            ["StrictHostKeyChecking is disabled; restore strict host-key verification"],
        ),
        (
            SshConfigSnapshot(0, {"ProxyCommand": "x"}),
            ["no Docker sandbox ProxyCommand was found in the resolved SSH config"],
        ),
        (SshConfigSnapshot(0, {"proxycommand": "x", "stricthostkeychecking": "yes"}), []),
        (
            SshConfigSnapshot(0, {"stricthostkeychecking": "no"}),
            [
                "no Docker sandbox ProxyCommand was found in the resolved SSH config",
                "StrictHostKeyChecking is disabled; restore strict host-key verification",
            ],
        ),
    ],
)
def test_desktop_ssh_issue_rules_order_and_case(
    snapshot: SshConfigSnapshot,
    expected: list[str],
) -> None:
    assert ssh_config_issues(snapshot) == expected


def test_service_desktop_issues_uses_ssh_gateway(
    repo_root: Path,
    tmp_path: Path,
) -> None:
    context = _context(repo_root, tmp_path)
    inspection = ConnectInspection(name="other", sandbox=_info(name="other"), findings=[])
    ssh = _FakeSsh(SshConfigSnapshot(7, {}))
    service = _service(ssh=ssh)
    expected = ["`ssh -G` failed; run `sbx setup ssh` and retry"]
    assert service.desktop_issues(context, inspection) == expected
    assert service.desktop_issues(context) == expected
    assert ssh.calls == ["other", "demo-api"]


def test_apply_managed_calls_guest_ignores_returncode_and_returns_status(
    repo_root: Path,
    tmp_path: Path,
) -> None:
    context = _context(repo_root, tmp_path)
    plan = _managed_plan()
    cases = [
        (GuestCommandResult(("sbx",), 0, " running \n", "err"), "running"),
        (GuestCommandResult(("sbx",), 7, " \n", " failed \n"), "failed"),
        (GuestCommandResult(("sbx",), 7, "", ""), ""),
    ]
    for status, expected in cases:
        guest = _FakeGuest(status)
        service = _service(guest=guest)
        assert service.apply_managed(context, plan) == expected
        assert guest.calls == [("demo-api", "49374")]
    assert "confirmed" not in inspect.signature(ConnectProjectService.apply_managed).parameters
    guest = _FakeGuest()
    with pytest.raises(ConflictError, match="does not include a managed service"):
        _service(guest=guest).apply_managed(context, _desktop_plan())
    assert guest.calls == []


def test_presentation_connect_helpers_exact_lines() -> None:
    info = _info()
    plan = SimpleNamespace(
        name="demo-api",
        sandbox=info,
        workspace_directory="/home/agent/workspace/demo-api",
        workspace_mount="none",
    )
    host_plan = SimpleNamespace(**{**vars(plan), "workspace_mount": "host"})
    finding = GuardrailFinding("S05", "ports", "non-loopback port", "inspect")
    assert presentation.format_connect_identity_warning(finding) == (
        "WARNING: [S05] ports: non-loopback port (inspect)"
    )
    assert presentation.format_connect_identity_warnings([finding]) == [
        "WARNING: [S05] ports: non-loopback port (inspect)"
    ]
    assert presentation.format_connect_summary(plan) == [
        "Sandbox demo-api (sandbox-id-123) is running.",
        "Canonical workspace: /home/agent/workspace/demo-api",
    ]
    assert presentation.format_connect_summary(host_plan) == [
        "Sandbox demo-api (sandbox-id-123) is running.",
        "Canonical workspace: /home/agent/workspace/demo-api",
        "Workspace mount: host (guest edits affect the host project directory).",
    ]
    managed = SimpleNamespace(
        sandbox="demo-api",
        guest_port=49374,
        host_port=49375,
        commands=_managed_commands(),
    )
    assert presentation.format_managed_service_preview(managed) == [
        "Managed service plan (no changes made):",
        "  sbx exec --no-progress demo-api -- opencode service set hostname 127.0.0.1",
        "  sbx exec --no-progress demo-api -- opencode service set port 49374",
        "  sbx exec --no-progress demo-api -- opencode service set remote false",
        "  sbx exec --no-progress demo-api -- opencode service start",
        "  sbx exec --no-progress demo-api -- opencode service status",
        "  # then forward from the Mac:",
        "  ssh -N -o ForwardAgent=no -o ExitOnForwardFailure=yes "
        "-L 127.0.0.1:49375:127.0.0.1:49374 demo-api.sbx",
    ]
    assert presentation.format_connect_desktop_strategy() == (
        "Native desktop SSH strategy selected. No tunnel or service was started."
    )
    assert presentation.format_connect_desktop_warnings(["a", "b"]) == [
        "  WARNING: a",
        "  WARNING: b",
    ]
    assert presentation.format_connect_desktop_guidance(plan) == [
        "OpenCode Desktop: add/select the remote SSH host and open the canonical workspace above.",
        "VS Code:",
        "  code --remote ssh-remote+demo-api.sbx /home/agent/workspace/demo-api",
        "Terminal:",
        "  ssh -o ForwardAgent=no demo-api.sbx",
    ]
    assert presentation.format_connect_managed_apply_guidance() == (
        "Do not use `opencode pair --remote`; pair locally only if Desktop SSH is not selected."
    )


def test_thin_connect_command_flags_defaults_and_desktop_apply_ignored(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    finding = GuardrailFinding("S05", "ports", "non-loopback port", "inspect")
    inspection = ConnectInspection(name="demo-api", sandbox=_info(), findings=[finding])
    service = _StubConnectService(
        inspection,
        _desktop_plan(),
        issues=["issue 1", "issue 2"],
    )
    context, context_calls = _wire_command(monkeypatch, service)
    confirm = _ConfirmRecorder()
    monkeypatch.setattr(presentation, "require_confirmation", confirm)
    assert connect_command.main(["--apply"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out == "\n".join(
        [
            "WARNING: [S05] ports: non-loopback port (inspect)",
            "Sandbox demo-api (sandbox-id-123) is running.",
            "Canonical workspace: /home/agent/workspace/demo-api",
            "Native desktop SSH strategy selected. No tunnel or service was started.",
            "  WARNING: issue 1",
            "  WARNING: issue 2",
            (
                "OpenCode Desktop: add/select the remote SSH host and open the "
                "canonical workspace above."
            ),
            "VS Code:",
            "  code --remote ssh-remote+demo-api.sbx /home/agent/workspace/demo-api",
            "Terminal:",
            "  ssh -o ForwardAgent=no demo-api.sbx",
            "",
        ]
    )
    assert context_calls == ["demo-api"]
    assert service.events == ["inspect", "plan", "desktop_issues"]
    assert service.plan_calls == [(context, inspection, ManagedServiceSelection.PROJECT_DEFAULT)]
    assert service.desktop_calls == [(context, inspection)]
    assert service.apply_calls == []
    assert confirm.calls == []


def test_thin_connect_command_prints_warnings_before_plan_failure(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    finding = GuardrailFinding("S02", "workspace", "host mount exposed", "environment")
    inspection = ConnectInspection(name="demo-api", sandbox=_info(), findings=[finding])
    service = _StubConnectService(inspection, _desktop_plan())
    service.fail_plan = SecurityBlock("blocked")
    _wire_command(monkeypatch, service)
    with pytest.raises(SecurityBlock, match="blocked"):
        connect_command.main([])
    captured = capsys.readouterr()
    assert captured.out == ("WARNING: [S02] workspace: host mount exposed (environment)\n")
    assert captured.err == ""
    assert service.events == ["inspect", "plan"]
    assert service.plan_calls[-1][2] is ManagedServiceSelection.PROJECT_DEFAULT


def test_thin_connect_command_prints_desktop_message_before_ssh_failure(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    inspection = ConnectInspection(name="demo-api", sandbox=_info(), findings=[])
    service = _StubConnectService(inspection, _desktop_plan())
    service.fail_desktop = RuntimeError("ssh boom")
    _wire_command(monkeypatch, service)
    with pytest.raises(RuntimeError, match="ssh boom"):
        connect_command.main([])
    captured = capsys.readouterr()
    assert captured.out == (
        "Sandbox demo-api (sandbox-id-123) is running.\n"
        "Canonical workspace: /home/agent/workspace/demo-api\n"
        "Native desktop SSH strategy selected. No tunnel or service was started.\n"
    )
    assert service.events == ["inspect", "plan", "desktop_issues"]
    assert service.apply_calls == []


def test_thin_connect_command_managed_preview_no_confirmation_or_guest(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    inspection = ConnectInspection(name="demo-api", sandbox=_info(), findings=[])
    service = _StubConnectService(inspection, _managed_plan())
    _wire_command(monkeypatch, service)
    confirm = _ConfirmRecorder()
    monkeypatch.setattr(presentation, "require_confirmation", confirm)
    caplog.set_level(logging.INFO, logger="sandboxspec.entrypoints.commands.connect")
    assert connect_command.main(["--project", "demo-api", "--managed-service"]) == 0
    captured = capsys.readouterr()
    assert captured.out == "\n".join(
        [
            "Sandbox demo-api (sandbox-id-123) is running.",
            "Canonical workspace: /home/agent/workspace/demo-api",
            "Managed service plan (no changes made):",
            "  sbx exec --no-progress demo-api -- opencode service set hostname 127.0.0.1",
            "  sbx exec --no-progress demo-api -- opencode service set port 49374",
            "  sbx exec --no-progress demo-api -- opencode service set remote false",
            "  sbx exec --no-progress demo-api -- opencode service start",
            "  sbx exec --no-progress demo-api -- opencode service status",
            "  # then forward from the Mac:",
            "  ssh -N -o ForwardAgent=no -o ExitOnForwardFailure=yes "
            "-L 127.0.0.1:49375:127.0.0.1:49374 demo-api.sbx",
            "",
        ]
    )
    assert service.events == ["inspect", "plan"]
    assert service.plan_calls[-1][2] is ManagedServiceSelection.SELECTED
    assert service.apply_calls == []
    assert confirm.calls == []
    assert [
        record.getMessage()
        for record in caplog.records
        if record.name == "sandboxspec.entrypoints.commands.connect"
        and "connect requested" in record.getMessage()
    ] == ["connect requested: sandbox=demo-api managed_service=True apply=False"]


def test_thin_connect_command_managed_apply_confirms_and_prints_status(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    inspection = ConnectInspection(name="demo-api", sandbox=_info(), findings=[])
    plan = _managed_plan()
    service = _StubConnectService(inspection, plan, status_text="running")
    context, context_calls = _wire_command(monkeypatch, service)
    confirm = _ConfirmRecorder()
    monkeypatch.setattr(presentation, "require_confirmation", confirm)
    caplog.set_level(logging.INFO, logger="sandboxspec.entrypoints.commands.connect")
    assert connect_command.main(["--project", "demo-api", "--managed-service", "--apply"]) == 0
    captured = capsys.readouterr()
    assert captured.out == "\n".join(
        [
            "Sandbox demo-api (sandbox-id-123) is running.",
            "Canonical workspace: /home/agent/workspace/demo-api",
            "running",
            (
                "Do not use `opencode pair --remote`; pair locally only if "
                "Desktop SSH is not selected."
            ),
            "",
        ]
    )
    assert context_calls == ["demo-api"]
    assert service.events == ["inspect", "plan", "apply"]
    assert service.plan_calls == [(context, inspection, ManagedServiceSelection.SELECTED)]
    assert service.apply_calls == [(context, plan)]
    assert confirm.calls == [
        {
            "digest": digest_for("demo-api", "managed-service"),
            "provided_hash": None,
            "prompt": _SERVICE_PROMPT,
            "typed_value": "demo-api",
        }
    ]
    assert [
        record.getMessage()
        for record in caplog.records
        if record.name == "sandboxspec.entrypoints.commands.connect"
        and "configured managed" in record.getMessage()
    ] == ["configured managed OpenCode service: sandbox=demo-api"]


def test_thin_connect_command_apply_non_tty_invalid_and_typed_confirmations(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    inspection = ConnectInspection(name="demo-api", sandbox=_info(), findings=[])
    service = _StubConnectService(inspection, _managed_plan())
    _wire_command(monkeypatch, service)
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    with pytest.raises(Cancelled) as exc:
        connect_command.main(["--project", "demo-api", "--managed-service", "--apply"])
    assert str(exc.value) == (
        "interactive confirmation is unavailable; rerun with the exact --confirm-hash"
    )
    assert service.apply_calls == []
    assert "Managed service plan" not in capsys.readouterr().out

    monkeypatch.setattr(sys, "stdin", _TtyBuffer())
    monkeypatch.setattr("builtins.input", lambda _prompt="": "wrong")
    with pytest.raises(Cancelled, match="typed confirmation did not match"):
        connect_command.main(["--project", "demo-api", "--managed-service", "--apply"])
    captured = capsys.readouterr()
    assert _SERVICE_PROMPT in captured.out
    assert "type this exact value to continue: demo-api" in captured.out
    assert service.apply_calls == []


def test_bootstrap_wires_connect_ports_and_service(
    repo_root: Path,
    tmp_path: Path,
) -> None:
    context = _context(repo_root, tmp_path)
    ports = bootstrap.build_connect_project_ports(context)
    assert isinstance(ports, ConnectProjectPorts)
    assert isinstance(ports.environment, SbxEnvironmentGateway)
    assert isinstance(ports.settings, SbxSettingsGateway)
    assert isinstance(ports.guest, SbxGuestGateway)
    assert isinstance(ports.ssh, SshConfigAdapter)
    assert isinstance(ports.ssh, SshConfigGateway)
    service = bootstrap.build_connect_project_service(context)
    assert isinstance(service, ConnectProjectService)
    custom = bootstrap.build_connect_project_service(context, ports=ports)
    assert isinstance(custom, ConnectProjectService)
    snapshot = ports.ssh.inspect("demo-api")
    assert snapshot == SshConfigSnapshot(returncode=0, values={})
    assert ["ssh", "-G", "demo-api.sbx"] in context.runner.calls
    assert repository(repo_root).platform().connection.guest_port == 49374
