"""Focused tests for restore/removal services, presentation and thin commands."""

from __future__ import annotations

import ast
import dataclasses
import inspect
import json
import logging
import sys
from collections.abc import Generator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
from typing import Any

import pytest

from sandboxspec import bootstrap
from sandboxspec.adapters.archive_store import ArchiveStore
from sandboxspec.adapters.config_files import ConfigFileHasher
from sandboxspec.adapters.sbx_environment import SbxEnvironmentGateway
from sandboxspec.adapters.sbx_settings import _parse_metadata
from sandboxspec.adapters.state_store import StateStore
from sandboxspec.domain.environment import SandboxInfo
from sandboxspec.domain.errors import (
    BackupError,
    Cancelled,
    ConfigError,
    ConflictError,
    SecurityBlock,
)
from sandboxspec.domain.guardrails import GuardrailFinding
from sandboxspec.domain.network import ComposedRules, PolicyCheck, PolicyPlan
from sandboxspec.domain.operations import (
    Confirmation,
    LockWaitMode,
    UnverifiedBackupAcknowledgement,
)
from sandboxspec.domain.plan import Plan
from sandboxspec.domain.project import (
    BackupIndexEntry,
    Receipt,
    WorkspaceContract,
    WorkspaceGitSpec,
)
from sandboxspec.domain.templates import (
    BootstrapResult,
    GuestCommandResult,
    GuestInfo,
)
from sandboxspec.entrypoints import presentation
from sandboxspec.entrypoints.commands import remove as remove_command
from sandboxspec.entrypoints.commands import restore as restore_command
from sandboxspec.services import project_context as project_context_service
from sandboxspec.services.ports import (
    EnvironmentCreateRequest,
    EnvironmentRemoveRequest,
)
from sandboxspec.services.project_commissioning import ProjectCommissioningPorts
from sandboxspec.services.remove_project import (
    RemovalInspection,
    RemovalPlanData,
    RemovalResult,
    RemoveProjectPorts,
    RemoveProjectService,
)
from sandboxspec.services.restore_project import (
    RestoreBackupSource,
    RestorePlanData,
    RestoreProjectPorts,
    RestoreProjectService,
    RestoreResult,
    RestoreTarget,
)
from tests.fake_runner import FakeRunner, result, settings_payload
from tests.support import load_project_context, repository

_ROOT = Path(__file__).resolve().parents[2] / "src" / "sandboxspec"
_FIXED = datetime(2031, 2, 3, 4, 5, 6, tzinfo=UTC)
_FIXED_TIMESTAMP = "2031-02-03T04:05:06Z"
_FIXED_GUEST_ARCHIVE = str(
    PurePosixPath("/").joinpath("tmp") / "sandboxspec-restore-2031-02-03T040506Z.tar.gz"
)
_SAMPLE = "sk-abcdefghijklmnopqrst"
_RESTORE_NOTE = [
    "Application tests and GUI checks remain required before declaring recovery verified."
]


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


def _sandbox_info(
    name: str = "demo-go",
    *,
    ports: tuple[object, ...] = (),
) -> SandboxInfo:
    return SandboxInfo(
        name=name,
        id="sandbox-id-123",
        agent="opencode",
        state="running",
        detached=True,
        cpus=4,
        memory="8g",
        ports=ports,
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


def _manifest(**overrides: object) -> dict[str, Any]:
    manifest: dict[str, Any] = {
        "schema_version": 1,
        "backup_id": "backup-1",
        "project": "demo-api",
        "workspace_backup": "guest-archive",
        "complete": True,
        "archive": {"path": "backup.tar.gz", "sha256": "e" * 64},
        "sessions": {"count": 1, "ids": ["s1"], "path": "sessions"},
    }
    manifest.update(overrides)
    return manifest


def _entry(
    backup_id: str = "backup-1",
    path: str = "/state/backups/backup-1",
    *,
    restore_test_status: str | None = "not-run",
) -> BackupIndexEntry:
    return BackupIndexEntry(
        backup_id=backup_id,
        project="demo-api",
        path=path,
        created_at="2026-01-01T00:00:00Z",
        complete=True,
        restore_test_status=restore_test_status,
    )


def _unused(*_args: Any, **_kwargs: Any) -> Any:
    raise AssertionError("unexpected port call")


def _restore_ports(
    platform: object,
    state: object,
    archive: object,
    **overrides: Any,
) -> RestoreProjectPorts:
    ports: dict[str, Any] = {
        "load_context": _unused,
        "runner_factory": _unused,
        "commissioning_ports_for": _unused,
        **overrides,
    }
    return RestoreProjectPorts(platform=platform, state=state, archive=archive, **ports)


class _RecordingState:
    def __init__(self, inner: StateStore, events: list[str]) -> None:
        self.inner = inner
        self.events = events

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)

    def now(self) -> str:
        self.events.append("state.now")
        return self.inner.now()

    @contextmanager
    def lock(
        self, name: str, *, wait_mode: LockWaitMode = LockWaitMode.BLOCKING
    ) -> Generator[None, None, None]:
        self.events.append(f"state.lock:{name}")
        try:
            with self.inner.lock(name, wait_mode=wait_mode):
                yield
        finally:
            self.events.append("state.lock.end")

    def journal(self, event: str, details: dict[str, object]) -> None:
        self.events.append(f"state.journal:{event}")
        self.inner.journal(event, details)

    def write_receipt(self, project_name: str, receipt: object) -> Path:
        self.events.append(f"state.write_receipt:{project_name}")
        return self.inner.write_receipt(project_name, receipt)


class _FakeEnvironment:
    def __init__(self, events: list[str], **options: Any) -> None:
        self.events = events
        self.exists = bool(options.get("exists", False))
        self.info = options.get("info") or _sandbox_info()
        self.creation_warnings = list(options.get("creation_warnings") or [])
        self.native_output = str(options.get("native_output", "ENVIRONMENT\n  Name: demo-go"))
        self.find_calls: list[str] = []
        self.plan_calls: list[tuple[object, str]] = []
        self.create_calls: list[EnvironmentCreateRequest] = []
        self.inspect_calls: list[str] = []
        self.remove_calls: list[EnvironmentRemoveRequest] = []

    def find_sandbox(self, name: str) -> dict[str, object] | None:
        self.events.append("environment.find")
        self.find_calls.append(name)
        return {"name": name} if self.exists else None

    def plan_environment(self, files: object, name: str) -> tuple[list[str], str]:
        self.events.append("environment.plan")
        self.plan_calls.append((files, name))
        return ["sbx", "env", "plan", "--name", name], self.native_output

    def create_environment(self, request: EnvironmentCreateRequest) -> list[GuardrailFinding]:
        self.events.append("environment.create")
        self.create_calls.append(request)
        self.exists = True
        return list(self.creation_warnings)

    def inspect_sandbox(self, name: str) -> SandboxInfo:
        self.events.append("environment.inspect")
        self.inspect_calls.append(name)
        return self.info

    def remove_environment(self, request: EnvironmentRemoveRequest) -> None:
        self.events.append("environment.remove")
        self.remove_calls.append(request)
        self.exists = False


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
        self.file_calls: list[object] = []
        self.text_calls: list[str] = []

    def file_sha256(self, path: object) -> str:
        self.events.append("hasher.file")
        self.file_calls.append(path)
        return "a" * 64

    def file_sha256_str(self, text: str) -> str:
        self.events.append("hasher.text")
        self.text_calls.append(text)
        return "b" * 64


class _FakeOpenCode:
    def __init__(self, events: list[str]) -> None:
        self.events = events
        self.write_calls: list[tuple[object, object]] = []

    def write_composed_config(self, path: object, composed: object) -> Path:
        self.events.append("opencode.write")
        self.write_calls.append((path, composed))
        return Path(str(path))


class _FakeGuest:
    def __init__(self, events: list[str]) -> None:
        self.events = events
        self.extract_calls: list[tuple[str, str, Path, str]] = []
        self.import_calls: list[tuple[str, Path]] = []

    def probe(self, sandbox: str) -> GuestInfo:
        self.events.append("guest.probe")
        return _guest_info()

    def run_bootstrap(self, sandbox: str, plan: object) -> BootstrapResult:
        self.events.append("guest.run_bootstrap")
        return BootstrapResult(guest=_guest_info(), checks=[{"argv": "check", "output": "ok"}])

    def deploy_opencode_config(self, sandbox: str, composed_path: object) -> GuestCommandResult:
        self.events.append("guest.deploy")
        return GuestCommandResult(("sbx", "cp"), 0, "", "")

    def extract_archive(
        self,
        sandbox: str,
        workspace: str,
        archive: Path,
        guest_archive: str,
    ) -> None:
        self.events.append("guest.extract")
        self.extract_calls.append((sandbox, workspace, Path(archive), guest_archive))

    def import_sessions(self, sandbox: str, session_dir: object) -> None:
        self.events.append("guest.import")
        self.import_calls.append((sandbox, Path(str(session_dir))))


class _FakePolicy:
    def __init__(self, events: list[str]) -> None:
        self.events = events
        self.rules: list[Any] = []
        self.executed: list[object] = []

    def list_rules(self) -> list[Any]:
        self.events.append("policy.list")
        return list(self.rules)

    def execute(self, operation: object) -> None:
        self.events.append(f"policy.execute:{getattr(operation, 'action', '')}")
        self.executed.append(operation)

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


class _FakeArchive:
    def __init__(self, events: list[str], **options: Any) -> None:
        self.events = events
        self.entry = options.get("entry")
        self.manifest = options.get("manifest")
        self.validate_error = options.get("validate_error")
        self.directory_exists_result = bool(options.get("directory_exists", True))
        self.latest = options.get("latest")
        self.find_calls: list[tuple[object, str]] = []
        self.validate_calls: list[tuple[object, int]] = []
        self.latest_calls: list[tuple[object, str]] = []
        self.directory_calls: list[Path] = []

    def find_backup_entry(self, state: object, backup_id: str) -> BackupIndexEntry | None:
        self.events.append(f"archive.find:{backup_id}")
        self.find_calls.append((state, backup_id))
        return self.entry

    def validate_backup(self, path: object, *, max_uncompressed_gib: int) -> dict[str, Any]:
        self.events.append(f"archive.validate:{max_uncompressed_gib}")
        self.validate_calls.append((path, max_uncompressed_gib))
        if self.validate_error is not None:
            raise self.validate_error
        return dict(self.manifest or {})

    def latest_backup_for_project(
        self, state: object, project_name: str
    ) -> BackupIndexEntry | None:
        self.events.append(f"archive.latest:{project_name}")
        self.latest_calls.append((state, project_name))
        return self.latest

    def directory_exists(self, path: object) -> bool:
        self.events.append(f"archive.dir:{Path(str(path)).name}")
        self.directory_calls.append(Path(str(path)))
        return self.directory_exists_result


def _commissioning_ports(events: list[str], **options: Any) -> SimpleNamespace:
    environment = _FakeEnvironment(events, **options)
    settings = _FakeSettings(events)
    disk = _FakeDisk(events)
    hasher = _FakeHasher(events)
    opencode = _FakeOpenCode(events)
    guest = _FakeGuest(events)
    policy = _FakePolicy(events)
    ports = ProjectCommissioningPorts(
        environment=environment,
        settings=settings,
        policy=policy,
        guest=guest,
        opencode=opencode,
        hasher=hasher,
        disk=disk,
    )
    return SimpleNamespace(
        ports=ports,
        environment=environment,
        settings=settings,
        policy=policy,
        guest=guest,
        opencode=opencode,
        hasher=hasher,
        disk=disk,
    )


def _restore_context(
    repo_root: Path,
    tmp_path: Path,
    events: list[str],
    **options: Any,
) -> tuple[StateStore, object]:
    base_state = StateStore(tmp_path / "state", clock=lambda: _FIXED)
    context = load_project_context("demo-go", root=repo_root, state=base_state, runner=FakeRunner())
    context.composed = ComposedRules()
    context.mode = str(options.get("mode", "warn"))
    context_warnings = options.get("context_warnings")
    if context_warnings is not None:
        context.warnings = list(context_warnings)
    context.state = _RecordingState(base_state, events)
    return base_state, context


def _restore_setup(
    repo_root: Path,
    tmp_path: Path,
    events: list[str],
    **options: Any,
) -> SimpleNamespace:
    manifest = options.get("manifest")
    entry = options.get("entry")
    exists = bool(options.get("exists", False))
    info_ports = options.get("info_ports", ())
    creation_warnings = options.get("creation_warnings")
    directory_exists = bool(options.get("directory_exists", True))
    base_state, context = _restore_context(repo_root, tmp_path, events, **options)
    selected_entry = entry if entry is not None else _entry()
    selected_manifest = manifest if manifest is not None else _manifest()
    archive = _FakeArchive(
        events,
        entry=selected_entry,
        manifest=selected_manifest,
        directory_exists=directory_exists,
    )
    runner = FakeRunner(lambda argv, _kwargs: result(argv))
    context.runner = runner
    loader_calls: list[tuple[object, ...]] = []

    def load_context(
        project_name: str,
        *,
        root: Path,
        state: object,
        runner: object,
        project_root: Path | None = None,
    ) -> object:
        events.append("context.load")
        loader_calls.append((project_name, root, state, runner, project_root))
        return context

    factory_calls: list[bool] = []

    def runner_factory() -> FakeRunner:
        events.append("runner.factory")
        factory_calls.append(True)
        return runner

    info = _sandbox_info("demo-go", ports=info_ports)
    commissioning = _commissioning_ports(
        events,
        exists=exists,
        info=info,
        creation_warnings=creation_warnings,
    )
    commissioned_for: list[object] = []

    def commissioning_ports_for(active: object) -> ProjectCommissioningPorts:
        events.append("commissioning.ports")
        commissioned_for.append(active)
        return commissioning.ports

    service = RestoreProjectService(
        RestoreProjectPorts(
            platform=repository(repo_root).platform(),
            state=context.state,
            archive=archive,
            load_context=load_context,
            runner_factory=runner_factory,
            commissioning_ports_for=commissioning_ports_for,
        )
    )
    return SimpleNamespace(
        base_state=base_state,
        state=context.state,
        platform=repository(repo_root).platform(),
        context=context,
        archive=archive,
        service=service,
        entry=selected_entry,
        manifest=selected_manifest,
        runner=runner,
        loader_calls=loader_calls,
        factory_calls=factory_calls,
        commissioning=commissioning,
        commissioned_for=commissioned_for,
    )


def _remove_setup(
    repo_root: Path,
    tmp_path: Path,
    events: list[str],
    **options: Any,
) -> SimpleNamespace:
    exists = bool(options.get("exists", True))
    info = options.get("info")
    latest = options.get("latest")
    validate_error = options.get("validate_error")
    mode = str(options.get("mode", "warn"))
    base_state = StateStore(tmp_path / "state", clock=lambda: _FIXED)
    context = load_project_context(
        "demo-api", root=repo_root, state=base_state, runner=FakeRunner()
    )
    context.mode = mode
    context.state = _RecordingState(base_state, events)
    environment = _FakeEnvironment(
        events,
        exists=exists,
        info=info if info is not None else _sandbox_info("demo-api"),
    )
    archive = _FakeArchive(
        events,
        latest=latest,
        validate_error=validate_error,
    )
    hasher = _FakeHasher(events)
    service = RemoveProjectService(
        RemoveProjectPorts(
            environment=environment,
            archive=archive,
            hasher=hasher,
        )
    )
    return SimpleNamespace(
        base_state=base_state,
        state=context.state,
        context=context,
        environment=environment,
        archive=archive,
        hasher=hasher,
        service=service,
    )


class _StubRestoreService:
    def __init__(
        self,
        events: list[str],
        *,
        source: object,
        data: object,
        result_obj: object,
    ) -> None:
        self.events = events
        self.source = source
        self.data = data
        self.result_obj = result_obj
        self.backup_id: str | None = None
        self.plan_calls: list[tuple[object, object]] = []
        self.restore_calls: list[object] = []

    def prepare_backup(self, backup_id: str) -> object:
        self.events.append("prepare")
        self.backup_id = backup_id
        return self.source

    def plan(self, active_source: object, target: object) -> object:
        self.events.append("plan")
        self.plan_calls.append((active_source, target))
        return self.data

    def restore(self, active_data: object) -> object:
        self.events.append("restore")
        self.restore_calls.append(active_data)
        return self.result_obj


class _BuilderRecorder:
    def __init__(self, events: list[str], service: object) -> None:
        self.events = events
        self.service = service
        self.calls: list[dict[str, object]] = []

    def __call__(self, **kwargs: object) -> object:
        self.events.append("build")
        self.calls.append(kwargs)
        return self.service


class _TargetResolver:
    def __init__(self, events: list[str], target: object) -> None:
        self.events = events
        self.target = target
        self.calls: list[str] = []

    def __call__(self, name: str) -> object:
        self.events.append("resolve")
        self.calls.append(name)
        return self.target


class _ContextRecorder:
    def __init__(self, events: list[str], context: object) -> None:
        self.events = events
        self.context = context
        self.calls: list[str] = []

    def __call__(self, name: str) -> object:
        self.events.append("context")
        self.calls.append(name)
        return self.context


class _PositionalRecorder:
    def __init__(self, events: list[str], event: str, result_value: object) -> None:
        self.events = events
        self.event = event
        self.result_value = result_value
        self.calls: list[object] = []

    def __call__(self, value: object) -> object:
        self.events.append(self.event)
        self.calls.append(value)
        return self.result_value


class _PrintPlanRecorder:
    def __init__(self, events: list[str]) -> None:
        self.events = events
        self.calls: list[tuple[str, str, str | None]] = []

    def __call__(self, title: str, body: str, *, digest: str | None = None) -> None:
        self.events.append("print")
        self.calls.append((title, body, digest))


class _ConfirmRecorder:
    def __init__(self, events: list[str]) -> None:
        self.events = events
        self.calls: list[dict[str, object]] = []

    def __call__(self, **kwargs: object) -> None:
        self.events.append("confirm")
        self.calls.append(kwargs)


def _noop_runner_factory() -> FakeRunner:
    return FakeRunner()


class _StubRemoveService:
    def __init__(self, events: list[str], **options: Any) -> None:
        self.events = events
        self.context = options["context"]
        self.inspection = options["inspection"]
        self.data = options["data"]
        self.result_obj = options["result_obj"]
        self.fail_gate = bool(options.get("fail_gate", True))
        self.plan_calls: list[tuple[object, object, UnverifiedBackupAcknowledgement]] = []
        self.remove_calls: list[tuple[object, object]] = []

    def inspect(self, active: object) -> object:
        self.events.append("inspect")
        assert active is self.context
        return self.inspection

    def plan(
        self,
        active_context: object,
        active_inspection: object,
        *,
        acknowledgement: UnverifiedBackupAcknowledgement,
    ) -> object:
        self.events.append("plan")
        self.plan_calls.append((active_context, active_inspection, acknowledgement))
        if self.fail_gate:
            raise SecurityBlock("gate")
        return self.data

    def remove(self, active_context: object, active_data: object) -> object:
        self.events.append("remove")
        self.remove_calls.append((active_context, active_data))
        return self.result_obj


def test_restore_remove_import_boundaries_and_no_private_project_access() -> None:
    for relative in ("services/restore_project.py", "services/remove_project.py"):
        imports = _imports(_ROOT / relative)
        sandbox_imports = {name for name in imports if name.startswith("sandboxspec.")}
        assert sandbox_imports, relative
        for name in sandbox_imports:
            assert name.split(".")[1] in {"domain", "services"}, (relative, name)
        external = imports - sandbox_imports
        assert all(
            name == "__future__" or name.split(".", 1)[0] in sys.stdlib_module_names
            for name in external
        ), relative

    for relative in (
        "entrypoints/commands/restore.py",
        "entrypoints/commands/remove.py",
    ):
        imports = _imports(_ROOT / relative)
        sandbox_imports = {name for name in imports if name.startswith("sandboxspec.")}
        assert sandbox_imports, relative
        allowed = {"bootstrap", "domain", "entrypoints"}
        if relative == "entrypoints/commands/restore.py":
            allowed.add("services")
            assert "sandboxspec.services.restore_project" in sandbox_imports
        else:
            assert not any(name.startswith("sandboxspec.services") for name in sandbox_imports)
        for name in sandbox_imports:
            assert name.split(".")[1] in allowed, (relative, name)
        assert "sandboxspec.bootstrap" in sandbox_imports
        assert "sandboxspec.entrypoints" in imports
        text = (_ROOT / relative).read_text(encoding="utf-8")
        assert "Sbx" not in text
        assert "ReceiptService" not in text
        assert "recovery" not in text

    presentation_imports = _imports(_ROOT / "entrypoints" / "presentation.py")
    assert not any(
        name.startswith(
            (
                "sandboxspec.adapters",
                "sandboxspec.config",
                "sandboxspec.services",
            )
        )
        for name in presentation_imports
    )
    for path in sorted(_ROOT.rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        assert "project_model._" not in source, path
        assert "noqa: SLF001" not in source, path


def test_archive_store_find_backup_entry_and_directory_exists(tmp_path: Path) -> None:
    state = StateStore(tmp_path / "state")
    archive = ArchiveStore()
    assert archive.find_backup_entry(state, "missing") is None
    directory = tmp_path / "backup"
    directory.mkdir()
    entry = _entry(path=str(directory))
    archive.record_backup_index(state, entry)
    assert archive.find_backup_entry(state, "backup-1") == entry
    assert archive.find_backup_entry(state, "missing") is None
    assert archive.directory_exists(directory) is True
    assert archive.directory_exists(tmp_path / "missing") is False


def test_restore_prepare_backup_lookup_validation_and_host_skipped(
    repo_root: Path, tmp_path: Path
) -> None:
    events: list[str] = []
    state = StateStore(tmp_path / "state")
    platform = repository(repo_root).platform()

    missing = _FakeArchive(events, entry=None)
    service = RestoreProjectService(_restore_ports(platform, state, missing))
    with pytest.raises(ConflictError, match="backup is not in the local index: missing"):
        service.prepare_backup("missing")
    assert missing.validate_calls == []

    host_entry = _entry("host-backup-1", str(tmp_path / "backups" / "host-backup-1"))
    host_manifest = {
        "schema_version": 1,
        "backup_id": "host-backup-1",
        "project": "host-api",
        "workspace_backup": "host-skipped",
        "complete": True,
        "archive": None,
        "categories_included": ["sessions", "configuration"],
    }
    host_archive = _FakeArchive(events, entry=host_entry, manifest=host_manifest)
    service = RestoreProjectService(_restore_ports(platform, state, host_archive))
    with pytest.raises(SecurityBlock) as blocked:
        service.prepare_backup("host-backup-1")
    assert str(blocked.value) == (
        "restore is not available for host-skipped backups: no source archive exists; "
        "restore source from the host repository or VCS and restore only mountless backups"
    )
    assert host_archive.validate_calls == [(host_entry.path, 5)]

    guest_entry = _entry()
    guest_manifest = _manifest()
    guest_archive = _FakeArchive(events, entry=guest_entry, manifest=guest_manifest)
    service = RestoreProjectService(_restore_ports(platform, state, guest_archive))
    source = service.prepare_backup("backup-1")
    assert source == RestoreBackupSource(
        backup_id="backup-1", entry=guest_entry, manifest=guest_manifest
    )
    assert guest_archive.validate_calls == [(guest_entry.path, 5)]


def test_restore_prepare_backup_propagates_validation_errors(
    repo_root: Path, tmp_path: Path
) -> None:
    events: list[str] = []
    state = StateStore(tmp_path / "state")
    platform = repository(repo_root).platform()
    entry = _entry()
    archive = _FakeArchive(events, entry=entry, validate_error=BackupError("bad archive"))
    service = RestoreProjectService(_restore_ports(platform, state, archive))
    with pytest.raises(BackupError, match="bad archive"):
        service.prepare_backup("backup-1")
    assert archive.validate_calls == [(entry.path, 5)]


def test_restore_plan_refuses_same_name_before_loading_target(
    repo_root: Path, tmp_path: Path
) -> None:
    events: list[str] = []
    setup = _restore_setup(repo_root, tmp_path, events)
    source = RestoreBackupSource(
        backup_id="backup-1",
        entry=setup.entry,
        manifest=_manifest(project="demo-go"),
    )
    with pytest.raises(SecurityBlock, match="restore must target a different project name in v1"):
        setup.service.plan(source, RestoreTarget("demo-go", repo_root, None))
    assert setup.loader_calls == []
    assert setup.factory_calls == []


def test_restore_plan_wraps_app_error_target_context_with_cause_and_redacted_log(
    repo_root: Path,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    events: list[str] = []
    state = StateStore(tmp_path / "state")
    platform = repository(repo_root).platform()
    cause = ConfigError(f"invalid target composition {_SAMPLE}")
    runner = FakeRunner()
    loader_calls: list[tuple[object, ...]] = []
    factory_calls: list[bool] = []

    def fail_loader(
        project_name: str,
        *,
        root: Path,
        state: object,
        runner: object,
        project_root: Path | None = None,
    ) -> object:
        loader_calls.append((project_name, root, state, runner, project_root))
        raise cause

    def runner_factory() -> FakeRunner:
        factory_calls.append(True)
        return runner

    service = RestoreProjectService(
        _restore_ports(
            platform,
            state,
            _FakeArchive(events),
            load_context=fail_loader,
            runner_factory=runner_factory,
        )
    )
    source = RestoreBackupSource("backup-1", _entry(), _manifest())
    with (
        caplog.at_level(logging.INFO, logger="sandboxspec.services.restore_project"),
        pytest.raises(
            ConflictError,
            match="target project composition does not exist or is invalid: demo-go",
        ) as exc_info,
    ):
        service.plan(
            source,
            RestoreTarget("demo-go", Path("/catalog"), Path("/project")),
        )
    assert exc_info.value.__cause__ is cause
    assert str(exc_info.value) == (
        "target project composition does not exist or is invalid: demo-go; "
        "create projects/<name>.yaml or .sandbox/sandbox.yaml explicitly first"
    )
    assert loader_calls == [("demo-go", Path("/catalog"), state, runner, Path("/project"))]
    assert factory_calls == [True]
    messages = [
        record.getMessage()
        for record in caplog.records
        if record.name == "sandboxspec.services.restore_project"
        and "restore target context unavailable" in record.getMessage()
    ]
    assert len(messages) == 1
    assert messages[0].startswith("restore target context unavailable: project=demo-go error=")
    assert _SAMPLE not in messages[0]
    assert "<redacted>" in messages[0]


def test_restore_plan_propagates_non_app_error_target_context(
    repo_root: Path, tmp_path: Path
) -> None:
    events: list[str] = []
    state = StateStore(tmp_path / "state")
    platform = repository(repo_root).platform()
    cause = RuntimeError("unexpected loader failure")

    def fail_loader(*_args: object, **_kwargs: object) -> object:
        raise cause

    service = RestoreProjectService(
        _restore_ports(
            platform,
            state,
            _FakeArchive(events),
            load_context=fail_loader,
            runner_factory=FakeRunner,
        )
    )
    source = RestoreBackupSource("backup-1", _entry(), _manifest())
    with pytest.raises(RuntimeError) as exc_info:
        service.plan(source, RestoreTarget("demo-go", repo_root, None))
    assert exc_info.value is cause


def test_restore_plan_collects_plan_fields_and_order(
    repo_root: Path,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    events: list[str] = []
    setup = _restore_setup(repo_root, tmp_path, events)
    source = setup.service.prepare_backup("backup-1")
    with caplog.at_level(logging.INFO, logger="sandboxspec.services.restore_project"):
        data = setup.service.plan(source, RestoreTarget("demo-go", repo_root, None))
    assert isinstance(data, RestorePlanData)
    assert data.backup_id == "backup-1"
    assert data.source_project == "demo-api"
    assert data.target_name == "demo-go"
    assert data.target_workspace == "/home/agent/workspace/demo-go"
    assert data.entry is setup.entry
    assert data.entry_path == setup.entry.path
    assert data.native_output == "ENVIRONMENT\n  Name: demo-go"
    assert data.archive_sha256 == "e" * 64
    assert data.manifest == setup.manifest
    assert data.context is setup.context
    assert data.commissioning_ports is setup.commissioning.ports
    assert setup.loader_calls == [("demo-go", repo_root, setup.state, setup.runner, None)]
    assert setup.factory_calls == [True]
    assert setup.commissioned_for == [setup.context]
    assert setup.commissioning.environment.find_calls == ["demo-go"]
    assert setup.commissioning.environment.plan_calls == [(setup.context.files, "demo-go")]
    messages = [
        record.getMessage()
        for record in caplog.records
        if record.name == "sandboxspec.services.restore_project"
        and "restore requested" in record.getMessage()
    ]
    assert messages == [
        "restore requested: backup=backup-1 source_project=demo-api target_project=demo-go"
    ]


def test_restore_plan_rejects_host_target_and_existing_sandbox(
    repo_root: Path, tmp_path: Path
) -> None:
    events: list[str] = []
    setup = _restore_setup(repo_root, tmp_path, events)
    host_root = (tmp_path / "host-root").resolve()
    host_root.mkdir()
    setup.context.project = dataclasses.replace(
        setup.context.project,
        workspace=WorkspaceContract(
            mount="host",
            directory=str(host_root),
            git=WorkspaceGitSpec(mode="existing"),
        ),
    )
    source = RestoreBackupSource("backup-1", setup.entry, setup.manifest)
    with pytest.raises(SecurityBlock, match="restore target has a host-mounted workspace"):
        setup.service.plan(source, RestoreTarget("demo-go", repo_root, None))
    assert setup.commissioned_for == []

    events.clear()
    existing = _restore_setup(repo_root, tmp_path, events, exists=True)
    with pytest.raises(ConflictError, match="target sandbox already exists: demo-go"):
        existing.service.plan(
            RestoreBackupSource("backup-1", existing.entry, existing.manifest),
            RestoreTarget("demo-go", repo_root, None),
        )
    assert existing.commissioning.environment.plan_calls == []


def test_restore_plan_preserves_legacy_non_mapping_archive_behavior(
    repo_root: Path, tmp_path: Path
) -> None:
    events: list[str] = []
    setup = _restore_setup(repo_root, tmp_path, events, manifest=_manifest(archive=None))
    source = RestoreBackupSource("backup-1", setup.entry, setup.manifest)
    with pytest.raises(AttributeError):
        setup.service.plan(source, RestoreTarget("demo-go", repo_root, None))


def _run_restore_success(
    repo_root: Path,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> SimpleNamespace:
    events: list[str] = []
    context_warnings = [GuardrailFinding("S02", "workspace", "context finding", "context")]
    creation_warnings = [GuardrailFinding("S03", "ports", "creation finding", "create")]
    setup = _restore_setup(
        repo_root,
        tmp_path,
        events,
        context_warnings=context_warnings,
        creation_warnings=creation_warnings,
        info_ports=("0.0.0.0:8080->8080/tcp4",),
    )
    data = setup.service.plan(
        setup.service.prepare_backup("backup-1"),
        RestoreTarget("demo-go", repo_root, None),
    )
    events.clear()
    with caplog.at_level(logging.INFO, logger="sandboxspec.services.restore_project"):
        restored = setup.service.restore(data)
    return SimpleNamespace(events=events, setup=setup, restored=restored)


def test_restore_service_full_success_order_and_calls(
    repo_root: Path,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    run = _run_restore_success(repo_root, tmp_path, caplog)
    setup = run.setup
    assert run.restored == RestoreResult(
        backup_id="backup-1",
        target_name="demo-go",
        sandbox_id="sandbox-id-123",
    )
    assert run.events == [
        "settings.load",
        "disk.free",
        "state.lock:project-demo-go",
        "environment.create",
        "environment.inspect",
        "policy.list",
        "policy.list",
        "policy.list",
        "guest.probe",
        "guest.run_bootstrap",
        "opencode.write",
        "guest.deploy",
        "state.now",
        "guest.extract",
        "archive.dir:sessions",
        "guest.import",
        "state.now",
        "hasher.file",
        "hasher.text",
        "hasher.text",
        "hasher.text",
        "state.write_receipt:demo-go",
        "state.journal:restore.complete",
        "state.lock.end",
    ]
    assert setup.commissioning.environment.inspect_calls == ["demo-go"]
    assert setup.commissioning.environment.create_calls == [
        EnvironmentCreateRequest(
            files=setup.context.files,
            name="demo-go",
            confirmation=Confirmation.CONFIRMED,
            mode="warn",
            workspace=setup.context.project.workspace,
        )
    ]
    assert setup.commissioning.policy.executed == []
    assert setup.commissioning.guest.extract_calls == [
        (
            "demo-go",
            "/home/agent/workspace/demo-go",
            Path(setup.entry.path) / "backup.tar.gz",
            _FIXED_GUEST_ARCHIVE,
        )
    ]
    assert setup.commissioning.guest.import_calls == [
        ("demo-go", Path(setup.entry.path) / "sessions")
    ]
    assert setup.archive.directory_calls == [Path(setup.entry.path) / "sessions"]
    assert setup.commissioning.hasher.file_calls == [Path(repo_root) / "projects" / "demo-go.yaml"]
    assert len(setup.commissioning.hasher.text_calls) == 3


def test_restore_service_full_success_receipt_journal_and_log(
    repo_root: Path,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    run = _run_restore_success(repo_root, tmp_path, caplog)
    setup = run.setup
    receipt = setup.base_state.read_receipt("demo-go")
    assert receipt is not None
    receipt_data = receipt.to_dict()
    assert receipt_data["status"] == "restored-unverified"
    # restore still writes an incomplete receipt without these fields.
    for missing in ("policy", "connection", "inference", "opencode"):
        assert missing not in receipt_data
    assert receipt_data["restore"] == {
        "backup_id": "backup-1",
        "source_project": "demo-api",
        "archive_sha256": "e" * 64,
        "session_count": 1,
    }
    assert receipt_data["sandbox"] == {
        "name": "demo-go",
        "id": "sandbox-id-123",
    }
    assert receipt_data["accepted_warnings"] == [
        {"code": "S02", "field": "workspace", "source": "context"},
        {"code": "S03", "field": "ports", "source": "create"},
        {"code": "S05", "field": "ports", "source": ""},
    ]
    assert receipt_data["updated_at"] == _FIXED_TIMESTAMP
    assert receipt_data["notes"] == _RESTORE_NOTE
    assert receipt_data["config_hashes"]["project"] == "a" * 64
    assert receipt_data["config_hashes"]["opencode"] == "b" * 64
    journal_path = setup.base_state.path("journal", "operations.jsonl")
    last_event = json.loads(journal_path.read_text(encoding="utf-8").splitlines()[-1])
    assert last_event == {
        "at": _FIXED_TIMESTAMP,
        "event": "restore.complete",
        "details": {
            "project": "demo-go",
            "backup_id": "backup-1",
            "sandbox_id": "sandbox-id-123",
        },
    }
    messages = [
        record.getMessage()
        for record in caplog.records
        if record.name == "sandboxspec.services.restore_project"
        and "restored backup" in record.getMessage()
    ]
    assert messages == [
        "restored backup: backup_id=backup-1 project=demo-go sandbox_id=sandbox-id-123"
    ]


@pytest.mark.parametrize(
    ("session_count", "directory_exists", "expect_directory_check"),
    [(0, 1, 0), (1, 0, 1)],
    ids=["zero-sessions", "missing-session-dir"],
)
def test_restore_service_extract_and_conditional_session_import(
    repo_root: Path,
    tmp_path: Path,
    session_count: int,
    directory_exists: int,
    expect_directory_check: int,
) -> None:
    events: list[str] = []
    manifest = _manifest(
        sessions={
            "count": session_count,
            "ids": ["s1"] if session_count else [],
            "path": "sessions" if session_count else None,
        }
    )
    setup = _restore_setup(
        repo_root,
        tmp_path,
        events,
        manifest=manifest,
        directory_exists=bool(directory_exists),
    )
    data = setup.service.plan(
        setup.service.prepare_backup("backup-1"),
        RestoreTarget("demo-go", repo_root, None),
    )
    events.clear()
    restored = setup.service.restore(data)
    assert restored.sandbox_id == "sandbox-id-123"
    assert len(setup.commissioning.guest.extract_calls) == 1
    assert setup.commissioning.guest.extract_calls[0][3] == _FIXED_GUEST_ARCHIVE
    assert setup.commissioning.guest.import_calls == []
    if expect_directory_check:
        assert setup.archive.directory_calls == [Path(setup.entry.path) / "sessions"]
    else:
        assert setup.archive.directory_calls == []
    assert "guest.import" not in events


def test_restore_service_policy_conflict_blocks_before_apply_bootstrap_or_extract(
    repo_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[str] = []
    setup = _restore_setup(repo_root, tmp_path, events)
    data = setup.service.plan(
        setup.service.prepare_backup("backup-1"),
        RestoreTarget("demo-go", repo_root, None),
    )
    events.clear()

    def conflicting_plan(context: object, native: object) -> PolicyPlan:
        return PolicyPlan(
            sandbox="demo-go",
            conflicts=["conflict one", "conflict two"],
        )

    monkeypatch.setattr(project_context_service, "policy_plan", conflicting_plan)
    with pytest.raises(ConflictError) as exc_info:
        setup.service.restore(data)
    assert str(exc_info.value) == "conflict one; conflict two"
    assert events == [
        "settings.load",
        "disk.free",
        "state.lock:project-demo-go",
        "environment.create",
        "environment.inspect",
        "policy.list",
        "state.lock.end",
    ]
    assert setup.commissioning.policy.executed == []
    assert setup.commissioning.guest.extract_calls == []
    assert setup.base_state.read_receipt("demo-go") is None


def test_restore_and_remove_services_take_no_confirmed_flag() -> None:
    restore_params = list(inspect.signature(RestoreProjectService.restore).parameters)
    remove_params = list(inspect.signature(RemoveProjectService.remove).parameters)
    assert restore_params == ["self", "data"]
    assert remove_params == ["self", "context", "data"]
    assert "confirmed" not in restore_params
    assert "confirmed" not in remove_params


def test_remove_service_inspect_requires_existing_sandbox_and_returns_warnings(
    repo_root: Path, tmp_path: Path
) -> None:
    events: list[str] = []
    missing = _remove_setup(repo_root, tmp_path, events, exists=False)
    with pytest.raises(ConflictError, match="sandbox 'demo-api' does not exist"):
        missing.service.inspect(missing.context)
    assert missing.environment.find_calls == ["demo-api"]
    assert missing.environment.inspect_calls == []

    events.clear()
    info = _sandbox_info("demo-api", ports=("0.0.0.0:8080->8080/tcp4",))
    setup = _remove_setup(repo_root, tmp_path, events, info=info)
    inspection = setup.service.inspect(setup.context)
    assert isinstance(inspection, RemovalInspection)
    assert inspection.name == "demo-api"
    assert inspection.sandbox == info
    assert [finding.code for finding in inspection.warnings] == ["S05"]
    assert inspection.warnings[0].field == "ports"
    assert setup.environment.inspect_calls == ["demo-api"]


def test_remove_service_plan_missing_backup_gate_and_override(
    repo_root: Path, tmp_path: Path
) -> None:
    events: list[str] = []
    setup = _remove_setup(repo_root, tmp_path, events, latest=None)
    inspection = setup.service.inspect(setup.context)
    with pytest.raises(SecurityBlock) as blocked:
        setup.service.plan(
            setup.context,
            inspection,
            acknowledgement=UnverifiedBackupAcknowledgement.NOT_ACKNOWLEDGED,
        )
    assert str(blocked.value) == (
        "removal is blocked by backup safety:\n- no complete backup is registered for this project"
    )
    assert setup.archive.validate_calls == []
    override = setup.service.plan(
        setup.context, inspection, acknowledgement=UnverifiedBackupAcknowledgement.ACKNOWLEDGED
    )
    assert override == RemovalPlanData(
        name="demo-api",
        sandbox=inspection.sandbox,
        latest=None,
        warnings=["no complete backup is registered for this project"],
        host_workspace=None,
    )


@pytest.mark.parametrize(
    "error",
    [
        BackupError(f"invalid manifest {_SAMPLE}"),
        OSError(f"io error {_SAMPLE}"),
    ],
    ids=["backup-error", "os-error"],
)
def test_remove_service_plan_logs_redacted_validation_warning_and_gates(
    repo_root: Path,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    error: Exception,
) -> None:
    events: list[str] = []
    latest = _entry(restore_test_status="passed")
    setup = _remove_setup(repo_root, tmp_path, events, latest=latest, validate_error=error)
    inspection = setup.service.inspect(setup.context)
    with (
        caplog.at_level(logging.WARNING, logger="sandboxspec.services.remove_project"),
        pytest.raises(SecurityBlock) as blocked,
    ):
        setup.service.plan(
            setup.context,
            inspection,
            acknowledgement=UnverifiedBackupAcknowledgement.NOT_ACKNOWLEDGED,
        )
    expected_warning = f"latest backup failed validation: {error}"
    assert str(blocked.value) == (f"removal is blocked by backup safety:\n- {expected_warning}")
    assert setup.archive.latest_calls == [(setup.state, "demo-api")]
    assert setup.archive.validate_calls == [(latest.path, 5)]
    records = [
        record
        for record in caplog.records
        if record.name == "sandboxspec.services.remove_project"
        and record.levelno == logging.WARNING
    ]
    assert len(records) == 1
    message = records[0].getMessage()
    assert message.startswith("latest backup validation failed: project=demo-api error=")
    assert "<redacted>" in message
    assert _SAMPLE not in message
    assert _SAMPLE in expected_warning


def test_remove_service_plan_restore_status_gate_and_host_workspace(
    repo_root: Path, tmp_path: Path
) -> None:
    events: list[str] = []
    latest = _entry(restore_test_status="not-run")
    setup = _remove_setup(repo_root, tmp_path, events, latest=latest)
    host_root = (tmp_path / "host-api").resolve()
    host_root.mkdir()
    setup.context.project = dataclasses.replace(
        setup.context.project,
        workspace=WorkspaceContract(
            mount="host",
            directory=str(host_root),
            git=WorkspaceGitSpec(mode="existing"),
        ),
    )
    inspection = RemovalInspection(name="demo-api", sandbox=_sandbox_info("demo-api"), warnings=[])
    with pytest.raises(SecurityBlock) as blocked:
        setup.service.plan(
            setup.context,
            inspection,
            acknowledgement=UnverifiedBackupAcknowledgement.NOT_ACKNOWLEDGED,
        )
    assert str(blocked.value) == (
        "removal is blocked by backup safety:\n- latest backup has not passed a restore test"
    )
    data = setup.service.plan(
        setup.context, inspection, acknowledgement=UnverifiedBackupAcknowledgement.ACKNOWLEDGED
    )
    assert data == RemovalPlanData(
        name="demo-api",
        sandbox=inspection.sandbox,
        latest=latest,
        warnings=["latest backup has not passed a restore test"],
        host_workspace=str(host_root),
    )
    assert setup.archive.validate_calls[-1] == (latest.path, 5)


def test_remove_service_plan_passed_latest_allows_without_override(
    repo_root: Path, tmp_path: Path
) -> None:
    events: list[str] = []
    latest = _entry(restore_test_status="passed")
    setup = _remove_setup(repo_root, tmp_path, events, latest=latest)
    inspection = RemovalInspection(name="demo-api", sandbox=_sandbox_info("demo-api"), warnings=[])
    data = setup.service.plan(
        setup.context, inspection, acknowledgement=UnverifiedBackupAcknowledgement.NOT_ACKNOWLEDGED
    )
    assert data == RemovalPlanData(
        name="demo-api",
        sandbox=inspection.sandbox,
        latest=latest,
        warnings=[],
        host_workspace=None,
    )


def test_remove_service_remove_native_receipt_journal_and_no_output(
    repo_root: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    events: list[str] = []
    setup = _remove_setup(repo_root, tmp_path, events)
    setup.context.receipt = Receipt.from_dict(
        {
            "schema_version": 1,
            "project": "demo-api",
            "status": "commissioned",
            "updated_at": "2026-01-01T00:00:00Z",
            "sandbox": {"name": "demo-api", "id": "old-id"},
            "last_backup": {"backup_id": "backup-1"},
        }
    )
    data = RemovalPlanData(
        name="demo-api",
        sandbox=setup.environment.info,
        latest=None,
        warnings=[],
        host_workspace=None,
    )
    events.clear()
    removed = setup.service.remove(setup.context, data)
    assert removed == RemovalResult(project="demo-api", sandbox_id="sandbox-id-123")
    assert setup.environment.remove_calls == [
        EnvironmentRemoveRequest(
            files=setup.context.files,
            name="demo-api",
            confirmation=Confirmation.CONFIRMED,
        )
    ]
    assert events == [
        "environment.remove",
        "state.now",
        "state.write_receipt:demo-api",
        "state.journal:remove.complete",
    ]
    assert capsys.readouterr().out == ""
    receipt = setup.base_state.read_receipt("demo-api")
    assert receipt is not None
    receipt_data = receipt.to_dict()
    assert receipt_data["status"] == "removed"
    assert receipt_data["removed_at"] == _FIXED_TIMESTAMP
    assert receipt_data["updated_at"] == "2026-01-01T00:00:00Z"
    assert receipt_data["sandbox"] == {
        "name": "demo-api",
        "id": "sandbox-id-123",
    }
    assert receipt_data["last_backup"] == {"backup_id": "backup-1"}
    journal_path = setup.base_state.path("journal", "operations.jsonl")
    last_event = json.loads(journal_path.read_text(encoding="utf-8").splitlines()[-1])
    assert last_event == {
        "at": _FIXED_TIMESTAMP,
        "event": "remove.complete",
        "details": {"project": "demo-api", "sandbox_id": "sandbox-id-123"},
    }


def test_presentation_build_restore_plan_exact_body_and_digest() -> None:
    entry = _entry(path="/state/backups/backup-1")
    view = SimpleNamespace(
        backup_id="backup-1",
        source_project="demo-api",
        target_name="restore-target",
        target_workspace="/home/agent/workspace/restore-target",
        entry=entry,
        native_output="ENVIRONMENT\n  Name: restore-target",
        archive_sha256="e" * 64,
    )
    lines = [
        "Restore backup backup-1",
        "Source project: demo-api",
        "Target project: restore-target",
        "Target workspace: /home/agent/workspace/restore-target",
        "Archive: /state/backups/backup-1/backup.tar.gz",
        "Native target environment plan:",
        "ENVIRONMENT\n  Name: restore-target",
        "",
        "Restore re-applies current trusted policy and configuration, not old policy.",
        "Archived files are validated on the host and extracted only inside the guest workspace.",
    ]
    plan = presentation.build_restore_plan(view)
    expected = Plan.build(
        "Restore plan",
        lines,
        "backup-1",
        "restore-target",
        "ENVIRONMENT\n  Name: restore-target",
        "e" * 64,
    )
    assert plan == expected
    assert plan.title == "Restore plan"
    assert plan.body == "\n".join(lines)
    empty = presentation.build_restore_plan(SimpleNamespace(**{**vars(view), "native_output": ""}))
    assert "Native target environment plan:\n(no output)\n" in empty.body


def test_presentation_build_remove_plan_exact_body_digest_and_optional_lines() -> None:
    sandbox = _sandbox_info("demo-api")
    latest = _entry(restore_test_status="passed")
    view = SimpleNamespace(
        name="demo-api",
        sandbox=sandbox,
        latest=latest,
        warnings=["latest backup has not passed a restore test"],
        host_workspace="/host/demo-api",
    )
    lines = [
        "Removal plan for demo-api",
        "  Native identity: demo-api (sandbox-id-123), state running",
        "  Latest backup: backup-1",
        "  Override: latest backup has not passed a restore test",
        "  Host workspace: /host/demo-api (not modified or deleted)",
        "  Native commands: sbx stop NAME; sbx env rm --name NAME <explicit files>",
        "  Global credential bindings are not pruned automatically.",
    ]
    plan = presentation.build_remove_plan(view)
    expected = Plan.build(
        "Removal plan",
        lines,
        "demo-api",
        sandbox.id,
        str(latest),
    )
    assert plan == expected
    assert plan.title == "Removal plan"
    assert plan.body == "\n".join(lines)

    none_view = SimpleNamespace(
        name="demo-api",
        sandbox=sandbox,
        latest=None,
        warnings=[],
        host_workspace=None,
    )
    none_lines = [
        "Removal plan for demo-api",
        "  Native identity: demo-api (sandbox-id-123), state running",
        "  Latest backup: NONE",
        "  Backup: complete manifest present; restore-test status must still be reviewed",
        "  Native commands: sbx stop NAME; sbx env rm --name NAME <explicit files>",
        "  Global credential bindings are not pruned automatically.",
    ]
    none_plan = presentation.build_remove_plan(none_view)
    assert none_plan == Plan.build(
        "Removal plan",
        none_lines,
        "demo-api",
        sandbox.id,
        str(None),
    )
    assert none_plan.body == "\n".join(none_lines)


def _run_thin_restore_command(
    monkeypatch: pytest.MonkeyPatch,
) -> SimpleNamespace:
    events: list[str] = []
    source = object()
    data = SimpleNamespace(
        backup_id="backup-1",
        source_project="demo-api",
        target_name="restore-target",
        target_workspace="/home/agent/workspace/restore-target",
        entry=SimpleNamespace(path="/state/backups/backup-1"),
        native_output="NATIVE",
        archive_sha256="e" * 64,
    )
    result_obj = SimpleNamespace(
        backup_id="backup-1",
        target_name="restore-target",
        sandbox_id="sandbox-id-123",
    )
    service = _StubRestoreService(events, source=source, data=data, result_obj=result_obj)
    target = SimpleNamespace(
        name="restore-target",
        catalog_root=Path("/catalog"),
        project_root=Path("/workspace"),
    )
    platform = object()
    state = object()
    builder = _BuilderRecorder(events, service)
    resolver = _TargetResolver(events, target)
    printer = _PrintPlanRecorder(events)
    confirmer = _ConfirmRecorder(events)
    app = SimpleNamespace(
        settings=bootstrap.load_settings({}),
        project_from_environment=lambda: None,
        backup_from_environment=lambda: None,
        load_platform=lambda: platform,
        build_state=lambda: state,
        runner_factory=_noop_runner_factory,
        resolve_project_target=resolver,
    )
    monkeypatch.setattr(bootstrap, "build_app", lambda *args, **kwargs: app)
    monkeypatch.setattr(presentation, "print_plan", printer)
    monkeypatch.setattr(presentation, "require_confirmation", confirmer)
    monkeypatch.setattr(bootstrap, "build_restore_project_service", builder)
    exit_code = restore_command.main(
        [
            "--project",
            "restore-target",
            "--backup",
            "backup-1",
            "--confirm-hash",
            "provided",
        ]
    )
    return SimpleNamespace(
        exit_code=exit_code,
        events=events,
        source=source,
        data=data,
        service=service,
        target=target,
        platform=platform,
        state=state,
        builder=builder,
        resolver=resolver,
        printer=printer,
        confirmer=confirmer,
    )


def test_thin_restore_command_delegates_plan_confirmation_and_output(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    run = _run_thin_restore_command(monkeypatch)
    assert run.exit_code == 0
    assert run.events == [
        "build",
        "prepare",
        "resolve",
        "plan",
        "print",
        "confirm",
        "restore",
    ]
    assert len(run.builder.calls) == 1
    assert run.builder.calls[0]["platform"] is run.platform
    assert run.builder.calls[0]["state"] is run.state
    assert run.builder.calls[0]["runner_factory"] is _noop_runner_factory
    assert run.service.backup_id == "backup-1"
    assert run.resolver.calls == ["restore-target"]
    assert run.service.plan_calls == [
        (
            run.source,
            RestoreTarget(
                name="restore-target",
                catalog_root=Path("/catalog"),
                project_root=Path("/workspace"),
            ),
        )
    ]
    reviewed = presentation.build_restore_plan(run.data)
    assert run.printer.calls == [(reviewed.title, reviewed.body, reviewed.digest)]
    assert run.confirmer.calls == [
        {
            "digest": reviewed.digest,
            "provided_hash": "provided",
            "prompt": "Create the target sandbox and restore this backup?",
            "typed_value": "restore-target",
        }
    ]
    assert run.service.restore_calls == [run.data]
    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out == (
        "\nRestored backup-1 into restore-target (sandbox-id-123).\n"
        "Restore is not verified until tests, hashes and application checks pass.\n"
    )


def test_thin_restore_command_requires_backup_before_platform_and_state(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[str] = []
    app = SimpleNamespace(
        settings=bootstrap.load_settings({}),
        project_from_environment=lambda: None,
        backup_from_environment=lambda: None,
        load_platform=lambda: events.append("platform"),
        build_state=lambda: events.append("state"),
    )
    monkeypatch.setattr(bootstrap, "build_app", lambda *args, **kwargs: app)
    with pytest.raises(Cancelled, match="BACKUP is required"):
        restore_command.main([])
    assert events == []


def _setup_thin_remove_command(
    monkeypatch: pytest.MonkeyPatch,
    *,
    fail_gate: bool,
) -> SimpleNamespace:
    events: list[str] = []
    context = SimpleNamespace(
        project=SimpleNamespace(name="demo-api"),
        files=[],
        runner=FakeRunner(),
    )
    sandbox = _sandbox_info("demo-api")
    finding = GuardrailFinding("S02", "workspace", "host mount exposed", "environment")
    inspection = RemovalInspection(name="demo-api", sandbox=sandbox, warnings=[finding])
    data = RemovalPlanData(
        name="demo-api",
        sandbox=sandbox,
        latest=None,
        warnings=["latest backup has not passed a restore test"],
        host_workspace=None,
    )
    result_obj = RemovalResult(project="demo-api", sandbox_id="sandbox-id-123")
    service = _StubRemoveService(
        events,
        context=context,
        inspection=inspection,
        data=data,
        result_obj=result_obj,
        fail_gate=fail_gate,
    )
    builder = _PositionalRecorder(events, "build", service)
    context_recorder = _PositionalRecorder(events, "context", context)
    printer = _PrintPlanRecorder(events)
    confirmer = _ConfirmRecorder(events)
    app = SimpleNamespace(
        settings=bootstrap.load_settings({}),
        project_from_environment=lambda: None,
        project_context=context_recorder,
    )
    monkeypatch.setattr(bootstrap, "build_app", lambda *args, **kwargs: app)
    monkeypatch.setattr(presentation, "print_plan", printer)
    monkeypatch.setattr(presentation, "require_confirmation", confirmer)
    monkeypatch.setattr(bootstrap, "build_remove_project_service", builder)
    return SimpleNamespace(
        events=events,
        context=context,
        inspection=inspection,
        data=data,
        service=service,
        builder=builder,
        context_recorder=context_recorder,
        printer=printer,
        confirmer=confirmer,
    )


def test_thin_remove_command_prints_warnings_before_gate(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    run = _setup_thin_remove_command(monkeypatch, fail_gate=True)
    with pytest.raises(SecurityBlock, match="gate"):
        remove_command.main(["--project", "demo-api"])
    captured = capsys.readouterr()
    assert captured.out == ("WARNING: [S02] workspace: host mount exposed (environment)\n")
    assert captured.err == ""
    assert run.events == ["context", "build", "inspect", "plan"]
    assert run.service.plan_calls[-1][2] is UnverifiedBackupAcknowledgement.NOT_ACKNOWLEDGED
    assert run.printer.calls == []
    assert run.confirmer.calls == []
    assert run.service.remove_calls == []


def test_thin_remove_command_delegates_confirmation_output_and_log(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    run = _setup_thin_remove_command(monkeypatch, fail_gate=False)
    caplog.set_level(logging.INFO, logger="sandboxspec.entrypoints.commands.remove")
    exit_code = remove_command.main(
        [
            "--project",
            "demo-api",
            "--acknowledge-unverified",
            "--confirm-hash",
            "provided",
        ]
    )
    assert exit_code == 0
    assert run.events == [
        "context",
        "build",
        "inspect",
        "plan",
        "print",
        "confirm",
        "remove",
    ]
    assert run.service.plan_calls[-1] == (
        run.context,
        run.inspection,
        UnverifiedBackupAcknowledgement.ACKNOWLEDGED,
    )
    assert run.builder.calls == [run.context]
    assert run.context_recorder.calls == ["demo-api"]
    reviewed = presentation.build_remove_plan(run.data)
    assert run.printer.calls == [(reviewed.title, reviewed.body, reviewed.digest)]
    assert run.confirmer.calls == [
        {
            "digest": reviewed.digest,
            "provided_hash": "provided",
            "prompt": "Destroy this sandbox? This cannot be undone without the backup.",
            "typed_value": "demo-api:sandbox-id-123",
        }
    ]
    assert run.service.remove_calls == [(run.context, run.data)]
    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out == (
        "WARNING: [S02] workspace: host mount exposed (environment)\n"
        "\nRemoved demo-api. Backups and audit evidence were retained.\n"
    )
    messages = [
        record.getMessage()
        for record in caplog.records
        if record.name == "sandboxspec.entrypoints.commands.remove"
        and "removed project sandbox" in record.getMessage()
    ]
    assert messages == ["removed project sandbox: project=demo-api sandbox_id=sandbox-id-123"]


_CAPTURED_RESTORE_PORTS: list[RestoreProjectPorts] = []


class _CapturingRestoreService:
    def __init__(self, ports: RestoreProjectPorts) -> None:
        _CAPTURED_RESTORE_PORTS.append(ports)


def test_bootstrap_loads_project_context_from_explicit_ports(
    repo_root: Path,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    state = StateStore(tmp_path / "state")
    runner = FakeRunner()
    with caplog.at_level(logging.INFO, logger="sandboxspec.bootstrap"):
        loaded = bootstrap.load_project_context(
            "demo-go", root=repo_root, state=state, runner=runner
        )
    legacy = load_project_context("demo-go", root=repo_root, state=state, runner=runner)
    assert loaded.project == legacy.project
    assert loaded.files == legacy.files
    assert loaded.mode == legacy.mode
    assert loaded.warnings == legacy.warnings
    assert loaded.receipt == legacy.receipt
    assert any(
        record.name == "sandboxspec.bootstrap"
        and "loaded project context: project=demo-go" in record.getMessage()
        for record in caplog.records
    )


def test_bootstrap_wires_restore_and_remove_services(
    repo_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state = StateStore(tmp_path / "state")
    runner = FakeRunner()
    platform = repository(repo_root).platform()
    real_service = bootstrap.build_restore_project_service(
        platform=platform, state=state, runner_factory=lambda: runner
    )
    assert isinstance(real_service, RestoreProjectService)

    _CAPTURED_RESTORE_PORTS.clear()
    monkeypatch.setattr(bootstrap, "RestoreProjectService", _CapturingRestoreService)
    built = bootstrap.build_restore_project_service(
        platform=platform, state=state, runner_factory=lambda: runner
    )
    assert isinstance(built, _CapturingRestoreService)
    assert len(_CAPTURED_RESTORE_PORTS) == 1
    ports = _CAPTURED_RESTORE_PORTS[0]
    assert isinstance(ports, RestoreProjectPorts)
    assert ports.platform is platform
    assert ports.state is state
    assert isinstance(ports.archive, ArchiveStore)
    assert ports.load_context is bootstrap.load_project_context
    assert ports.runner_factory() is runner
    assert ports.commissioning_ports_for is bootstrap.build_project_commissioning_ports

    legacy = load_project_context("demo-go", root=repo_root, state=state, runner=runner)
    remove_ports = bootstrap.build_remove_project_ports(legacy)
    assert isinstance(remove_ports, RemoveProjectPorts)
    assert isinstance(remove_ports.environment, SbxEnvironmentGateway)
    assert isinstance(remove_ports.archive, ArchiveStore)
    assert isinstance(remove_ports.hasher, ConfigFileHasher)
    remove_service = bootstrap.build_remove_project_service(legacy)
    assert isinstance(remove_service, RemoveProjectService)
