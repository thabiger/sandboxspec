"""Focused tests for backup domain rules, archive adapter, service and thin CLI."""

from __future__ import annotations

import ast
import dataclasses
import hashlib
import inspect
import io
import json
import logging
import shutil
import stat
import sys
import tarfile
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
from typing import Any, ClassVar

import pytest

from sandboxspec import bootstrap
from sandboxspec.adapters.archive_store import ArchiveStore
from sandboxspec.adapters.config_files import ConfigFileHasher
from sandboxspec.adapters.state_store import BackupIndex, StateStore
from sandboxspec.domain import backup as backup_domain
from sandboxspec.domain import plan as plan_model
from sandboxspec.domain.backup import (
    EXCLUDES,
    MIN_STAGING_FREE_GIB,
    BackupManifestData,
    BackupPlan,
    BackupResult,
)
from sandboxspec.domain.environment import NativeEnvFile, SandboxInfo
from sandboxspec.domain.errors import (
    AppError,
    BackupError,
    Cancelled,
    ConfigError,
    ConflictError,
)
from sandboxspec.domain.operations import (
    CommandFailureMode,
    CommandOptions,
    ReferenceExistence,
    WorkspaceMountMode,
)
from sandboxspec.domain.project import (
    BackupIndexEntry,
    ProjectSpec,
    WorkspaceContract,
    WorkspaceGitSpec,
)
from sandboxspec.entrypoints import presentation
from sandboxspec.entrypoints.commands import backup as backup_command
from sandboxspec.services.backup_project import (
    BackupProjectPorts,
    BackupProjectService,
    BackupRequest,
)
from sandboxspec.services.ports import BackupArchiveGateway, StateRepository
from sandboxspec.services.receipts import BackupReceiptUpdate
from tests.support import new_backup_id, repository

_ROOT = Path(__file__).resolve().parents[2] / "src" / "sandboxspec"
_FIXED = datetime(2031, 2, 3, 4, 5, 6, tzinfo=UTC)
_NAIVE = _FIXED.replace(tzinfo=None)
_FIXED_TIMESTAMP = "2031-02-03T04:05:06Z"
_FIXED_BACKUP_ID = "demo-api-20310203t040506z"
_SAMPLE_VALUE = "sk-abcdefghijklmnopqrst"
_MANIFEST_KEYS = [
    "schema_version",
    "backup_id",
    "project",
    "sandbox_name",
    "sandbox_id",
    "workspace",
    "workspace_backup",
    "created_at",
    "tool_versions",
    "configuration_hashes",
    "git",
    "categories_included",
    "categories_excluded",
    "archive",
    "sessions",
    "complete",
    "restore_test_status",
    "verified_at",
    "notes",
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
    *,
    name: str = "demo-api",
    workspace: object = None,
    effective_working_dir: str = "/home/agent/workspace",
) -> SandboxInfo:
    return SandboxInfo(
        name=name,
        id="sandbox-id-123",
        agent="opencode",
        state="running",
        detached=True,
        cpus=4,
        memory="8g",
        ports=(),
        workspace=workspace,
        host_mounts=(),
        runtime_mounts=(),
        effective_working_dir=effective_working_dir,
        secrets=(),
        mcp_servers=(),
        network_scope="sandbox",
        raw={},
    )


def _write_tar(path: Path, entries: Sequence[tuple[tarfile.TarInfo, bytes | None]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "w:gz") as handle:
        for info, data in entries:
            if data is None:
                handle.addfile(info)
            else:
                info.size = len(data)
                handle.addfile(info, io.BytesIO(data))
    return path


def _file_entry(name: str, data: bytes = b"hello") -> tuple[tarfile.TarInfo, bytes]:
    return tarfile.TarInfo(name), data


def _write_manifest(directory: Path, manifest: object) -> None:
    (directory / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")


def _guest_backup(directory: Path, *, member: str = "workspace/a.txt") -> dict[str, Any]:
    directory.mkdir(parents=True, exist_ok=True)
    archive = _write_tar(directory / "backup.tar.gz", [_file_entry(member)])
    manifest: dict[str, Any] = {
        "schema_version": 1,
        "backup_id": "demo-1",
        "project": "demo-api",
        "workspace_backup": "guest-archive",
        "complete": True,
        "archive": {
            "path": "backup.tar.gz",
            "sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
        },
    }
    _write_manifest(directory, manifest)
    return manifest


def _host_project(project: ProjectSpec, host_dir: Path) -> ProjectSpec:
    workspace = WorkspaceContract(
        mount="host",
        directory=str(host_dir.resolve()),
        git=WorkspaceGitSpec(mode="existing"),
    )
    return dataclasses.replace(
        project,
        workspace=workspace,
        backup=dataclasses.replace(project.backup, sessions=False),
    )


def _plan(*, host_mounted: bool = False) -> BackupPlan:
    workspace_mount = WorkspaceMountMode.HOST if host_mounted else WorkspaceMountMode.NONE
    return BackupPlan(
        backup_id=_FIXED_BACKUP_ID,
        project="demo-api",
        sandbox=_sandbox_info(),
        workspace="/home/agent/workspace/demo-api",
        categories=backup_domain.backup_categories(workspace_mount=workspace_mount),
        session_count=0,
        archive_estimate=backup_domain.backup_archive_estimate(workspace_mount=workspace_mount),
        warnings=[],
        workspace_mount=backup_domain.backup_workspace_mount(workspace_mount=workspace_mount),
    )


class _FakeEnvironment:
    def __init__(self, events: list[str], info: SandboxInfo) -> None:
        self.events = events
        self.info = info

    def inspect_sandbox(self, name: str) -> SandboxInfo:
        self.events.append(f"environment.inspect:{name}")
        return self.info


class _FakeGuest:
    def __init__(self, events: list[str]) -> None:
        self.events = events
        self.session_ids = ["s1"]
        self.list_error: Exception | None = None
        self.export_error: Exception | None = None
        self.archive_calls: list[tuple[object, ...]] = []
        self.run_calls: list[tuple[str, list[str]]] = []
        self.export_calls: list[tuple[str, str, Path]] = []
        self.git_calls: list[tuple[str, str]] = []

    def list_sessions(self, sandbox: str, directory: str) -> list[str]:
        self.events.append(f"guest.list_sessions:{sandbox}:{directory}")
        if self.list_error is not None:
            raise self.list_error
        return list(self.session_ids)

    def archive_workspace(
        self,
        sandbox: str,
        workspace: str,
        archive_path: str,
        excludes: Sequence[str],
    ) -> None:
        self.events.append(f"guest.archive_workspace:{sandbox}:{workspace}:{archive_path}")
        self.archive_calls.append((sandbox, workspace, archive_path, tuple(excludes)))

    def run(self, sandbox: str, argv: Sequence[str], *, user: str = "agent") -> Any:
        self.events.append(f"guest.run:{sandbox}:{' '.join(argv)}")
        self.run_calls.append((sandbox, list(argv)))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def export_sessions(self, sandbox: str, directory: str, destination: str | Path) -> list[str]:
        self.events.append(f"guest.export_sessions:{sandbox}:{directory}:{destination}")
        self.export_calls.append((sandbox, directory, Path(destination)))
        if self.export_error is not None:
            raise self.export_error
        return list(self.session_ids)

    def git_state(self, sandbox: str, workspace: str) -> dict[str, Any]:
        self.events.append(f"guest.git_state:{sandbox}:{workspace}")
        self.git_calls.append((sandbox, workspace))
        return {"branch": "main", "head": "abc123", "dirty": False}


class _FakeRunner:
    def __init__(self, events: list[str]) -> None:
        self.events = events
        self.copy_fail = False
        self.member = "workspace/a.txt"
        self.calls: list[tuple[list[str], bool]] = []

    def run(
        self,
        argv: Sequence[str],
        *,
        options: CommandOptions | None = None,
    ) -> Any:
        resolved = options if options is not None else CommandOptions()
        check = resolved.failure_mode is CommandFailureMode.RAISE
        args = list(argv)
        self.events.append(f"runner.run:{' '.join(args)}:check={check}")
        self.calls.append((args, check))
        if self.copy_fail:
            return SimpleNamespace(returncode=1, stdout="", stderr=f"copy failed {_SAMPLE_VALUE}")
        _write_tar(Path(args[3]), [_file_entry(self.member)])
        return SimpleNamespace(returncode=0, stdout="", stderr="")


class _FakeResolver:
    def __init__(self, events: list[str], mapping: dict[str, Path]) -> None:
        self.events = events
        self.mapping = mapping
        self.requests: list[tuple[str, object]] = []

    def resolve_reference(
        self,
        reference: str,
        *,
        project_root: str | Path | None = None,
        existence: ReferenceExistence = ReferenceExistence.REQUIRED,
        allowed_suffixes: tuple[str, ...] | None = None,
    ) -> Path:
        del existence, allowed_suffixes
        self.events.append(f"resolver.resolve:{reference}:{project_root}")
        self.requests.append((reference, project_root))
        return self.mapping[reference]


class _RecordingHasher(ConfigFileHasher):
    def __init__(self, events: list[str]) -> None:
        self.events = events

    def file_sha256(self, path: str | Path) -> str:
        self.events.append(f"hasher.file_sha256:{Path(path).name}")
        return super().file_sha256(path)


class _RecordingArchive(ArchiveStore):
    def __init__(self, events: list[str]) -> None:
        self.events = events
        self.free_value = 50.0
        self.index_entries: list[BackupIndexEntry] = []

    def free_gib(self, path: str | Path) -> float:
        self.events.append(f"archive.free_gib:{path}")
        return self.free_value

    def path_exists(self, path: str | Path) -> bool:
        self.events.append(f"archive.path_exists:{Path(path).name}")
        return super().path_exists(path)

    def create_staging(self, staging: Path) -> None:
        self.events.append(f"archive.create_staging:{staging.name}")
        super().create_staging(staging)

    def validate_archive(
        self, path: str | Path, *, max_uncompressed_gib: int
    ) -> list[tarfile.TarInfo]:
        self.events.append(f"archive.validate_archive:{max_uncompressed_gib}")
        return super().validate_archive(path, max_uncompressed_gib=max_uncompressed_gib)

    def sha256(self, path: str | Path) -> str:
        self.events.append(f"archive.sha256:{Path(path).name}")
        return super().sha256(path)

    def file_size(self, path: str | Path) -> int:
        self.events.append(f"archive.file_size:{Path(path).name}")
        return super().file_size(path)

    def write_manifest(self, staging: Path, manifest: Mapping[str, object]) -> None:
        self.events.append(f"archive.write_manifest:{staging.name}")
        super().write_manifest(staging, manifest)

    def publish_staging(self, staging: Path, final: Path) -> None:
        self.events.append(f"archive.publish_staging:{staging.name}->{final.name}")
        super().publish_staging(staging, final)

    def discard_staging(self, staging: Path) -> None:
        self.events.append(f"archive.discard_staging:{staging.name}")
        super().discard_staging(staging)

    def record_backup_index(self, state: StateRepository, entry: BackupIndexEntry) -> None:
        self.events.append(f"archive.record_backup_index:{entry.backup_id}")
        self.index_entries.append(entry)
        super().record_backup_index(state, entry)


class _RecordingState(StateStore):
    def __init__(self, root: Path, events: list[str]) -> None:
        self.events = events
        super().__init__(root, clock=lambda: _FIXED)

    def now(self) -> str:
        self.events.append("state.now")
        return super().now()

    def journal(self, event: str, details: dict[str, object]) -> None:
        self.events.append(f"state.journal:{event}")
        super().journal(event, details)


class _NoClockState:
    def __init__(self, root: Path) -> None:
        self.root = root.resolve()

    def clock(self) -> datetime:
        raise AssertionError("clock must not be called")


def _mountless_setup(repo_root: Path, tmp_path: Path, events: list[str]) -> SimpleNamespace:
    project = repository(repo_root).project("demo-api")
    platform = repository(repo_root).platform()
    files = [
        NativeEnvFile(
            reference="config/environments/base.sbxenv.yaml",
            path=repo_root / "config/environments/base.sbxenv.yaml",
            data={},
            sha256="a" * 64,
        ),
        NativeEnvFile(
            reference="projects/demo-api.sbxenv.yaml",
            path=repo_root / "projects/demo-api.sbxenv.yaml",
            data={},
            sha256="b" * 64,
        ),
    ]
    state = _RecordingState(tmp_path / "state", events)
    environment = _FakeEnvironment(events, _sandbox_info())
    guest = _FakeGuest(events)
    runner = _FakeRunner(events)
    archive = _RecordingArchive(events)
    resolver = _FakeResolver(
        events,
        {
            "config/opencode/base.json": repo_root / "config/opencode/base.json",
            "config/opencode/local.json": repo_root / "config/opencode/local.json",
        },
    )
    hasher = _RecordingHasher(events)
    ports = BackupProjectPorts(
        environment=environment,
        guest=guest,
        runner=runner,
        archive=archive,
        state=state,
        resolver=resolver,
        hasher=hasher,
    )
    return SimpleNamespace(
        project=project,
        platform=platform,
        files=files,
        state=state,
        environment=environment,
        guest=guest,
        runner=runner,
        archive=archive,
        resolver=resolver,
        hasher=hasher,
        ports=ports,
        service=BackupProjectService(ports),
    )


def test_backup_layer_import_boundaries() -> None:
    domain_imports = _imports(_ROOT / "domain" / "backup.py")
    domain_sandbox = {name for name in domain_imports if name.startswith("sandboxspec.")}
    assert domain_sandbox
    assert all(name.startswith("sandboxspec.domain") for name in domain_sandbox)
    assert not domain_imports & {
        "sandboxspec.config",
        "sandboxspec.adapters",
        "sandboxspec.services",
        "sandboxspec.entrypoints",
        "tarfile",
        "shutil",
        "hashlib",
        "json",
        "os",
        "logging",
    }

    service_imports = _imports(_ROOT / "services" / "backup_project.py")
    service_sandbox = {name for name in service_imports if name.startswith("sandboxspec.")}
    assert service_sandbox
    assert all(
        name.startswith(("sandboxspec.domain", "sandboxspec.services.ports"))
        for name in service_sandbox
    )
    assert not service_imports & {
        "sandboxspec.config",
        "sandboxspec.adapters",
        "sandboxspec.entrypoints",
        "sandboxspec.recovery",
    }

    adapter_imports = _imports(_ROOT / "adapters" / "archive_store.py")
    adapter_sandbox = {name for name in adapter_imports if name.startswith("sandboxspec.")}
    assert all(
        name == "sandboxspec.adapters.state_store"
        or name.startswith(("sandboxspec.domain", "sandboxspec.services.ports"))
        for name in adapter_sandbox
    )
    assert not adapter_imports & {
        "sandboxspec.config",
        "sandboxspec.recovery",
        "sandboxspec.commands",
        "sandboxspec.project",
    }

    command_imports = _imports(_ROOT / "entrypoints" / "commands" / "backup.py")
    assert "sandboxspec.bootstrap" in command_imports
    assert "sandboxspec.entrypoints" in command_imports
    assert "sandboxspec.recovery" not in command_imports
    assert not any(
        name.startswith("sandboxspec.adapters.archive_store") for name in command_imports
    )

    presentation_imports = _imports(_ROOT / "entrypoints" / "presentation.py")
    assert "sandboxspec.domain.backup" in presentation_imports
    assert "sandboxspec.adapters" not in presentation_imports
    assert "sandboxspec.services" not in presentation_imports


def test_recovery_shim_reexports_identities_and_signatures() -> None:
    assert backup_domain.BACKUP_SCHEMA == 1
    assert backup_domain.MIN_STAGING_FREE_GIB == 2
    assert EXCLUDES is backup_domain.EXCLUDES
    assert BackupPlan is backup_domain.BackupPlan
    assert BackupResult is backup_domain.BackupResult
    assert presentation.format_backup_plan is not None
    assert list(inspect.signature(new_backup_id).parameters) == ["project", "clock"]
    assert list(inspect.signature(BackupProjectService.plan).parameters) == [
        "self",
        "project",
        "backup_id",
    ]
    assert not (_ROOT / "recovery.py").exists()


def test_recovery_new_backup_id_formats_offsets_and_rejects_naive() -> None:
    assert new_backup_id("demo-api", clock=lambda: _FIXED) == _FIXED_BACKUP_ID
    offset = datetime(2031, 2, 3, 6, 5, 6, tzinfo=timezone(timedelta(hours=2)))
    assert new_backup_id("demo-api", clock=lambda: offset) == _FIXED_BACKUP_ID
    with pytest.raises(ConfigError) as excinfo:
        new_backup_id("demo-api", clock=lambda: _NAIVE)
    assert str(excinfo.value) == "clock must return a timezone-aware UTC datetime"


def test_recovery_create_requires_confirmation_before_effects(
    repo_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    plan = _plan(host_mounted=False)
    result_obj = BackupResult(
        backup_id=_FIXED_BACKUP_ID,
        directory=tmp_path / "state" / "backups" / _FIXED_BACKUP_ID,
        manifest={"created_at": _FIXED_TIMESTAMP, "workspace_backup": "guest-archive"},
        archive_sha256="c" * 64,
        session_ids=[],
    )
    service = _StubBackupService(plan, result_obj)
    state = StateStore(tmp_path / "state")
    project = repository(repo_root).project("demo-api")
    context = SimpleNamespace(
        project=project,
        files=["files"],
        platform="platform",
        state=state,
        runner="runner",
        root=repo_root,
        project_root=None,
    )
    app = SimpleNamespace(
        settings=bootstrap.load_settings({}),
        project_from_environment=lambda: None,
        project_context=lambda _name: context,
    )
    monkeypatch.setattr(bootstrap, "build_app", lambda *args, **kwargs: app)
    monkeypatch.setattr(
        bootstrap,
        "build_backup_project_service",
        lambda active, *, settings=None: service,
    )
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))

    with pytest.raises(Cancelled) as missing:
        backup_command.main(["--project", "demo-api"])
    assert str(missing.value) == (
        "interactive confirmation is unavailable; rerun with the exact --confirm-hash"
    )
    assert service.create_calls == []
    assert list(state.path("backups").iterdir()) == []

    with pytest.raises(Cancelled) as mismatch:
        backup_command.main(["--project", "demo-api", "--confirm-hash", "b" * 64])
    assert str(mismatch.value) == "confirmation hash does not match the current reviewed plan"
    assert service.create_calls == []
    assert list(state.path("backups").iterdir()) == []
    assert len(service.plan_calls) == 2
    output = capsys.readouterr().out
    assert output.count("== Backup plan ==") == 2
    assert "Backup plan (backup ID is generated at apply time)" in output


def test_domain_backup_constants_rules_and_timestamp() -> None:
    assert MIN_STAGING_FREE_GIB == 2
    assert EXCLUDES == (
        ".env",
        ".env.*",
        ".venv",
        "venv",
        "__pycache__",
        "node_modules",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        ".git/hooks",
        "*.pem",
        "*.key",
        ".ssh",
        ".aws",
        ".config/gh",
        ".npmrc",
        ".pypirc",
    )
    assert backup_domain.backup_categories(workspace_mount=WorkspaceMountMode.NONE) == [
        "source",
        "git",
        "sessions",
        "configuration",
    ]
    assert backup_domain.backup_categories(workspace_mount=WorkspaceMountMode.HOST) == [
        "sessions",
        "configuration",
    ]
    assert backup_domain.backup_archive_estimate(workspace_mount=WorkspaceMountMode.NONE) == (
        "bounded by workspace size and backup.max_archive_gib"
    )
    assert backup_domain.backup_archive_estimate(workspace_mount=WorkspaceMountMode.HOST) == (
        "source not archived (host-owned workspace; host backup is authoritative)"
    )
    assert backup_domain.backup_workspace_mount(workspace_mount=WorkspaceMountMode.NONE) == "none"
    assert backup_domain.backup_workspace_mount(workspace_mount=WorkspaceMountMode.HOST) == "host"
    assert backup_domain.manifest_notes(workspace_mount=WorkspaceMountMode.NONE) == [
        "Hashes prove integrity of captured bytes, not trustworthiness of guest content.",
        "Credentials, caches and common secret files are excluded; this is not a lossless archive.",
    ]
    assert backup_domain.manifest_notes(workspace_mount=WorkspaceMountMode.HOST) == [
        "Hashes prove integrity of captured bytes, not trustworthiness of guest content.",
        "Workspace source is host-owned and was not archived; host backup and VCS "
        "are authoritative.",
    ]
    assert backup_domain.backup_id_for("demo-api", _FIXED) == _FIXED_BACKUP_ID
    offset = datetime(2031, 2, 3, 6, 5, 6, tzinfo=timezone(timedelta(hours=2)))
    assert backup_domain.backup_id_for("demo-api", offset) == _FIXED_BACKUP_ID
    with pytest.raises(ConfigError) as naive:
        backup_domain.backup_id_for("demo-api", _NAIVE)
    assert str(naive.value) == "clock must return a timezone-aware UTC datetime"
    with pytest.raises(ConfigError, match="invalid backup id"):
        backup_domain.backup_id_for("Bad_Name", _FIXED)


def test_domain_manifest_builder_guest_and_host_shapes() -> None:
    guest_plan = _plan(host_mounted=False)
    data = BackupManifestData(
        created_at=_FIXED_TIMESTAMP,
        configuration_hashes={
            "env": "a",
            "project": "b",
            "opencode": {"config/opencode/base.json": "c"},
        },
        git_state={"branch": "main", "head": "abc123", "dirty": False},
        archive_sha256="d" * 64,
        archive_bytes=12,
        archive_members=2,
        session_ids=["s1"],
    )
    manifest = backup_domain.build_backup_manifest(guest_plan, data)
    assert list(manifest) == _MANIFEST_KEYS
    assert manifest == {
        "schema_version": 1,
        "backup_id": _FIXED_BACKUP_ID,
        "project": "demo-api",
        "sandbox_name": "demo-api",
        "sandbox_id": "sandbox-id-123",
        "workspace": "/home/agent/workspace/demo-api",
        "workspace_backup": "guest-archive",
        "created_at": _FIXED_TIMESTAMP,
        "tool_versions": {},
        "configuration_hashes": {
            "env": "a",
            "project": "b",
            "opencode": {"config/opencode/base.json": "c"},
        },
        "git": {"branch": "main", "head": "abc123", "dirty": False},
        "categories_included": ["source", "git", "sessions", "configuration"],
        "categories_excluded": list(EXCLUDES),
        "archive": {
            "path": "backup.tar.gz",
            "sha256": "d" * 64,
            "compressed_bytes": 12,
            "members": 2,
        },
        "sessions": {"count": 1, "ids": ["s1"], "path": "sessions"},
        "complete": True,
        "restore_test_status": "not-run",
        "verified_at": None,
        "notes": backup_domain.manifest_notes(workspace_mount=WorkspaceMountMode.NONE),
    }

    host_plan = _plan(host_mounted=True)
    host_manifest = backup_domain.build_backup_manifest(
        host_plan,
        BackupManifestData(
            created_at=_FIXED_TIMESTAMP,
            configuration_hashes={"project": "b", "opencode": {}},
            git_state=None,
            archive_sha256="ignored",
            archive_bytes=1,
            archive_members=1,
            session_ids=[],
        ),
    )
    assert list(host_manifest) == _MANIFEST_KEYS
    assert host_manifest["workspace_backup"] == "host-skipped"
    assert host_manifest["archive"] is None
    assert host_manifest["git"] is None
    assert host_manifest["categories_included"] == ["sessions", "configuration"]
    assert host_manifest["sessions"] == {"count": 0, "ids": [], "path": None}
    assert host_manifest["notes"] == backup_domain.manifest_notes(
        workspace_mount=WorkspaceMountMode.HOST
    )


def test_domain_manifest_validation_helpers() -> None:
    with pytest.raises(BackupError) as malformed:
        backup_domain.validate_manifest_document({"schema_version": 2})
    assert str(malformed.value) == "unsupported or malformed backup manifest"
    with pytest.raises(BackupError) as not_mapping:
        backup_domain.validate_manifest_document([])
    assert str(not_mapping.value) == "unsupported or malformed backup manifest"
    valid = {"schema_version": 1, "backup_id": "demo-1"}
    assert backup_domain.validate_manifest_document(valid) is valid

    host_manifest = {
        "schema_version": 1,
        "workspace_backup": "host-skipped",
        "archive": None,
        "categories_included": ["sessions", "configuration"],
        "complete": True,
    }
    backup_domain.validate_host_skipped_manifest(host_manifest)
    cases = [
        ({**host_manifest, "archive": {"path": "backup.tar.gz"}}, "must not declare an archive"),
        (
            {**host_manifest, "categories_included": ["source"]},
            "must not include source or git categories",
        ),
        ({**host_manifest, "complete": False}, "backup is not marked complete"),
    ]
    for manifest, message in cases:
        with pytest.raises(BackupError, match=message):
            backup_domain.validate_host_skipped_manifest(manifest)


def test_archive_validation_valid_and_traversal_errors(tmp_path: Path) -> None:
    archive = ArchiveStore()
    assert isinstance(archive, BackupArchiveGateway)
    good = _write_tar(
        tmp_path / "good.tar.gz",
        [(tarfile.TarInfo("."), b""), _file_entry("workspace/a.txt")],
    )
    members = archive.validate_archive(good, max_uncompressed_gib=1)
    assert [member.name for member in members] == [".", "workspace/a.txt"]

    missing = tmp_path / "missing.tar.gz"
    with pytest.raises(BackupError) as missing_error:
        archive.validate_archive(missing, max_uncompressed_gib=1)
    assert str(missing_error.value) == f"backup archive is missing: {missing}"

    for name in ("../evil", "/etc/passwd", "workspace/../../evil"):
        bad = _write_tar(tmp_path / "bad.tar.gz", [_file_entry(name)])
        with pytest.raises(BackupError) as excinfo:
            archive.validate_archive(bad, max_uncompressed_gib=1)
        assert str(excinfo.value) == f"archive entry escapes the workspace: {name!r}"

    parent = _write_tar(tmp_path / "parent.tar.gz", [_file_entry("a/..")])
    with pytest.raises(BackupError) as parent_error:
        archive.validate_archive(parent, max_uncompressed_gib=1)
    assert str(parent_error.value) == "archive entry contains ..: 'a/..'"


def test_archive_validation_duplicate_special_link_size_and_invalid(tmp_path: Path) -> None:
    archive = ArchiveStore()
    duplicate = _write_tar(
        tmp_path / "duplicate.tar.gz",
        [_file_entry("a.txt", b"x"), _file_entry("./a.txt", b"y")],
    )
    with pytest.raises(BackupError) as duplicate_error:
        archive.validate_archive(duplicate, max_uncompressed_gib=1)
    assert str(duplicate_error.value) == "archive contains a duplicate path: './a.txt'"

    special_info = tarfile.TarInfo("pipe")
    special_info.type = tarfile.FIFOTYPE
    special = _write_tar(tmp_path / "special.tar.gz", [(special_info, None)])
    with pytest.raises(BackupError) as special_error:
        archive.validate_archive(special, max_uncompressed_gib=1)
    assert str(special_error.value) == "archive contains a special file: 'pipe'"

    link_info = tarfile.TarInfo("link")
    link_info.type = tarfile.SYMTYPE
    link_info.linkname = "/etc/passwd"
    link = _write_tar(tmp_path / "link.tar.gz", [(link_info, None)])
    with pytest.raises(BackupError) as link_error:
        archive.validate_archive(link, max_uncompressed_gib=1)
    assert str(link_error.value) == "archive link escapes the workspace: 'link' -> '/etc/passwd'"

    large = _write_tar(tmp_path / "large.tar.gz", [_file_entry("a.txt", b"0123456789")])
    with pytest.raises(BackupError) as size_error:
        archive.validate_archive(large, max_uncompressed_gib=0)
    assert str(size_error.value) == "archive exceeds the uncompressed size limit"

    invalid = tmp_path / "invalid.tar.gz"
    invalid.write_bytes(b"not a tar archive")
    with pytest.raises(BackupError, match="invalid tar archive:"):
        archive.validate_archive(invalid, max_uncompressed_gib=1)


def test_archive_hashing_size_and_disk_space(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive = ArchiveStore()
    path = tmp_path / "payload.bin"
    payload = b"abc" * 500_000
    path.write_bytes(payload)
    assert archive.sha256(path) == hashlib.sha256(payload).hexdigest()
    assert archive.file_size(path) == len(payload)
    assert archive.path_exists(path) is True
    assert archive.path_exists(tmp_path / "missing") is False

    captured: list[object] = []

    def fake_usage(target: object) -> SimpleNamespace:
        captured.append(target)
        return SimpleNamespace(total=10 * 1024**3, used=4 * 1024**3, free=int(2.5 * 1024**3))

    monkeypatch.setattr(shutil, "disk_usage", fake_usage)
    assert archive.free_gib(tmp_path) == 2.5
    assert captured == [tmp_path]


def test_archive_load_manifest_errors_and_success(tmp_path: Path) -> None:
    archive = ArchiveStore()
    missing_dir = tmp_path / "missing"
    missing_dir.mkdir()
    with pytest.raises(BackupError) as missing:
        archive.load_manifest(missing_dir)
    assert str(missing.value) == f"backup manifest is missing: {missing_dir / 'manifest.json'}"

    directory = tmp_path / "backup"
    directory.mkdir()
    (directory / "manifest.json").write_text("not json", encoding="utf-8")
    with pytest.raises(BackupError, match="backup manifest is invalid JSON:"):
        archive.load_manifest(directory)
    for payload in ({"schema_version": 2}, [1]):
        _write_manifest(directory, payload)
        with pytest.raises(BackupError) as malformed:
            archive.load_manifest(directory)
        assert str(malformed.value) == "unsupported or malformed backup manifest"
    good = {"schema_version": 1, "backup_id": "demo-1", "complete": True}
    _write_manifest(directory, good)
    assert archive.load_manifest(directory) == good


def test_archive_validate_backup_guest_success_and_errors(tmp_path: Path) -> None:
    archive = ArchiveStore()
    directory = tmp_path / "backup"
    manifest = _guest_backup(directory)
    assert archive.validate_backup(directory, max_uncompressed_gib=1) == manifest

    cases: list[tuple[dict[str, Any], str]] = []
    missing_metadata = {**manifest, "archive": None}
    cases.append((missing_metadata, "backup archive metadata is missing"))
    missing_archive = {
        **manifest,
        "archive": {"path": "missing.tar.gz", "sha256": manifest["archive"]["sha256"]},
    }
    cases.append((missing_archive, "backup archive is missing"))
    mismatch = {
        **manifest,
        "archive": {"path": "backup.tar.gz", "sha256": "0" * 64},
    }
    cases.append((mismatch, "backup archive checksum does not match the manifest"))
    cases.append(
        ({**manifest, "workspace_backup": "other"}, "unsupported backup workspace mode: 'other'")
    )
    cases.append(({**manifest, "complete": False}, "backup is not marked complete"))
    for invalid, message in cases:
        _write_manifest(directory, invalid)
        with pytest.raises(BackupError) as excinfo:
            archive.validate_backup(directory, max_uncompressed_gib=1)
        assert str(excinfo.value) == message

    unsafe_dir = tmp_path / "unsafe"
    _guest_backup(unsafe_dir, member="../evil")
    with pytest.raises(BackupError) as unsafe:
        archive.validate_backup(unsafe_dir, max_uncompressed_gib=1)
    assert str(unsafe.value) == "archive entry escapes the workspace: '../evil'"


def test_archive_validate_backup_host_skipped_rules(tmp_path: Path) -> None:
    archive = ArchiveStore()
    directory = tmp_path / "host"
    directory.mkdir()
    manifest = {
        "schema_version": 1,
        "backup_id": "host-backup-1",
        "project": "host-api",
        "workspace_backup": "host-skipped",
        "complete": True,
        "archive": None,
        "categories_included": ["sessions", "configuration"],
    }
    _write_manifest(directory, manifest)
    assert archive.validate_backup(directory, max_uncompressed_gib=1) == manifest
    cases = [
        ({**manifest, "archive": {"path": "backup.tar.gz"}}, "must not declare an archive"),
        (
            {**manifest, "categories_included": ["source", "sessions"]},
            "must not include source or git categories",
        ),
        ({**manifest, "complete": False}, "backup is not marked complete"),
    ]
    for invalid, message in cases:
        _write_manifest(directory, invalid)
        with pytest.raises(BackupError, match=message):
            archive.validate_backup(directory, max_uncompressed_gib=1)


def test_archive_staging_publication_permissions_and_manifest_bytes(tmp_path: Path) -> None:
    state = StateStore(tmp_path / "state")
    archive = ArchiveStore()
    staging = state.path("backups", ".demo-1.tmp")
    final = state.path("backups", "demo-1")
    archive.create_staging(staging)
    assert archive.path_exists(staging) is True
    assert stat.S_IMODE(staging.stat().st_mode) == 0o700
    manifest = {"schema_version": 1, "backup_id": "demo-1", "complete": True}
    archive.write_manifest(staging, manifest)
    manifest_path = staging / "manifest.json"
    expected_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    assert manifest_path.read_bytes() == expected_bytes
    assert stat.S_IMODE(manifest_path.stat().st_mode) == 0o600
    archive.publish_staging(staging, final)
    assert not staging.exists()
    assert (final / "manifest.json").read_bytes() == expected_bytes
    assert stat.S_IMODE(final.stat().st_mode) == 0o700


def test_archive_index_recording_latest_and_discard(tmp_path: Path) -> None:
    state = StateStore(tmp_path / "state")
    archive = ArchiveStore()
    final = state.path("backups", "demo-1")
    final.mkdir()
    first = BackupIndexEntry(
        backup_id="demo-1",
        project="demo-api",
        path=str(final),
        created_at=_FIXED_TIMESTAMP,
        complete=True,
        restore_test_status="not-run",
    )
    archive.record_backup_index(state, first)
    assert BackupIndex(state).list() == [first]
    assert archive.latest_backup_for_project(state, "demo-api") == first
    assert archive.latest_backup_for_project(state, "other") is None

    second = first.with_updates(backup_id="demo-2", created_at="2031-02-04T00:00:00Z")
    archive.record_backup_index(state, second)
    assert archive.latest_backup_for_project(state, "demo-api") == second
    incomplete = first.with_updates(backup_id="demo-3", complete=False)
    archive.record_backup_index(state, incomplete)
    assert archive.latest_backup_for_project(state, "demo-api") == second

    staging = state.path("backups", ".demo-2.tmp")
    archive.create_staging(staging)
    (staging / "junk.txt").write_text("x", encoding="utf-8")
    archive.discard_staging(staging)
    assert not staging.exists()
    archive.discard_staging(staging)


def test_service_plan_mountless_and_explicit_backup_id(repo_root: Path, tmp_path: Path) -> None:
    events: list[str] = []
    setup = _mountless_setup(repo_root, tmp_path, events)
    setup.guest.session_ids = ["s1", "s2"]
    plan = setup.service.plan(setup.project)
    assert plan.backup_id == _FIXED_BACKUP_ID
    assert plan.project == "demo-api"
    assert plan.sandbox.id == "sandbox-id-123"
    assert plan.workspace == "/home/agent/workspace/demo-api"
    assert plan.categories == ["source", "git", "sessions", "configuration"]
    assert plan.session_count == 2
    assert plan.archive_estimate == "bounded by workspace size and backup.max_archive_gib"
    assert plan.warnings == []
    assert plan.workspace_mount == "none"
    assert setup.guest.archive_calls == []
    explicit = setup.service.plan(setup.project, backup_id="demo-api-explicit")
    assert explicit.backup_id == "demo-api-explicit"


def test_service_plan_host_mounted_and_session_failure_warning(
    repo_root: Path,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    host_dir = tmp_path / "host-api"
    host_dir.mkdir()
    events: list[str] = []
    setup = _mountless_setup(repo_root, tmp_path, events)
    host_project = _host_project(setup.project, host_dir)
    setup.environment.info = _sandbox_info(
        name="demo-api",
        workspace=str(host_dir.resolve()),
        effective_working_dir=str(host_dir.resolve()),
    )
    host_plan = setup.service.plan(host_project)
    assert host_plan.categories == ["sessions", "configuration"]
    assert host_plan.archive_estimate == (
        "source not archived (host-owned workspace; host backup is authoritative)"
    )
    assert host_plan.workspace_mount == "host"
    assert host_plan.session_count == 0

    setup.environment.info = _sandbox_info()
    setup.guest.list_error = AppError(f"session listing failed with {_SAMPLE_VALUE}")
    with caplog.at_level(logging.WARNING, logger="sandboxspec.services.backup_project"):
        failed = setup.service.plan(setup.project)
    assert failed.session_count == 0
    assert failed.warnings == [
        f"session listing failed: session listing failed with {_SAMPLE_VALUE}"
    ]
    warning = next(record for record in caplog.records if record.levelno == logging.WARNING)
    assert warning.name == "sandboxspec.services.backup_project"
    assert "demo-api" in warning.getMessage()
    assert _SAMPLE_VALUE not in warning.getMessage()
    assert "<redacted>" in warning.getMessage()


def test_service_plan_low_disk_fails_before_clock(tmp_path: Path, repo_root: Path) -> None:
    events: list[str] = []
    project = repository(repo_root).project("demo-api")
    state = _NoClockState(tmp_path / "state")
    environment = _FakeEnvironment(events, _sandbox_info())
    guest = _FakeGuest(events)
    archive = _RecordingArchive(events)
    archive.free_value = 1.0
    ports = BackupProjectPorts(
        environment=environment,
        guest=guest,
        runner=_FakeRunner(events),
        archive=archive,
        state=state,
    )
    with pytest.raises(BackupError) as excinfo:
        BackupProjectService(ports).plan(project)
    assert str(excinfo.value) == "insufficient free space for staging: 1.0 GiB"


def test_service_create_mountless_call_order_and_artifacts(repo_root: Path, tmp_path: Path) -> None:
    events: list[str] = []
    setup = _mountless_setup(repo_root, tmp_path, events)
    result_obj = setup.service.create(
        BackupRequest(
            project=setup.project,
            files=setup.files,
            platform=setup.platform,
            repo_root=repo_root,
        )
    )
    stage_name = f".{_FIXED_BACKUP_ID}.tmp"
    staging = setup.state.path("backups", stage_name)
    final = setup.state.path("backups", _FIXED_BACKUP_ID)
    archive_path = staging / "backup.tar.gz"
    staging_guest_archive = str(
        PurePosixPath("/") / "tmp" / f"sandboxspec-{_FIXED_BACKUP_ID}.tar.gz"
    )
    workspace = "/home/agent/workspace/demo-api"
    assert result_obj.backup_id == _FIXED_BACKUP_ID
    assert result_obj.directory == final
    assert final.is_dir()
    assert not staging.exists()
    assert (
        result_obj.archive_sha256
        == hashlib.sha256((final / "backup.tar.gz").read_bytes()).hexdigest()
    )
    assert result_obj.session_ids == ["s1"]
    assert setup.guest.archive_calls == [("demo-api", workspace, staging_guest_archive, EXCLUDES)]
    assert setup.guest.run_calls == [("demo-api", ["rm", "-f", staging_guest_archive])]
    assert setup.guest.export_calls == [("demo-api", workspace, staging / "sessions")]
    assert setup.guest.git_calls == [("demo-api", workspace)]
    assert setup.runner.calls == [
        (
            [
                "sbx",
                "cp",
                f"demo-api:{staging_guest_archive}",
                str(archive_path),
            ],
            False,
        )
    ]
    expected_events = [
        "environment.inspect:demo-api",
        f"guest.list_sessions:demo-api:{workspace}",
        f"archive.free_gib:{setup.state.root}",
        f"archive.path_exists:{final.name}",
        f"archive.path_exists:{staging.name}",
        f"archive.create_staging:{staging.name}",
        f"guest.archive_workspace:demo-api:{workspace}:{staging_guest_archive}",
        f"runner.run:sbx cp demo-api:{staging_guest_archive} {archive_path}:check=False",
        f"guest.run:demo-api:rm -f {staging_guest_archive}",
        f"archive.validate_archive:{int(setup.platform.backup.max_archive_gib)}",
        "archive.sha256:backup.tar.gz",
        "archive.file_size:backup.tar.gz",
        f"guest.export_sessions:demo-api:{workspace}:{staging / 'sessions'}",
        f"guest.git_state:demo-api:{workspace}",
        "resolver.resolve:config/opencode/base.json:None",
        "hasher.file_sha256:base.json",
        "resolver.resolve:config/opencode/local.json:None",
        "hasher.file_sha256:local.json",
        "hasher.file_sha256:demo-api.yaml",
        "state.now",
        f"archive.write_manifest:{staging.name}",
        f"archive.publish_staging:{staging.name}->{final.name}",
        f"archive.record_backup_index:{final.name}",
        "state.journal:backup.created",
        "state.now",
    ]
    assert events == expected_events


def _expected_mountless_manifest(result_obj: BackupResult, repo_root: Path) -> dict[str, Any]:
    base = repo_root / "config/opencode/base.json"
    local = repo_root / "config/opencode/local.json"
    project_file = repo_root / "projects/demo-api.yaml"
    return {
        "schema_version": 1,
        "backup_id": _FIXED_BACKUP_ID,
        "project": "demo-api",
        "sandbox_name": "demo-api",
        "sandbox_id": "sandbox-id-123",
        "workspace": "/home/agent/workspace/demo-api",
        "workspace_backup": "guest-archive",
        "created_at": _FIXED_TIMESTAMP,
        "tool_versions": {},
        "configuration_hashes": {
            "config/environments/base.sbxenv.yaml": "a" * 64,
            "projects/demo-api.sbxenv.yaml": "b" * 64,
            "project": hashlib.sha256(project_file.read_bytes()).hexdigest(),
            "opencode": {
                "config/opencode/base.json": hashlib.sha256(base.read_bytes()).hexdigest(),
                "config/opencode/local.json": hashlib.sha256(local.read_bytes()).hexdigest(),
            },
        },
        "git": {"branch": "main", "head": "abc123", "dirty": False},
        "categories_included": ["source", "git", "sessions", "configuration"],
        "categories_excluded": list(EXCLUDES),
        "archive": {
            "path": "backup.tar.gz",
            "sha256": result_obj.archive_sha256,
            "compressed_bytes": (result_obj.directory / "backup.tar.gz").stat().st_size,
            "members": 1,
        },
        "sessions": {"count": 1, "ids": ["s1"], "path": "sessions"},
        "complete": True,
        "restore_test_status": "not-run",
        "verified_at": None,
        "notes": backup_domain.manifest_notes(workspace_mount=WorkspaceMountMode.NONE),
    }


def test_service_create_manifest_bytes_modes_index_and_journal(
    repo_root: Path, tmp_path: Path
) -> None:
    events: list[str] = []
    setup = _mountless_setup(repo_root, tmp_path, events)
    result_obj = setup.service.create(
        BackupRequest(
            project=setup.project,
            files=setup.files,
            platform=setup.platform,
            repo_root=repo_root,
        )
    )
    expected = _expected_mountless_manifest(result_obj, repo_root)
    assert result_obj.manifest == expected
    assert list(result_obj.manifest) == _MANIFEST_KEYS
    assert list(result_obj.manifest["configuration_hashes"]) == [
        "config/environments/base.sbxenv.yaml",
        "projects/demo-api.sbxenv.yaml",
        "project",
        "opencode",
    ]
    assert list(result_obj.manifest["configuration_hashes"]["opencode"]) == [
        "config/opencode/base.json",
        "config/opencode/local.json",
    ]
    manifest_path = result_obj.directory / "manifest.json"
    assert manifest_path.read_bytes() == (
        json.dumps(expected, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    assert stat.S_IMODE(manifest_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(result_obj.directory.stat().st_mode) == 0o700

    entry = BackupIndexEntry(
        backup_id=_FIXED_BACKUP_ID,
        project="demo-api",
        path=str(result_obj.directory),
        created_at=_FIXED_TIMESTAMP,
        complete=True,
        restore_test_status="not-run",
    )
    assert BackupIndex(setup.state).list() == [entry]
    assert setup.archive.index_entries == [entry]
    journal_path = setup.state.path("journal", "operations.jsonl")
    last = json.loads(journal_path.read_text(encoding="utf-8").splitlines()[-1])
    assert last == {
        "at": _FIXED_TIMESTAMP,
        "event": "backup.created",
        "details": {"project": "demo-api", "backup_id": _FIXED_BACKUP_ID},
    }


def test_service_create_host_mounted_skips_source_archive_and_git(
    repo_root: Path, tmp_path: Path
) -> None:
    host_dir = tmp_path / "host-api"
    host_dir.mkdir()
    project_file = host_dir / ".sandbox" / "sandbox.yaml"
    project_file.parent.mkdir()
    project_file.write_text("schema_version: 1\n", encoding="utf-8")
    events: list[str] = []
    setup = _mountless_setup(repo_root, tmp_path, events)
    host_project = _host_project(setup.project, host_dir)
    setup.environment.info = _sandbox_info(
        workspace=str(host_dir.resolve()),
        effective_working_dir=str(host_dir.resolve()),
    )
    result_obj = setup.service.create(
        BackupRequest(
            project=host_project,
            files=setup.files,
            platform=setup.platform,
            repo_root=repo_root,
            project_root=host_dir,
        )
    )
    assert result_obj.backup_id == _FIXED_BACKUP_ID
    assert result_obj.archive_sha256 is None
    assert result_obj.session_ids == []
    manifest = result_obj.manifest
    assert manifest["workspace_backup"] == "host-skipped"
    assert manifest["archive"] is None
    assert manifest["git"] is None
    assert manifest["categories_included"] == ["sessions", "configuration"]
    assert manifest["categories_excluded"] == list(EXCLUDES)
    assert manifest["sessions"] == {"count": 0, "ids": [], "path": None}
    assert manifest["notes"] == backup_domain.manifest_notes(
        workspace_mount=WorkspaceMountMode.HOST
    )
    assert (
        manifest["configuration_hashes"]["project"]
        == hashlib.sha256(project_file.read_bytes()).hexdigest()
    )
    assert not (result_obj.directory / "backup.tar.gz").exists()
    assert setup.guest.archive_calls == []
    assert setup.guest.run_calls == []
    assert setup.guest.export_calls == []
    assert setup.guest.git_calls == []
    assert setup.runner.calls == []
    assert ArchiveStore().validate_backup(result_obj.directory, max_uncompressed_gib=1) == manifest


def test_service_create_copy_failure_cleans_staging_and_skips_guest_rm(
    repo_root: Path, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    events: list[str] = []
    setup = _mountless_setup(repo_root, tmp_path, events)
    setup.runner.copy_fail = True
    with (
        caplog.at_level(logging.INFO, logger="sandboxspec.services.backup_project"),
        pytest.raises(BackupError) as excinfo,
    ):
        setup.service.create(
            BackupRequest(
                project=setup.project,
                files=setup.files,
                platform=setup.platform,
                repo_root=repo_root,
            )
        )
    assert str(excinfo.value) == "native backup copy failed: copy failed <redacted>"
    assert list(setup.state.path("backups").iterdir()) == []
    assert BackupIndex(setup.state).list() == []
    assert setup.guest.run_calls == []
    assert f"archive.discard_staging:.{_FIXED_BACKUP_ID}.tmp" in events
    assert not any(event.startswith("state.journal") for event in events)
    failed = [
        record.getMessage()
        for record in caplog.records
        if record.levelno == logging.INFO and "backup failed" in record.getMessage()
    ]
    assert len(failed) == 1
    assert failed[0].startswith(
        f"backup failed: backup_id={_FIXED_BACKUP_ID} project=demo-api error="
    )
    assert _SAMPLE_VALUE not in failed[0]
    assert "<redacted>" in failed[0]


def test_service_create_validation_failure_cleans_staging(repo_root: Path, tmp_path: Path) -> None:
    events: list[str] = []
    setup = _mountless_setup(repo_root, tmp_path, events)
    setup.runner.member = "../evil"
    with pytest.raises(BackupError) as excinfo:
        setup.service.create(
            BackupRequest(
                project=setup.project,
                files=setup.files,
                platform=setup.platform,
                repo_root=repo_root,
            )
        )
    assert str(excinfo.value) == "archive entry escapes the workspace: '../evil'"
    assert list(setup.state.path("backups").iterdir()) == []
    assert setup.guest.export_calls == []
    assert setup.guest.git_calls == []
    assert f"archive.discard_staging:.{_FIXED_BACKUP_ID}.tmp" in events


def test_service_create_export_failure_stops_after_capture_and_cleans_staging(
    repo_root: Path, tmp_path: Path
) -> None:
    events: list[str] = []
    setup = _mountless_setup(repo_root, tmp_path, events)
    setup.guest.export_error = AppError("session export failed")
    with pytest.raises(AppError, match="session export failed"):
        setup.service.create(
            BackupRequest(
                project=setup.project,
                files=setup.files,
                platform=setup.platform,
                repo_root=repo_root,
            )
        )
    assert setup.guest.archive_calls
    assert len(setup.guest.run_calls) == 1
    assert setup.guest.export_calls
    assert setup.guest.git_calls == []
    assert setup.archive.index_entries == []
    assert list(setup.state.path("backups").iterdir()) == []
    assert not any(event.startswith("archive.write_manifest") for event in events)
    assert not any(event.startswith("archive.publish_staging") for event in events)
    assert not any(event.startswith("state.journal") for event in events)
    assert events[-1] == f"archive.discard_staging:.{_FIXED_BACKUP_ID}.tmp"


def test_service_create_conflict_rejects_existing_final_directory(
    repo_root: Path, tmp_path: Path
) -> None:
    events: list[str] = []
    setup = _mountless_setup(repo_root, tmp_path, events)
    final = setup.state.path("backups", _FIXED_BACKUP_ID)
    final.mkdir()
    with pytest.raises(ConflictError) as excinfo:
        setup.service.create(
            BackupRequest(
                project=setup.project,
                files=setup.files,
                platform=setup.platform,
                repo_root=repo_root,
            )
        )
    assert str(excinfo.value) == (
        f"backup staging/final directory already exists: {_FIXED_BACKUP_ID}"
    )
    assert setup.guest.archive_calls == []
    assert setup.runner.calls == []
    assert not any(event.startswith("archive.create_staging") for event in events)
    assert final.is_dir()


def test_presentation_backup_plan_and_staging_lines_exact() -> None:
    plan = _plan(host_mounted=False)
    plan.warnings = [f"warning {_SAMPLE_VALUE}"]
    rendered = presentation.format_backup_plan(plan)
    assert rendered == "\n".join(
        [
            "Backup plan (backup ID is generated at apply time)",
            "  Project: demo-api",
            "  Sandbox: demo-api (sandbox-id-123), state running",
            "  Workspace: /home/agent/workspace/demo-api",
            "  Workspace mount: mountless",
            "  Categories: source, git, sessions, configuration",
            "  Sessions: 0",
            "  WARNING: warning <redacted>",
        ]
    )
    assert presentation.format_backup_staging_lines(plan) == [
        "Native staging command:",
        "  guest tar (read-only workspace) -> sbx cp -> host staging",
        "  native OpenCode session exports (if available)",
        "  host-generated manifest, SHA-256 hashes and archive safety validation",
    ]
    assert presentation.build_backup_plan_lines(plan) == [
        presentation.format_backup_plan(plan),
        "",
        *presentation.format_backup_staging_lines(plan),
    ]
    host_plan = _plan(host_mounted=True)
    assert "  Workspace mount: host (source not archived; host owns source)" in (
        presentation.format_backup_plan(host_plan)
    )
    assert presentation.format_backup_staging_lines(host_plan) == [
        "Native staging command:",
        "  workspace source not archived (host-owned); no guest tar or sbx cp source copy",
        "  native OpenCode session exports (if available)",
        "  host-generated manifest and category metadata (no source archive)",
    ]


class _StubBackupService:
    def __init__(self, plan: BackupPlan, result_obj: BackupResult) -> None:
        self.plan_result = plan
        self.create_result = result_obj
        self.plan_calls: list[object] = []
        self.create_calls: list[tuple[object, ...]] = []

    def plan(self, project: ProjectSpec) -> BackupPlan:
        self.plan_calls.append(project)
        return self.plan_result

    def create(self, request: BackupRequest) -> BackupResult:
        self.create_calls.append(
            (
                request.project,
                request.files,
                request.platform,
                request.repo_root,
                request.project_root,
            )
        )
        return self.create_result


class _ReceiptStub:
    calls: ClassVar[list[tuple[object, ...]]] = []

    def __init__(self, state: object, hasher: object) -> None:
        type(self).calls.append(("init", state, hasher))

    def record_backup(self, active: object, *, update: object) -> None:
        type(self).calls.append(("record", active, update))


def _run_thin_backup_command(
    repo_root: Path,
    monkeypatch: pytest.MonkeyPatch,
    plan: BackupPlan,
    result_obj: BackupResult,
) -> SimpleNamespace:
    _ReceiptStub.calls.clear()
    service = _StubBackupService(plan, result_obj)
    project = repository(repo_root).project("demo-api")
    context = SimpleNamespace(
        project=project,
        files=["files"],
        platform="platform",
        state="state",
        runner="runner",
        root=repo_root,
        project_root=None,
    )
    printed: list[tuple[str, str, str | None]] = []
    confirmed: list[dict[str, object]] = []
    built: list[object] = []

    def fake_print(title: str, body: str, *, digest: str | None = None) -> None:
        printed.append((title, body, digest))

    def fake_confirm(**kwargs: object) -> None:
        confirmed.append(kwargs)

    def fake_build(active: object, *, settings: object = None) -> _StubBackupService:
        built.append(active)
        return service

    app = SimpleNamespace(
        settings=bootstrap.load_settings({}),
        project_from_environment=lambda: None,
        project_context=lambda _name: context,
    )
    monkeypatch.setattr(bootstrap, "build_app", lambda *args, **kwargs: app)
    monkeypatch.setattr(bootstrap, "build_backup_project_service", fake_build)
    monkeypatch.setattr(presentation, "print_plan", fake_print)
    monkeypatch.setattr(presentation, "require_confirmation", fake_confirm)
    monkeypatch.setattr(
        backup_command.bootstrap,
        "build_receipt_service",
        lambda _context: _ReceiptStub("state", "hasher"),
    )
    exit_code = backup_command.main(["--project", "demo-api", "--confirm-hash", "digest"])
    expected_plan = plan_model.Plan.build(
        "Backup plan",
        presentation.build_backup_plan_lines(plan),
        "demo-api",
        plan.sandbox.id,
        plan.workspace,
        str(plan.session_count),
    )
    return SimpleNamespace(
        exit_code=exit_code,
        service=service,
        project=project,
        context=context,
        printed=printed,
        confirmed=confirmed,
        built=built,
        receipt_calls=list(_ReceiptStub.calls),
        expected_plan=expected_plan,
    )


def test_thin_backup_command_delegates_plan_digest_receipt_and_output(
    repo_root: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    plan = _plan(host_mounted=False)
    plan.session_count = 1
    result_obj = BackupResult(
        backup_id=_FIXED_BACKUP_ID,
        directory=Path("/state/backups/demo-api-1"),
        manifest={"created_at": _FIXED_TIMESTAMP, "workspace_backup": "guest-archive"},
        archive_sha256="c" * 64,
        session_ids=["s1", "s2"],
    )
    caplog.set_level(logging.INFO, logger="sandboxspec.entrypoints.commands.backup")
    run = _run_thin_backup_command(repo_root, monkeypatch, plan, result_obj)
    expected_plan = run.expected_plan
    assert run.exit_code == 0
    assert run.built == [run.context]
    assert run.service.plan_calls == [run.project]
    assert run.printed == [(expected_plan.title, expected_plan.body, expected_plan.digest)]
    assert run.confirmed == [
        {
            "digest": expected_plan.digest,
            "provided_hash": "digest",
            "prompt": "Create this backup now?",
            "typed_value": "demo-api",
        }
    ]
    assert run.service.create_calls == [(run.project, ["files"], "platform", repo_root, None)]
    assert run.receipt_calls[0] == ("init", "state", "hasher")
    assert run.receipt_calls[1][2] == BackupReceiptUpdate(
        backup_id=_FIXED_BACKUP_ID,
        created_at=_FIXED_TIMESTAMP,
        directory="/state/backups/demo-api-1",
        workspace_backup="guest-archive",
    )
    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out == (
        f"\nBackup complete: {_FIXED_BACKUP_ID}\n"
        "Directory: /state/backups/demo-api-1\n"
        f"Archive sha256: {'c' * 64}\n"
        "Sessions exported: 2\n"
        "Restore status: not-run. A checksum is not a tested recovery.\n"
    )
    messages = [
        record.getMessage()
        for record in caplog.records
        if record.name == "sandboxspec.entrypoints.commands.backup"
    ]
    assert "prepared backup plan: project=demo-api" in messages
    assert f"backup command completed: project=demo-api backup_id={_FIXED_BACKUP_ID}" in messages
