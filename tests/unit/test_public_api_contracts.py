"""Regression and static guards for typed requests, operation models and docstrings."""

from __future__ import annotations

import ast
import dataclasses
import fcntl
import json
import stat
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

from sandboxspec import bootstrap
from sandboxspec.adapters import config_files, native_runner, state_store
from sandboxspec.adapters.native_runner import Runner
from sandboxspec.adapters.opencode_store import OpenCodeStore
from sandboxspec.adapters.sbx_environment import SbxEnvironmentGateway
from sandboxspec.adapters.sbx_settings import _parse_metadata
from sandboxspec.adapters.state_store import StateStore
from sandboxspec.domain import backup as backup_domain
from sandboxspec.domain import scaffold as scaffold_domain
from sandboxspec.domain.backup import BackupManifestData, BackupPlan
from sandboxspec.domain.catalog import ProfileRuleSpec
from sandboxspec.domain.environment import NativeEnvFile, SandboxInfo
from sandboxspec.domain.errors import ConfigError, ConflictError, RuntimeFailure, SecurityBlock
from sandboxspec.domain.guardrails import GuardrailFinding
from sandboxspec.domain.network import ComposedRules, NativeRule, PolicyCheck
from sandboxspec.domain.operations import (
    CommandFailureMode,
    CommandOptions,
    Confirmation,
    DuplicateOriginPolicy,
    LockWaitMode,
    ManagedServiceSelection,
    NativePlanApproval,
    ProvisionMode,
    ReceiptAdoptionMode,
    ReferenceExistence,
    RuleTemplateMode,
    TemplateLayerPresence,
    UnverifiedBackupAcknowledgement,
    UserConfigSeedMode,
    WhitespaceHandling,
    WorkspaceMountMode,
)
from sandboxspec.domain.project import (
    BackupIndexEntry,
    RecreationCheck,
    recreation_reasons,
)
from sandboxspec.domain.scaffold import (
    EnvironmentFilesRequest,
    ProfileSelectionRequest,
    StarterEnvironmentRequest,
    StarterManifestSpec,
    StarterProfileRequest,
    WorkspaceBlockRequest,
    build_starter_manifest,
    build_workspace_block,
    starter_environment,
)
from sandboxspec.domain.settings import SettingMeta, SettingType, plan_settings
from sandboxspec.domain.templates import (
    BootstrapResult,
    GuestCommandResult,
    GuestInfo,
)
from sandboxspec.services.backup_project import (
    BackupProjectPorts,
    BackupProjectService,
    BackupRequest,
)
from sandboxspec.services.connect_project import (
    STRATEGY_DESKTOP,
    STRATEGY_MANAGED,
    ConnectInspection,
    ConnectProjectPorts,
    ConnectProjectService,
)
from sandboxspec.services.host_baseline import (
    HostBaselinePorts,
    apply_settings_with_gateway,
)
from sandboxspec.services.policy_reconciliation import (
    ProfileCompositionRequest,
    compose_profiles,
)
from sandboxspec.services.ports import (
    EnvironmentCreateRequest,
    EnvironmentRemoveRequest,
    OpenCodeCompositionRequest,
    ScaffoldFileWriteRequest,
)
from sandboxspec.services.project_commissioning import ProjectCommissioningPorts
from sandboxspec.services.provision_project import ProvisionProjectService, ProvisionRequest
from sandboxspec.services.remove_project import (
    RemovalInspection,
    RemovalPlanData,
    RemoveProjectPorts,
    RemoveProjectService,
)
from sandboxspec.services.restore_project import (
    RestoreBackupSource,
    RestorePlanData,
    RestoreProjectPorts,
    RestoreProjectService,
)
from sandboxspec.services.scaffold_project import (
    ScaffoldProjectPorts,
    ScaffoldProjectRequest,
    StarterManifestRequest,
    StarterProfilesRequest,
    ValidateStarterProfilesRequest,
)
from tests.fake_runner import FakeRunner, inspect_payload, result, settings_payload
from tests.support import load_project_context, repository

_ROOT = Path(__file__).resolve().parents[2] / "src" / "sandboxspec"
_FIXED = datetime(2031, 2, 3, 4, 5, 6, tzinfo=UTC)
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


def _sandbox_info(name: str = "demo-api") -> SandboxInfo:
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


def _env_file(tmp_path: Path) -> NativeEnvFile:
    path = tmp_path / "layer.sbxenv.yaml"
    path.write_text("schemaVersion: '1'\n", encoding="utf-8")
    return NativeEnvFile(reference="layer.sbxenv.yaml", path=path, data={}, sha256="a" * 64)


def _journal_events(store: StateStore) -> list[tuple[str, dict[str, object]]]:
    path = store.path("journal", "operations.jsonl")
    if not path.exists():
        return []
    lines = path.read_text(encoding="utf-8").splitlines()
    return [(item["event"], item["details"]) for item in (json.loads(line) for line in lines)]


def test_operation_enum_values_and_docstrings() -> None:
    expected = {
        Confirmation: ["confirmed", "unconfirmed"],
        NativePlanApproval: ["approved", "unapproved"],
        ProvisionMode: ["create", "resume"],
        CommandFailureMode: ["raise", "return"],
        LockWaitMode: ["blocking", "nonblocking"],
        ReferenceExistence: ["required", "optional"],
        WorkspaceMountMode: ["none", "host"],
        ManagedServiceSelection: ["selected", "project-default"],
        UnverifiedBackupAcknowledgement: ["acknowledged", "not-acknowledged"],
        UserConfigSeedMode: ["overwrite", "refuse-existing"],
        RuleTemplateMode: ["allowed", "forbidden"],
        WhitespaceHandling: ["strip", "preserve"],
        TemplateLayerPresence: ["present", "absent"],
        ReceiptAdoptionMode: ["without-receipt-only", "any-receipt"],
        DuplicateOriginPolicy: ["record", "skip"],
    }
    for enum_type, values in expected.items():
        assert [member.value for member in enum_type] == values
        assert enum_type.__doc__ is not None
        assert enum_type.__doc__.strip()
        for member in enum_type:
            assert isinstance(member, str)
            assert enum_type(member.value) is member


def test_command_options_defaults_and_immutability() -> None:
    options = CommandOptions()
    assert options.timeout is None
    assert options.failure_mode is CommandFailureMode.RAISE
    assert options.cwd is None
    assert options.env is None
    assert options.input_text is None
    assert "Args:" in (CommandOptions.__doc__ or "")
    for field in ("timeout", "failure_mode", "cwd", "env", "input_text"):
        assert field in (CommandOptions.__doc__ or "")
    with pytest.raises(dataclasses.FrozenInstanceError):
        options.timeout = 1.0  # type: ignore[misc]
    explicit = CommandOptions(
        timeout=5.0,
        failure_mode=CommandFailureMode.RETURN,
        cwd=Path("relative-dir"),
        env={"A": "1"},
        input_text="x",
    )
    assert explicit != options
    assert explicit == CommandOptions(
        timeout=5.0,
        failure_mode=CommandFailureMode.RETURN,
        cwd=Path("relative-dir"),
        env={"A": "1"},
        input_text="x",
    )


def test_new_request_models_are_frozen_and_documented() -> None:
    request_models = [
        CommandOptions,
        StarterEnvironmentRequest,
        WorkspaceBlockRequest,
        EnvironmentFilesRequest,
        StarterProfileRequest,
        ProfileSelectionRequest,
        StarterManifestSpec,
        RecreationCheck,
        EnvironmentCreateRequest,
        EnvironmentRemoveRequest,
        OpenCodeCompositionRequest,
        ScaffoldFileWriteRequest,
        ProvisionRequest,
        BackupRequest,
        ScaffoldProjectRequest,
        StarterProfilesRequest,
        ValidateStarterProfilesRequest,
        StarterManifestRequest,
        ProfileCompositionRequest,
    ]
    ports_models = [
        HostBaselinePorts,
        ProjectCommissioningPorts,
        RestoreProjectPorts,
        RemoveProjectPorts,
        ConnectProjectPorts,
        ScaffoldProjectPorts,
    ]
    documented_fields = {
        StarterEnvironmentRequest,
        WorkspaceBlockRequest,
        EnvironmentFilesRequest,
        StarterProfileRequest,
        ProfileSelectionRequest,
        StarterManifestSpec,
        RecreationCheck,
        EnvironmentCreateRequest,
        EnvironmentRemoveRequest,
        OpenCodeCompositionRequest,
        ScaffoldFileWriteRequest,
        ProvisionRequest,
        BackupRequest,
        ScaffoldProjectRequest,
        StarterProfilesRequest,
        ValidateStarterProfilesRequest,
        StarterManifestRequest,
        ProfileCompositionRequest,
        CommandOptions,
    }
    for model in [*request_models, *ports_models]:
        assert dataclasses.is_dataclass(model), model.__name__
        assert model.__dataclass_params__.frozen, model.__name__
        doc = model.__doc__ or ""
        assert doc.strip(), model.__name__
        if model in documented_fields:
            assert "Args:" in doc, model.__name__


def test_recreation_check_typed_request_parity(repo_root: Path) -> None:
    project = repository(repo_root).project("demo-api")
    check = RecreationCheck(
        environment_hashes={"config/environments/base.sbxenv.yaml": "changed"},
        receipt=None,
        inference=project.inference,
        opencode=project.opencode,
        workspace=project.workspace,
    )
    assert recreation_reasons(check) == [
        "native environment layers changed (creation-time options or ports)",
        "no ownership receipt exists for this sandbox",
        "inference configuration changed; review policy and recreate if credential scope changed",
        "OpenCode connection strategy or host port changed",
    ]


class _ProvisionEnvironment:
    def __init__(self, *, exists: bool) -> None:
        self.exists = exists
        self.requests: list[EnvironmentCreateRequest] = []

    def plan_environment(self, files: Sequence[NativeEnvFile], name: str) -> tuple[list[str], str]:
        return ["sbx", "env", "plan", "--name", name], "ENVIRONMENT"

    def find_sandbox(self, name: str) -> dict[str, object] | None:
        return {"name": name} if self.exists else None

    def create_environment(self, request: EnvironmentCreateRequest) -> list[GuardrailFinding]:
        self.requests.append(request)
        self.exists = True
        return []

    def inspect_sandbox(self, name: str) -> SandboxInfo:
        return _sandbox_info(name)


class _ProvisionSettings:
    def load_metadata(self, extra_keys: Sequence[str] = ()) -> dict[str, SettingMeta]:
        del extra_keys
        return _parse_metadata(settings_payload())


class _ProvisionDisk:
    def free_gib(self, path: str | Path) -> float:
        del path
        return 50.0


class _ProvisionHasher:
    def file_sha256(self, path: str | Path) -> str:
        del path
        return "a" * 64

    def file_sha256_str(self, text: str) -> str:
        del text
        return "b" * 64


class _ProvisionOpenCode:
    def write_composed_config(self, path: str | Path, composed: Mapping[str, object]) -> Path:
        del composed
        return Path(path)


class _ProvisionGuest:
    def probe(self, sandbox: str) -> GuestInfo:
        del sandbox
        return _guest_info()

    def run_bootstrap(self, sandbox: str, plan: object) -> BootstrapResult:
        del sandbox, plan
        return BootstrapResult(guest=_guest_info(), checks=[])

    def run(self, sandbox: str, argv: Sequence[str], *, user: str = "agent") -> GuestCommandResult:
        del sandbox, user
        return GuestCommandResult(tuple(argv), 0, "", "")

    def deploy_opencode_config(self, sandbox: str, path: str | Path) -> GuestCommandResult:
        del sandbox, path
        return GuestCommandResult(("sbx", "cp"), 0, "", "")


class _ProvisionPolicy:
    def list_rules(self) -> list[NativeRule]:
        return []

    def execute(self, operation: object) -> None:
        del operation

    def check(self, sandbox: str, target: str, *, protocol: str = "tcp") -> PolicyCheck:
        del protocol
        return PolicyCheck(
            target=target,
            decision="allow",
            allowed=True,
            rule="test",
            context=f"sandbox:{sandbox}",
            reason="",
        )


def _provision_bundle(repo_root: Path, root: Path, *, exists: bool = False) -> SimpleNamespace:
    state = StateStore(root / "state", clock=lambda: _FIXED)
    runner = FakeRunner(lambda argv, _kwargs: result(argv))
    context = load_project_context("demo-api", root=repo_root, state=state, runner=runner)
    context.composed = ComposedRules()
    environment = _ProvisionEnvironment(exists=exists)
    ports = ProjectCommissioningPorts(
        environment=environment,
        settings=_ProvisionSettings(),
        policy=_ProvisionPolicy(),
        guest=_ProvisionGuest(),
        opencode=_ProvisionOpenCode(),
        hasher=_ProvisionHasher(),
        disk=_ProvisionDisk(),
    )
    return SimpleNamespace(
        service=ProvisionProjectService(ports),
        context=context,
        environment=environment,
        state=state,
    )


def test_provision_request_fresh_resume_and_approval_journaling(
    repo_root: Path, tmp_path: Path
) -> None:
    fresh = _provision_bundle(repo_root, tmp_path / "fresh")
    result_obj = fresh.service.provision(
        ProvisionRequest(
            context=fresh.context,
            native_plan=NativePlanApproval.APPROVED,
        )
    )
    assert result_obj.sandbox_id == "sandbox-id-123"
    assert len(fresh.environment.requests) == 1
    created = fresh.environment.requests[0]
    assert created.confirmation is Confirmation.CONFIRMED
    assert created.native_plan is NativePlanApproval.APPROVED
    events = _journal_events(fresh.state)
    assert [event for event, _ in events] == ["provision.start", "provision.complete"]
    assert events[0][1] == {"project": "demo-api", "resume": False}

    resumed = _provision_bundle(repo_root, tmp_path / "resume", exists=True)
    resumed.service.provision(ProvisionRequest(context=resumed.context, mode=ProvisionMode.RESUME))
    assert resumed.environment.requests == []
    events = _journal_events(resumed.state)
    assert events[0] == ("provision.start", {"project": "demo-api", "resume": True})
    assert events[-1][0] == "provision.complete"


def test_provision_request_existing_and_missing_errors(repo_root: Path, tmp_path: Path) -> None:
    existing = _provision_bundle(repo_root, tmp_path / "existing", exists=True)
    with pytest.raises(ConflictError, match="already exists; use reconciliation"):
        existing.service.provision(ProvisionRequest(context=existing.context))
    assert existing.environment.requests == []

    missing = _provision_bundle(repo_root, tmp_path / "missing")
    with pytest.raises(ConflictError, match="cannot resume: sandbox 'demo-api' does not exist"):
        missing.service.provision(
            ProvisionRequest(context=missing.context, mode=ProvisionMode.RESUME)
        )
    assert missing.environment.requests == []


class _BackupEnvironment:
    def inspect_sandbox(self, name: str) -> SandboxInfo:
        return _sandbox_info(name)


class _BackupGuest:
    def list_sessions(self, sandbox: str, directory: str) -> list[str]:
        del sandbox, directory
        return ["s1"]

    def archive_workspace(
        self,
        sandbox: str,
        workspace: str,
        archive_path: str,
        excludes: Sequence[str],
    ) -> None:
        del sandbox, workspace, archive_path, excludes

    def run(self, sandbox: str, argv: Sequence[str], *, user: str = "agent") -> GuestCommandResult:
        del sandbox, user
        return GuestCommandResult(tuple(argv), 0, "", "")

    def export_sessions(self, sandbox: str, directory: str, destination: str | Path) -> list[str]:
        del sandbox, directory
        Path(destination).mkdir(parents=True, exist_ok=True)
        return ["s1"]

    def git_state(self, sandbox: str, workspace: str) -> dict[str, object]:
        del sandbox, workspace
        return {"branch": "main", "head": "abc123", "dirty": False}


class _BackupArchive:
    def __init__(self, state: StateStore, events: list[str]) -> None:
        self.state = state
        self.events = events
        self.manifest: dict[str, object] | None = None

    def free_gib(self, path: str | Path) -> float:
        del path
        return 50.0

    def create_staging(self, staging: Path) -> None:
        staging.mkdir(parents=True)

    def write_manifest(self, staging: Path, manifest: Mapping[str, object]) -> None:
        self.manifest = dict(manifest)
        (staging / "manifest.json").write_text(json.dumps(self.manifest), encoding="utf-8")

    def publish_staging(self, staging: Path, final: Path) -> None:
        staging.rename(final)

    def discard_staging(self, staging: Path) -> None:
        if staging.exists():
            staging.rmdir()

    def record_backup_index(self, state: StateStore, entry: BackupIndexEntry) -> None:
        self.events.append(f"index:{entry.backup_id}")

    def path_exists(self, path: str | Path) -> bool:
        return Path(path).exists()

    def validate_archive(self, path: str | Path, *, max_uncompressed_gib: int) -> Sequence[object]:
        del path, max_uncompressed_gib
        return [object()]

    def sha256(self, path: str | Path) -> str:
        del path
        return "d" * 64

    def file_size(self, path: str | Path) -> int:
        del path
        return 12


class _BackupResolver:
    def __init__(self, repo_root: Path) -> None:
        self.repo_root = repo_root

    def resolve_reference(
        self,
        reference: str,
        *,
        project_root: str | Path | None = None,
        existence: ReferenceExistence = ReferenceExistence.REQUIRED,
        allowed_suffixes: tuple[str, ...] | None = None,
    ) -> Path:
        del project_root, existence, allowed_suffixes
        return self.repo_root / reference


class _BackupHasher:
    def file_sha256(self, path: str | Path) -> str:
        del path
        return "e" * 64

    def file_sha256_str(self, text: str) -> str:
        del text
        return "f" * 64


def test_backup_request_exact_manifest_and_result_parity(repo_root: Path, tmp_path: Path) -> None:
    events: list[str] = []
    state = StateStore(tmp_path / "state", clock=lambda: _FIXED)
    project = repository(repo_root).project("demo-api")
    platform = repository(repo_root).platform()
    files = [
        NativeEnvFile(
            reference="config/environments/base.sbxenv.yaml",
            path=repo_root / "config/environments/base.sbxenv.yaml",
            data={},
            sha256="a" * 64,
        )
    ]
    archive = _BackupArchive(state, events)
    service = BackupProjectService(
        BackupProjectPorts(
            environment=_BackupEnvironment(),
            guest=_BackupGuest(),
            runner=FakeRunner(lambda argv, _kwargs: result(argv)),
            archive=archive,
            state=state,
            resolver=_BackupResolver(repo_root),
            hasher=_BackupHasher(),
        )
    )
    created = service.create(
        BackupRequest(
            project=project,
            files=files,
            platform=platform,
            repo_root=repo_root,
        )
    )
    assert created.directory == state.path("backups", "demo-api-20310203t040506z")
    assert created.archive_sha256 == "d" * 64
    assert created.session_ids == ["s1"]
    assert list(created.manifest) == _MANIFEST_KEYS
    assert created.manifest["backup_id"] == "demo-api-20310203t040506z"
    assert created.manifest["workspace_backup"] == "guest-archive"
    assert created.manifest["categories_included"] == [
        "source",
        "git",
        "sessions",
        "configuration",
    ]
    assert created.manifest["archive"] == {
        "path": "backup.tar.gz",
        "sha256": "d" * 64,
        "compressed_bytes": 12,
        "members": 1,
    }
    assert created.manifest["sessions"] == {"count": 1, "ids": ["s1"], "path": "sessions"}
    assert archive.manifest == created.manifest
    assert events == ["index:demo-api-20310203t040506z"]

    host_plan = BackupPlan(
        backup_id="demo-api-20310203t040506z",
        project="demo-api",
        sandbox=_sandbox_info(),
        workspace="/host/project",
        categories=backup_domain.backup_categories(workspace_mount=WorkspaceMountMode.HOST),
        session_count=0,
        archive_estimate=backup_domain.backup_archive_estimate(
            workspace_mount=WorkspaceMountMode.HOST
        ),
        workspace_mount=backup_domain.backup_workspace_mount(
            workspace_mount=WorkspaceMountMode.HOST
        ),
    )
    host_manifest = backup_domain.build_backup_manifest(
        host_plan,
        BackupManifestData(
            created_at="2031-02-03T04:05:06Z",
            configuration_hashes={"project": "e" * 64},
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
    assert host_manifest["categories_included"] == ["sessions", "configuration"]


class _RestoreArchive:
    def __init__(
        self,
        entry: BackupIndexEntry | None,
        manifest: dict[str, object] | None = None,
    ) -> None:
        self.entry = entry
        self.manifest = manifest
        self.validate_calls: list[tuple[str, int]] = []

    def find_backup_entry(self, state: object, backup_id: str) -> BackupIndexEntry | None:
        del state
        if self.entry is not None and self.entry.backup_id == backup_id:
            return self.entry
        return None

    def validate_backup(
        self, backup_dir: str | Path, *, max_uncompressed_gib: int
    ) -> dict[str, object]:
        self.validate_calls.append((str(backup_dir), max_uncompressed_gib))
        assert self.manifest is not None
        return self.manifest


def test_restore_typed_manifest_path(repo_root: Path) -> None:
    platform = repository(repo_root).platform()
    entry = BackupIndexEntry(
        backup_id="backup-1",
        project="source-api",
        path="/state/backups/backup-1",
        created_at="2031-02-03T04:05:06Z",
        complete=True,
        restore_test_status="passed",
    )

    def unexpected(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("restore ports should not be used by prepare_backup")

    ports = RestoreProjectPorts(
        platform=platform,
        state=SimpleNamespace(),  # type: ignore[arg-type]
        archive=_RestoreArchive(entry, {"workspace_backup": "guest-archive"}),
        load_context=unexpected,  # type: ignore[arg-type]
        runner_factory=unexpected,  # type: ignore[arg-type]
        commissioning_ports_for=unexpected,  # type: ignore[arg-type]
    )
    service = RestoreProjectService(ports)
    with pytest.raises(ConflictError, match="backup is not in the local index: missing"):
        service.prepare_backup("missing")

    source = service.prepare_backup("backup-1")
    assert source == RestoreBackupSource(
        backup_id="backup-1",
        entry=entry,
        manifest={"workspace_backup": "guest-archive"},
    )
    assert ports.archive.validate_calls == [(entry.path, 5)]

    host_entry = dataclasses.replace(entry, backup_id="host-backup")
    host_ports = RestoreProjectPorts(
        platform=platform,
        state=SimpleNamespace(),  # type: ignore[arg-type]
        archive=_RestoreArchive(host_entry, {"workspace_backup": "host-skipped"}),
        load_context=ports.load_context,
        runner_factory=ports.runner_factory,
        commissioning_ports_for=ports.commissioning_ports_for,
    )
    with pytest.raises(SecurityBlock, match="host-skipped backups"):
        RestoreProjectService(host_ports).prepare_backup("host-backup")

    plan_data = RestorePlanData(
        backup_id="backup-1",
        source_project="source-api",
        target_name="target-api",
        target_workspace="/home/agent/workspace/target-api",
        entry=entry,
        native_output="ENVIRONMENT",
        archive_sha256="a" * 64,
        manifest=source.manifest,
        context=SimpleNamespace(),  # type: ignore[arg-type]
        commissioning_ports=SimpleNamespace(),  # type: ignore[arg-type]
    )
    assert plan_data.entry_path == entry.path


def test_scaffold_request_mountless_and_host_shape(repo_root: Path, tmp_path: Path) -> None:
    mountless = tmp_path / "mountless"
    mountless.mkdir()
    result_obj = bootstrap.build_scaffold_project_service(repo_root).scaffold_project(
        ScaffoldProjectRequest(
            project_root=mountless,
            name="demo",
            template="base",
            profiles=["base", "local-only"],
        )
    )
    assert result_obj.workspace_mount == "none"
    manifest = yaml.safe_load((mountless / ".sandbox" / "sandbox.yaml").read_text("utf-8"))
    assert manifest["workspace"] == {
        "directory": "/home/agent/workspace/demo",
        "git": {"mode": "init", "branch": "main"},
    }
    environment = yaml.safe_load((mountless / ".sandbox" / "demo.sbxenv.yaml").read_text("utf-8"))
    assert "workspace" not in environment

    host = tmp_path / "host"
    host.mkdir()
    host_result = bootstrap.build_scaffold_project_service(repo_root).scaffold_project(
        ScaffoldProjectRequest(
            project_root=host,
            name="demo-host",
            template="base",
            workspace_mount=WorkspaceMountMode.HOST,
            profiles=["base", "local-only"],
        )
    )
    assert host_result.workspace_mount == "host"
    host_manifest = yaml.safe_load((host / ".sandbox" / "sandbox.yaml").read_text("utf-8"))
    assert host_manifest["workspace"] == {"mount": "host", "git": {"mode": "existing"}}
    host_environment = yaml.safe_load(
        (host / ".sandbox" / "demo-host.sbxenv.yaml").read_text("utf-8")
    )
    assert host_environment["workspace"] == ".."


def test_scaffold_request_profiles_inference_and_error_order(
    repo_root: Path, tmp_path: Path
) -> None:
    service = bootstrap.build_scaffold_project_service(repo_root)
    with pytest.raises(ConfigError, match="profiles may not be combined"):
        service.scaffold_project(
            ScaffoldProjectRequest(
                project_root=tmp_path / "missing",
                profiles=["base"],
                extra_profiles=("git",),
            )
        )
    inference_root = tmp_path / "inference"
    inference_root.mkdir()
    with pytest.raises(ConfigError, match="requires --llm-endpoint"):
        service.scaffold_project(
            ScaffoldProjectRequest(
                project_root=inference_root,
                name="demo",
                template="base",
                profiles=["local-llm"],
                inference_mode="hosted",
            )
        )
    assert not (inference_root / ".sandbox" / "sandbox.yaml").exists()


def test_scaffold_request_domain_models_and_manifest_rules() -> None:
    assert starter_environment(StarterEnvironmentRequest(name="demo")) == {
        "schemaVersion": "1",
        "name": "demo",
        "agent": "opencode",
    }
    assert (
        starter_environment(
            StarterEnvironmentRequest(name="demo", workspace_mount=WorkspaceMountMode.HOST)
        )["workspace"]
        == ".."
    )
    assert build_workspace_block(
        WorkspaceBlockRequest(name="demo", workspace_mount=WorkspaceMountMode.HOST)
    ) == {"mount": "host", "git": {"mode": "existing"}}
    manifest_spec = StarterManifestSpec(
        name="demo",
        template="base",
        profiles=["base", "local-only"],
        inference_mode="local-only",
    )
    assert build_starter_manifest(manifest_spec)["workspace"] == {
        "directory": "/home/agent/workspace/demo",
        "git": {"mode": "init", "branch": "main"},
    }
    with pytest.raises(ConfigError, match="connection must be"):
        build_starter_manifest(
            StarterManifestSpec(
                name="demo",
                template="base",
                profiles=["base"],
                connection="cloud",
                inference_mode="invalid",
            )
        )
    assert scaffold_domain.validate_profile_selection(
        ProfileSelectionRequest(profiles=["base", "base", "local-only"])
    ) == ["base", "local-only"]
    assert scaffold_domain.build_environment_files(
        EnvironmentFilesRequest(
            name="demo",
            template="python",
            template_layer=TemplateLayerPresence.PRESENT,
        )
    ) == [
        "catalog:environments/base.sbxenv.yaml",
        "catalog:environments/python.sbxenv.yaml",
        "demo.sbxenv.yaml",
    ]
    assert StarterProfileRequest(template_name="base").inference_mode == "local-only"


def test_policy_composition_request_and_typed_rule_entries(repo_root: Path) -> None:
    catalog = repository(repo_root)
    composed = compose_profiles(
        ProfileCompositionRequest(
            profile_names=["local-only"],
            project_allow=[ProfileRuleSpec("allowed.example.com:443")],
            project_deny=[
                {
                    "destination": "${BLOCKED}:443",
                    "reason": "blocked by test",
                }
            ],
            variables={"BLOCKED": "blocked.example.com"},
            profiles=catalog,
        )
    )
    assert [rule.destination for rule in composed.allows] == ["allowed.example.com:443"]
    assert "blocked.example.com:443" in [rule.destination for rule in composed.denies]
    assert composed.suppressed_allows == []

    suppressed = compose_profiles(
        ProfileCompositionRequest(
            profile_names=[],
            project_allow=[ProfileRuleSpec("blocked.example.com:443")],
            project_deny=[ProfileRuleSpec("blocked.example.com:443", decision="deny")],
            profiles=catalog,
        )
    )
    assert suppressed.allows == []
    assert [rule.destination for rule in suppressed.suppressed_allows] == [
        "blocked.example.com:443"
    ]
    assert suppressed.denies[0].decision == "deny"
    assert ProfileRuleSpec("example.com:443", decision="allow").query is None

    with pytest.raises(ConfigError, match="profile catalog is required"):
        compose_profiles(
            ProfileCompositionRequest(
                profile_names=[],
                project_allow=[],
                project_deny=[],
            )
        )


class _RemovalEnvironment:
    def find_sandbox(self, name: str) -> dict[str, object] | None:
        return {"name": name}

    def inspect_sandbox(self, name: str) -> SandboxInfo:
        return _sandbox_info(name)

    def remove_environment(self, request: EnvironmentRemoveRequest) -> None:
        del request


class _RemovalArchive:
    def __init__(self, latest: BackupIndexEntry | None) -> None:
        self.latest = latest

    def latest_backup_for_project(self, state: object, project: str) -> BackupIndexEntry | None:
        del state, project
        return self.latest

    def validate_backup(self, backup_dir: str | Path, *, max_uncompressed_gib: int) -> object:
        del backup_dir, max_uncompressed_gib
        return {}


class _RemovalHasher:
    def file_sha256(self, path: str | Path) -> str:
        del path
        return "a" * 64

    def file_sha256_str(self, text: str) -> str:
        del text
        return "b" * 64


def test_removal_acknowledgement_strict_vs_acknowledged(repo_root: Path, tmp_path: Path) -> None:
    state = StateStore(tmp_path / "state")
    context = load_project_context(
        "demo-api", root=repo_root, state=state, runner=FakeRunner(lambda argv, _kw: result(argv))
    )
    service = RemoveProjectService(
        RemoveProjectPorts(
            environment=_RemovalEnvironment(),  # type: ignore[arg-type]
            archive=_RemovalArchive(None),  # type: ignore[arg-type]
            hasher=_RemovalHasher(),
        )
    )
    inspection = RemovalInspection(name="demo-api", sandbox=_sandbox_info(), warnings=[])
    with pytest.raises(SecurityBlock, match="no complete backup is registered"):
        service.plan(
            context,
            inspection,
            acknowledgement=UnverifiedBackupAcknowledgement.NOT_ACKNOWLEDGED,
        )
    plan = service.plan(
        context,
        inspection,
        acknowledgement=UnverifiedBackupAcknowledgement.ACKNOWLEDGED,
    )
    assert plan == RemovalPlanData(
        name="demo-api",
        sandbox=_sandbox_info(),
        latest=None,
        warnings=["no complete backup is registered for this project"],
        host_workspace=None,
    )


class _ConnectEnvironment:
    def find_sandbox(self, name: str) -> dict[str, object] | None:
        return {"name": name}

    def inspect_sandbox(self, name: str) -> SandboxInfo:
        return _sandbox_info(name)


class _ConnectSettings:
    def load_metadata(self, extra_keys: Sequence[str] = ()) -> dict[str, SettingMeta]:
        del extra_keys
        return _parse_metadata(settings_payload())


class _ConnectGuest:
    def configure_opencode_service(self, sandbox: str, port: str) -> GuestCommandResult:
        del sandbox, port
        return GuestCommandResult(("sbx",), 0, "running", "")


class _ConnectSsh:
    def inspect(self, sandbox_name: str) -> SimpleNamespace:
        del sandbox_name
        return SimpleNamespace(returncode=0, values={"proxycommand": "ssh -W"})


def test_connect_managed_selection_mapping(repo_root: Path, tmp_path: Path) -> None:
    state = StateStore(tmp_path / "state")
    context = load_project_context(
        "demo-api", root=repo_root, state=state, runner=FakeRunner(lambda argv, _kw: result(argv))
    )
    context.project = dataclasses.replace(
        context.project,
        opencode=dataclasses.replace(context.project.opencode, connection="desktop-ssh"),
    )
    service = ConnectProjectService(
        ConnectProjectPorts(
            environment=_ConnectEnvironment(),  # type: ignore[arg-type]
            settings=_ConnectSettings(),  # type: ignore[arg-type]
            guest=_ConnectGuest(),  # type: ignore[arg-type]
            ssh=_ConnectSsh(),  # type: ignore[arg-type]
        )
    )
    inspection = ConnectInspection(name="demo-api", sandbox=_sandbox_info(), findings=[])
    desktop = service.plan(
        context, inspection, managed_service=ManagedServiceSelection.PROJECT_DEFAULT
    )
    assert desktop.strategy == STRATEGY_DESKTOP
    assert desktop.managed is None

    selected = service.plan(context, inspection, managed_service=ManagedServiceSelection.SELECTED)
    assert selected.strategy == STRATEGY_MANAGED
    assert selected.managed is not None
    assert selected.managed.guest_port == context.platform.connection.guest_port

    context.project = dataclasses.replace(
        context.project,
        opencode=dataclasses.replace(context.project.opencode, connection="managed-server"),
    )
    project_default = service.plan(
        context, inspection, managed_service=ManagedServiceSelection.PROJECT_DEFAULT
    )
    assert project_default.strategy == STRATEGY_MANAGED
    assert project_default.managed is not None


class _SettingsGateway:
    def __init__(self, metadata: dict[str, SettingMeta]) -> None:
        self.metadata = dict(metadata)
        self.load_calls: list[tuple[str, ...]] = []
        self.executed: list[object] = []

    def load_metadata(self, extra_keys: Sequence[str] = ()) -> dict[str, SettingMeta]:
        self.load_calls.append(tuple(extra_keys))
        return dict(self.metadata)

    def get_metadata(self, key: str) -> SettingMeta:
        return self.metadata[key]

    def execute(self, change: Any) -> None:
        self.executed.append(change)
        current = self.metadata[change.key]
        self.metadata[change.key] = dataclasses.replace(
            current, value=change.desired, source="override"
        )


def test_settings_confirmation_gate_and_apply() -> None:
    metadata = {
        "k": SettingMeta(
            key="k",
            type=SettingType.INT,
            value=1,
            default=0,
            source="default",
            requires_restart=True,
        )
    }
    changes = plan_settings(metadata, {"k": 5}, [])
    gateway = _SettingsGateway(metadata)
    with pytest.raises(
        SecurityBlock, match="explicit confirmation is required before applying host settings"
    ):
        apply_settings_with_gateway(
            gateway, changes, confirmation=Confirmation.UNCONFIRMED, extra_keys=("k",)
        )
    assert gateway.load_calls == []
    assert gateway.executed == []

    applied = apply_settings_with_gateway(
        gateway, changes, confirmation=Confirmation.CONFIRMED, extra_keys=("k",)
    )
    assert applied.applied == [changes[0]]
    assert applied.skipped == []
    assert applied.restart_required is True
    assert applied.post_metadata["k"].value == 5
    assert gateway.load_calls == [("k",), ("k",)]
    assert gateway.executed == [changes[0]]


def test_runner_options_forwarding(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tool = tmp_path / "sbx"
    tool.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    tool.chmod(tool.stat().st_mode | stat.S_IXUSR)
    captured: list[dict[str, Any]] = []

    def fake_run(command: list[str], **kwargs: Any) -> SimpleNamespace:
        del command
        captured.append(dict(kwargs))
        return SimpleNamespace(returncode=0, stdout="out", stderr="err")

    monkeypatch.setattr(native_runner.subprocess, "run", fake_run)
    runner = Runner(
        path_env=str(tmp_path),
        env={"PATH": str(tmp_path), "BASE": "1"},
        timeout=7.5,
    )
    assert runner.run(["sbx", "ls"]).returncode == 0
    assert captured[0]["timeout"] == 7.5
    assert captured[0]["cwd"] is None
    assert captured[0]["env"] == {"PATH": str(tmp_path), "BASE": "1"}
    assert captured[0]["input"] is None
    assert captured[0]["shell"] is False

    options = CommandOptions(
        timeout=60,
        failure_mode=CommandFailureMode.RETURN,
        cwd=tmp_path,
        env={"EXTRA": "2"},
        input_text="stdin",
    )
    assert runner.run(["sbx", "ls"], options=options).stdout == "out"
    assert captured[1]["timeout"] == 60
    assert captured[1]["cwd"] == str(tmp_path)
    assert captured[1]["env"] == {
        "PATH": str(tmp_path),
        "BASE": "1",
        "EXTRA": "2",
    }
    assert captured[1]["input"] == "stdin"
    assert captured[1]["shell"] is False

    with pytest.raises(SecurityBlock, match="cloud selection is forbidden"):
        runner.run(["sbx", "ls"], options=CommandOptions(env={"SBX_CLOUD": "1"}))


def test_runner_default_raise_vs_return_failure_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tool = tmp_path / "sbx"
    tool.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    tool.chmod(tool.stat().st_mode | stat.S_IXUSR)

    def fake_run(command: list[str], **kwargs: Any) -> SimpleNamespace:
        del command, kwargs
        return SimpleNamespace(returncode=3, stdout="", stderr="failed")

    monkeypatch.setattr(native_runner.subprocess, "run", fake_run)
    runner = Runner(path_env=str(tmp_path), env={"PATH": str(tmp_path)})
    with pytest.raises(RuntimeFailure, match=r"command failed \(3\)"):
        runner.run(["sbx", "ls"])
    returned = runner.run(
        ["sbx", "ls"],
        options=CommandOptions(failure_mode=CommandFailureMode.RETURN),
    )
    assert returned.returncode == 3
    assert returned.stderr == "failed"


def test_lock_blocking_and_nonblocking_modes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = StateStore(tmp_path / "state")
    with store.lock("held"), pytest.raises(RuntimeFailure, match="lock is already held: held"):
        store.lock("held", wait_mode=LockWaitMode.NONBLOCKING).__enter__()

    flags_seen: list[int] = []
    monkeypatch.setattr(state_store.fcntl, "flock", lambda _fd, flags: flags_seen.append(flags))
    with store.lock("demo-lock"):
        pass
    with store.lock("demo-lock", wait_mode=LockWaitMode.NONBLOCKING):
        pass
    assert flags_seen == [
        fcntl.LOCK_EX,
        fcntl.LOCK_UN,
        fcntl.LOCK_EX | fcntl.LOCK_NB,
        fcntl.LOCK_UN,
    ]


def test_reference_existence_required_vs_optional(repo_root: Path, tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    existing = root / "present.yaml"
    existing.write_text("a: 1\n", encoding="utf-8")
    assert (
        config_files.resolve_repo_path(root, "present.yaml", existence=ReferenceExistence.REQUIRED)
        == existing.resolve()
    )
    optional = config_files.resolve_repo_path(
        root, "future.yaml", existence=ReferenceExistence.OPTIONAL
    )
    assert optional == (root / "future.yaml").resolve()
    with pytest.raises(ConfigError, match=r"configuration path does not exist: future\.yaml"):
        config_files.resolve_repo_path(root, "future.yaml")

    catalog = repository(repo_root)
    assert catalog.resolve_reference("config/opencode/base.json").is_file()
    with pytest.raises(ConfigError, match="does not exist"):
        catalog.resolve_reference("config/opencode/missing.json")
    resolved = catalog.resolve_reference(
        "config/opencode/missing.json", existence=ReferenceExistence.OPTIONAL
    )
    assert resolved == repo_root / "config" / "opencode" / "missing.json"
    with pytest.raises(ConfigError, match="may not contain"):
        config_files.resolve_repo_path(
            root, "../outside.yaml", existence=ReferenceExistence.OPTIONAL
        )
    outside = tmp_path / "outside.yaml"
    outside.write_text("a: 1\n", encoding="utf-8")
    (root / "link.yaml").symlink_to(outside)
    with pytest.raises(ConfigError, match="escapes the reviewed root"):
        config_files.resolve_repo_path(root, "link.yaml", existence=ReferenceExistence.OPTIONAL)


def test_environment_create_remove_confirmation_and_approval_gates(tmp_path: Path) -> None:
    files = [_env_file(tmp_path)]
    recorded: list[tuple[list[str], dict[str, Any]]] = []

    def handler(argv: list[str], kwargs: dict[str, Any]) -> Any:
        recorded.append((list(argv), dict(kwargs)))
        if argv[:2] == ["sbx", "ls"]:
            return result(argv, stdout="[]")
        if argv[:2] == ["sbx", "inspect"]:
            return result(argv, stdout=json.dumps(inspect_payload("demo-api")))
        return result(argv)

    runner = FakeRunner(handler)
    gateway = SbxEnvironmentGateway(runner)
    with pytest.raises(SecurityBlock, match="explicit confirmation is required before creating"):
        gateway.create_environment(
            EnvironmentCreateRequest(
                files=files,
                name="demo-api",
                confirmation=Confirmation.UNCONFIRMED,
            )
        )
    assert runner.calls == []

    assert (
        gateway.create_environment(
            EnvironmentCreateRequest(
                files=files,
                name="demo-api",
                confirmation=Confirmation.CONFIRMED,
                native_plan=NativePlanApproval.APPROVED,
            )
        )
        == []
    )
    create_call = next(call for call in runner.calls if call[:3] == ["sbx", "env", "create"])
    assert create_call == [
        "sbx",
        "env",
        "create",
        "--name",
        "demo-api",
        "--force",
        str(tmp_path / "layer.sbxenv.yaml"),
    ]

    runner.calls.clear()
    recorded.clear()
    with pytest.raises(SecurityBlock, match="explicit confirmation is required before removing"):
        gateway.remove_environment(
            EnvironmentRemoveRequest(
                files=files,
                name="demo-api",
                confirmation=Confirmation.UNCONFIRMED,
            )
        )
    assert runner.calls == []
    gateway.remove_environment(
        EnvironmentRemoveRequest(
            files=files,
            name="demo-api",
            confirmation=Confirmation.CONFIRMED,
        )
    )
    assert runner.calls == [
        ["sbx", "stop", "demo-api"],
        [
            "sbx",
            "env",
            "rm",
            "--name",
            "demo-api",
            str(tmp_path / "layer.sbxenv.yaml"),
        ],
        ["sbx", "ls", "--format", "json"],
    ]
    assert recorded[0][1] == {"options": CommandOptions(failure_mode=CommandFailureMode.RETURN)}


def test_opencode_composition_request_typed_path(repo_root: Path) -> None:
    store = OpenCodeStore(repository(repo_root))
    composed = store.compose_config(
        OpenCodeCompositionRequest(
            files=("config/opencode/base.json",),
            inference_mode="hosted",
        )
    )
    assert isinstance(composed, dict)
    assert composed
    assert isinstance(ScaffoldFileWriteRequest.__doc__, str)


def _annotation_expressions(tree: ast.AST) -> list[ast.expr]:
    expressions: list[ast.expr] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.arg) and node.annotation is not None:
            expressions.append(node.annotation)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.returns is not None:
                expressions.append(node.returns)
        elif isinstance(node, ast.AnnAssign):
            expressions.append(node.annotation)
    return expressions


def _annotation_has_any(annotation: ast.expr) -> bool:
    for child in ast.walk(annotation):
        if isinstance(child, ast.Name) and child.id == "Any":
            return True
        if isinstance(child, ast.Attribute) and child.attr == "Any":
            return True
    return False


def test_services_have_no_any_annotations() -> None:
    offenders = [
        f"{path.name}:{annotation.lineno}"
        for path in sorted((_ROOT / "services").glob("*.py"))
        for annotation in _annotation_expressions(ast.parse(path.read_text(encoding="utf-8")))
        if _annotation_has_any(annotation)
    ]
    assert offenders == []


def _service_callables(
    path: Path,
) -> list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    callables: list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]] = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if not node.name.startswith("_"):
                callables.append(("", node))
        elif isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
            callables.extend(
                (node.name, item)
                for item in node.body
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
                and not item.name.startswith("_")
            )
    return callables


def _is_boolean_flag(annotation: ast.expr | None) -> bool:
    if annotation is None:
        return False
    return ast.unparse(annotation) in {"bool", "bool | None"}


def _callable_signature_offenders(
    path_name: str,
    owner: str,
    function: ast.FunctionDef | ast.AsyncFunctionDef,
) -> list[str]:
    positional = [
        arg
        for arg in function.args.posonlyargs + function.args.args
        if arg.arg not in {"self", "cls"}
    ]
    parameters = [*positional, *function.args.kwonlyargs]
    label = f"{path_name}:{owner}.{function.name}"
    offenders: list[str] = []
    if len(parameters) > 4:
        offenders.append(f"{label}: too many params")
    offenders.extend(
        f"{label}.{arg.arg}: boolean flag" for arg in parameters if _is_boolean_flag(arg.annotation)
    )
    defaults = [
        *function.args.defaults,
        *(item for item in function.args.kw_defaults if item is not None),
    ]
    if any(
        isinstance(default, ast.Constant) and isinstance(default.value, bool)
        for default in defaults
    ):
        offenders.append(f"{label}: boolean default")
    return offenders


def test_public_service_callables_use_small_typed_signatures() -> None:
    offenders = [
        offender
        for path in sorted((_ROOT / "services").glob("*.py"))
        for owner, function in _service_callables(path)
        for offender in _callable_signature_offenders(path.name, owner, function)
    ]
    assert offenders == []


def _public_symbols(
    path: Path,
) -> list[tuple[str, ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef]]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    symbols: list[tuple[str, ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef]] = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if not node.name.startswith("_"):
                symbols.append((node.name, node))
        elif isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
            symbols.append((node.name, node))
            symbols.extend(
                (f"{node.name}.{item.name}", item)
                for item in node.body
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
                and not item.name.startswith("_")
            )
    return symbols


def test_public_domain_service_adapter_symbols_have_docstrings() -> None:
    missing = [
        f"{path.name}:{label}"
        for package in ("domain", "services", "adapters")
        for path in sorted((_ROOT / package).glob("*.py"))
        for label, symbol in _public_symbols(path)
        if not (ast.get_docstring(symbol) or "").strip()
    ]
    assert missing == []
