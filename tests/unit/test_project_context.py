"""Focused tests for typed project context and shared receipt services."""

from __future__ import annotations

import ast
import dataclasses
import json
import logging
import sys
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from sandboxspec.adapters import config_files
from sandboxspec.adapters.config_files import ConfigFileHasher
from sandboxspec.adapters.opencode_store import OpenCodeStore
from sandboxspec.adapters.sbx_environment import SbxEnvironmentGateway
from sandboxspec.adapters.state_store import StateStore
from sandboxspec.domain import project as project_domain
from sandboxspec.domain.environment import NativeEnvFile
from sandboxspec.domain.errors import ConfigError, ConflictError
from sandboxspec.domain.guardrails import GuardrailFinding
from sandboxspec.domain.network import PolicyApplyResult
from sandboxspec.domain.project import (
    InferenceSpec,
    ProjectSource,
    Receipt,
    WorkspaceContract,
    WorkspaceGitSpec,
    WorkspaceReceipt,
    normalize_inference_endpoint,
    project_source_for,
    receipt_config_hashes,
    receipt_owned_rule_ids,
    receipt_sandbox_id,
    receipt_workspace,
    resolve_project_source,
    workspace_contract_record,
)
from sandboxspec.domain.templates import BootstrapResult, GuestInfo
from sandboxspec.services import project_context as context_service
from sandboxspec.services.ports import (
    CommandResultView,
    CommandRunner,
    EnvironmentCompositionLoader,
    FileHasher,
    ProjectCatalog,
    StateRepository,
)
from sandboxspec.services.project_context import (
    ProjectContext,
    ProjectContextPorts,
    ProjectContextService,
    config_hashes,
    kits_fingerprint,
    network_fingerprint,
    opencode_json,
    project_path,
    project_source,
    recreation_reasons,
    template_fingerprint,
    warnings_fingerprint,
)
from sandboxspec.services.receipts import (
    BackupReceiptUpdate,
    ProvisionReceiptRequest,
    ReceiptBuilder,
    ReceiptService,
    ReconcileReceiptRequest,
    RestoreReceiptRequest,
    safe_receipt_value,
)
from tests.fake_runner import FakeRunner, result
from tests.support import (
    load_project_context,
    provision_plan,
    repository,
)

_ROOT = Path(__file__).resolve().parents[2] / "src" / "sandboxspec"
_FIXED_NOW = "2026-01-02T03:04:05Z"
_OWNERSHIP_NOTE = [
    "Native state is authoritative; this receipt records declared intent and ownership only.",
]
_RESTORE_NOTE = [
    "Application tests and GUI checks remain required before declaring recovery verified.",
]
_PROVISION_KEYS = [
    "schema_version",
    "project",
    "status",
    "updated_at",
    "security_mode",
    "workspace",
    "source",
    "kits",
    "accepted_warnings",
    "config_hashes",
    "sandbox",
    "policy",
    "template",
    "opencode",
    "connection",
    "inference",
    "notes",
]
_RESTORE_KEYS = [
    "schema_version",
    "project",
    "status",
    "updated_at",
    "security_mode",
    "workspace",
    "source",
    "kits",
    "accepted_warnings",
    "config_hashes",
    "sandbox",
    "notes",
    "restore",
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


def _runner() -> FakeRunner:
    def handler(argv: list[str], _kwargs: dict[str, Any]):
        if argv[:3] == ["sbx", "env", "plan"]:
            return result(argv, stdout="ENVIRONMENT\n  Name: demo-api\n")
        if argv[:3] == ["sbx", "policy", "ls"]:
            return result(argv, stdout=json.dumps({"rules": []}))
        if argv[:2] == ["sbx", "ls"]:
            return result(argv, stdout="[]")
        return result(argv)

    return FakeRunner(handler)


def _loaded_context(repo_root: Path, tmp_path: Path) -> ProjectContext:
    state = StateStore(tmp_path / "state")
    return load_project_context("demo-api", root=repo_root, state=state, runner=_runner())


def _warning() -> GuardrailFinding:
    return GuardrailFinding("S02", "workspace", "host mount exposed", "environment")


def _bootstrap() -> BootstrapResult:
    guest = GuestInfo(
        user="agent",
        uid="1000",
        home="/home/agent",
        cwd="/home/agent/workspace",
        arch="aarch64",
        os_id="debian",
        os_version="13",
        os_pretty="Debian GNU/Linux 13",
        tools={"python3": "/usr/bin/python3"},
    )
    return BootstrapResult(guest=guest, checks=[{"argv": "check", "output": "ok"}])


class _RecordingEnvironment:
    def __init__(self, inner: SbxEnvironmentGateway) -> None:
        self.inner = inner
        self.calls: list[tuple[str, str | Path | None]] = []

    def load_composition(
        self,
        project_spec: Any,
        *,
        project_root: str | Path | None = None,
    ) -> list[Any]:
        self.calls.append((project_spec.name, project_root))
        return self.inner.load_composition(project_spec, project_root=project_root)


class _RecordingOpenCode:
    def __init__(self, inner: OpenCodeStore) -> None:
        self.inner = inner
        self.calls: list[dict[str, object]] = []

    def compose_config(
        self,
        files: Sequence[str],
        *,
        local_endpoint: str | None = None,
        inference_mode: str,
        project_root: str | Path | None = None,
        variables: Mapping[str, str] | None = None,
    ) -> dict[str, object]:
        self.calls.append(
            {
                "files": tuple(files),
                "local_endpoint": local_endpoint,
                "inference_mode": inference_mode,
                "project_root": project_root,
                "variables": None if variables is None else dict(variables),
            }
        )
        return self.inner.compose_config(
            files,
            local_endpoint=local_endpoint,
            inference_mode=inference_mode,
            project_root=project_root,
            variables=variables,
        )

    def write_composed_config(self, path: str | Path, composed: Mapping[str, object]) -> Path:
        return self.inner.write_composed_config(path, composed)


class _RecordingHasher:
    def __init__(self, inner: ConfigFileHasher) -> None:
        self.inner = inner
        self.file_calls: list[Path] = []
        self.text_calls: list[str] = []

    def file_sha256(self, path: str | Path) -> str:
        self.file_calls.append(Path(path))
        return self.inner.file_sha256(path)

    def file_sha256_str(self, text: str) -> str:
        self.text_calls.append(text)
        return self.inner.file_sha256_str(text)


class _StaticState:
    def __init__(self, receipt: Receipt | None = None) -> None:
        self.receipt = receipt
        self.read_calls: list[str] = []
        self.writes: list[tuple[str, Receipt]] = []

    def read_receipt(self, project_name: str) -> Receipt | None:
        self.read_calls.append(project_name)
        return self.receipt

    def now(self) -> str:
        return _FIXED_NOW

    def write_receipt(self, project_name: str, receipt: Receipt) -> Path:
        self.writes.append((project_name, receipt))
        self.receipt = receipt
        return Path("receipt.json")


def _service_with_spies(
    repo_root: Path, state: Any, runner: FakeRunner
) -> tuple[ProjectContextService, _RecordingEnvironment, _RecordingOpenCode, _RecordingHasher]:
    catalog = repository(repo_root)
    environment = _RecordingEnvironment(SbxEnvironmentGateway(runner, catalog=catalog))
    opencode = _RecordingOpenCode(OpenCodeStore(catalog))
    hasher = _RecordingHasher(ConfigFileHasher())
    service = ProjectContextService(
        root=repo_root,
        ports=ProjectContextPorts(
            catalog=catalog,
            environment=environment,
            opencode_store=opencode,
            state=state,
            runner=runner,
        ),
    )
    return service, environment, opencode, hasher


def _last_written(state: _StaticState) -> Receipt:
    assert state.writes
    project_name, receipt = state.writes[-1]
    assert project_name == "demo-api"
    return receipt


def test_context_and_receipt_services_use_only_domain_and_ports() -> None:
    allowed_services = {
        "services/project_context.py": {
            "sandboxspec.services",
            "sandboxspec.services.ports",
            "sandboxspec.services.policy_reconciliation",
        },
        "services/receipts.py": {
            "sandboxspec.services.ports",
            "sandboxspec.services.project_context",
        },
    }
    for relative, allowed in allowed_services.items():
        imports = _imports(_ROOT / relative)
        sandbox_imports = {name for name in imports if name.startswith("sandboxspec.")}
        assert sandbox_imports
        for name in sandbox_imports:
            assert name.startswith("sandboxspec.domain") or name in allowed, name
        assert not [
            name
            for name in imports
            if name.startswith(
                (
                    "sandboxspec.adapters",
                    "sandboxspec.bootstrap",
                    "sandboxspec.config",
                    "sandboxspec.entrypoints",
                )
            )
        ]
        assert "sandboxspec.project" not in imports
        assert "sandboxspec.verify" not in imports
        external = imports - sandbox_imports
        assert all(name.split(".", 1)[0] in sys.stdlib_module_names for name in external)


def test_runtime_ports_are_satisfied_by_domain_adapters(tmp_path: Path, repo_root: Path) -> None:
    runner = _runner()
    catalog = repository(repo_root)
    state = StateStore(tmp_path / "state")
    assert isinstance(runner, CommandRunner)
    assert isinstance(result(["sbx"]), CommandResultView)
    assert isinstance(ConfigFileHasher(), FileHasher)
    assert isinstance(catalog, ProjectCatalog)
    assert isinstance(SbxEnvironmentGateway(runner, catalog=catalog), EnvironmentCompositionLoader)
    assert isinstance(state, StateRepository)


def test_domain_typed_provenance_and_workspace_helpers(tmp_path: Path, repo_root: Path) -> None:
    context = _loaded_context(repo_root, tmp_path)
    legacy = project_source_for(tmp_path / "catalog", None)
    assert legacy == ProjectSource("legacy", str((tmp_path / "catalog").resolve()))
    assert legacy.to_dict() == {
        "layout": "legacy",
        "project_root": str((tmp_path / "catalog").resolve()),
    }
    workspace_root = (tmp_path / "workspace").resolve()
    workspace = project_source_for(tmp_path / "catalog", workspace_root)
    assert workspace == ProjectSource("workspace", str(workspace_root))
    assert project_source_for(context.root, None) == context.source

    typed_workspace = receipt_workspace(context.project.workspace)
    assert typed_workspace == WorkspaceReceipt(
        mount="none",
        directory="/home/agent/workspace/demo-api",
    )
    assert typed_workspace == context.workspace
    assert typed_workspace.to_dict() == {
        "mount": "none",
        "directory": "/home/agent/workspace/demo-api",
    }


def test_context_service_loads_through_ports_with_typed_context(
    repo_root: Path,
) -> None:
    state = _StaticState()
    runner = _runner()
    service, environment, opencode, hasher = _service_with_spies(repo_root, state, runner)
    context = service.load("demo-api")

    assert environment.calls == [("demo-api", None)]
    assert state.read_calls == ["demo-api"]
    assert len(opencode.calls) == 1
    call = opencode.calls[0]
    assert call["files"] == tuple(context.project.opencode.files)
    assert call["local_endpoint"] == "http://127.0.0.1:11434/v1"
    assert call["inference_mode"] == "local-only"
    assert call["project_root"] is None
    assert call["variables"] == context.variables

    assert context.receipt is None
    assert context.project_root is None
    assert context.source == ProjectSource("legacy", str(Path(repo_root).resolve()))
    assert context.workspace == WorkspaceReceipt(
        mount="none",
        directory="/home/agent/workspace/demo-api",
    )
    assert isinstance(context.files, list)
    assert isinstance(context.warnings, list)
    assert context.local_endpoint == "http://127.0.0.1:11434/v1"
    assert context.variables["SANDBOXSPEC_LOCAL_DESTINATION"] == "127.0.0.1:11434"
    assert "project.inference.local.endpoint" not in context.variable_resolutions
    assert hasher.file_calls == []
    assert hasher.text_calls == []


def test_context_service_config_hashes_use_hasher_port(repo_root: Path) -> None:
    state = _StaticState()
    service, _, _, hasher = _service_with_spies(repo_root, state, _runner())
    context = service.load("demo-api")
    hashes = config_hashes(context, hasher)
    assert hasher.file_calls == [project_path(context)]
    assert len(hasher.text_calls) == 3
    assert hashes["project"] == config_files.file_sha256(project_path(context))
    assert hashes["opencode"] == config_files.file_sha256_str(opencode_json(context))
    assert hashes["template"] == config_files.file_sha256_str(template_fingerprint(context))
    assert context_service.network_fingerprint(context.composed) in hasher.text_calls


def test_context_service_rejects_receipt_for_another_root(repo_root: Path, tmp_path: Path) -> None:
    other_root = (tmp_path / "other").resolve()
    receipt = Receipt.from_dict(
        {
            "project": "demo-api",
            "source": {"layout": "legacy", "project_root": str(other_root)},
        }
    )
    state = _StaticState(receipt=receipt)
    service, _, _, _ = _service_with_spies(repo_root, state, _runner())
    with pytest.raises(ConflictError, match="already recorded for another project root"):
        service.load("demo-api")
    assert state.read_calls == ["demo-api"]


def test_service_context_matches_legacy_shim_plan_and_hashes(
    repo_root: Path, tmp_path: Path
) -> None:
    legacy_state = StateStore(tmp_path / "legacy-state")
    legacy = load_project_context(
        "demo-api",
        root=repo_root,
        state=legacy_state,
        runner=_runner(),
    )
    state = _StaticState()
    service, _, _, _ = _service_with_spies(repo_root, state, _runner())
    direct = service.load("demo-api")
    hasher = ConfigFileHasher()
    assert config_hashes(direct, hasher) == config_hashes(legacy, hasher)
    assert provision_plan(direct) == provision_plan(legacy)
    assert opencode_json(direct) == opencode_json(legacy)
    assert template_fingerprint(direct) == template_fingerprint(legacy)
    assert kits_fingerprint(direct) == kits_fingerprint(legacy)
    assert warnings_fingerprint(direct.warnings) == warnings_fingerprint(legacy.warnings)
    assert recreation_reasons(direct) == recreation_reasons(legacy)


def test_domain_receipt_helpers_match_typed_projections(repo_root: Path, tmp_path: Path) -> None:
    context = _loaded_context(repo_root, tmp_path)
    assert receipt_sandbox_id(None) is None
    assert receipt_owned_rule_ids(None) == []
    assert receipt_config_hashes(None) == {}
    receipt = Receipt.from_dict(
        {
            "project": "demo-api",
            "sandbox": {"name": "demo-api", "id": "sandbox-9"},
            "policy": {"owned_rule_ids": ["rule-1", "rule-2"]},
            "config_hashes": {"project": "abc"},
        }
    )
    assert receipt_sandbox_id(receipt) == "sandbox-9"
    assert receipt_owned_rule_ids(receipt) == ["rule-1", "rule-2"]
    assert receipt_config_hashes(receipt) == {"project": "abc"}

    context.receipt = receipt.with_updates(
        inference=context.project.inference.to_dict(),
        connection={
            "strategy": context.project.opencode.connection,
            "host_port": context.project.opencode.host_port,
        },
        workspace=context.workspace.to_dict(),
        config_hashes=config_hashes(context, ConfigFileHasher()),
    )
    assert recreation_reasons(context) == []
    context.receipt = context.receipt.with_updates(workspace={"mount": "host", "directory": "/x"})
    assert recreation_reasons(context) == [
        "workspace mount contract changed (creation-time option)"
    ]


def test_safe_receipt_value_recursively_redacts_receipt_values() -> None:
    raw = {
        "token": "sk-abcdefghijklmnopqrstuvwx",
        "items": ["oc_sk_abcdefgh", {"note": "Authorization: Bearer supersecret"}],
        "count": 2,
    }
    redacted = safe_receipt_value(raw)
    assert redacted == {
        "token": "<redacted>",
        "items": ["<redacted>", {"note": "Authorization: Bearer <redacted>"}],
        "count": 2,
    }
    assert raw["token"].startswith("sk-")


def test_receipt_builder_provision_matches_legacy_fields(repo_root: Path, tmp_path: Path) -> None:
    context = _loaded_context(repo_root, tmp_path)
    bootstrap = _bootstrap()
    receipt = ReceiptBuilder().build_provisioned(
        context,
        updated_at=_FIXED_NOW,
        hashes=config_hashes(context, ConfigFileHasher()),
        request=ProvisionReceiptRequest(
            sandbox_id="sandbox-id-123",
            policy_result=PolicyApplyResult(
                added_rule_ids=["added-1"], revoked_rule_ids=["revoked-9"]
            ),
            bootstrap=bootstrap,
            status="commissioned",
            adopted_rule_ids=("adopted-1",),
            warnings=(_warning(),),
        ),
    )
    data = receipt.to_dict()
    assert list(data) == _PROVISION_KEYS
    assert data["schema_version"] == 1
    assert data["project"] == "demo-api"
    assert data["status"] == "commissioned"
    assert data["updated_at"] == _FIXED_NOW
    assert data["security_mode"] == "enforced"
    assert data["workspace"] == context.workspace.to_dict()
    assert data["source"] == project_source(context)
    assert data["kits"] == []
    assert data["accepted_warnings"] == [
        {"code": "S02", "field": "workspace", "source": "environment"}
    ]
    assert data["config_hashes"] == config_hashes(context, ConfigFileHasher())
    assert data["sandbox"] == {"name": "demo-api", "id": "sandbox-id-123"}
    assert data["policy"] == {
        "owned_rule_ids": ["added-1", "adopted-1"],
        "revoked_rule_ids": ["revoked-9"],
    }
    assert data["template"] == {
        "name": "python",
        "order": context.template.order,
        "packages": context.template.packages,
        "checks": bootstrap.checks,
    }
    assert data["opencode"] == {
        "files": list(context.project.opencode.files),
        "connection": context.project.opencode.connection,
    }
    assert data["connection"] == {
        "strategy": context.project.opencode.connection,
        "host_port": context.project.opencode.host_port,
    }
    assert data["inference"] == context.project.inference.to_dict()
    assert data["notes"] == _OWNERSHIP_NOTE


def test_receipt_builder_reconcile_merges_policy_and_preserves_base(
    repo_root: Path, tmp_path: Path
) -> None:
    context = _loaded_context(repo_root, tmp_path)
    context.receipt = Receipt.from_dict(
        {
            "schema_version": 1,
            "project": "demo-api",
            "status": "commissioned",
            "updated_at": "old",
            "policy": {
                "owned_rule_ids": ["owned-1"],
                "revoked_rule_ids": ["revoked-old"],
            },
            "last_backup": {"backup_id": "b1"},
            "sandbox": {"name": "demo-api", "id": "old-id"},
            "legacy_note": "keep",
        }
    )
    bootstrap = _bootstrap()
    reconciled = ReceiptBuilder().build_reconciled(
        context,
        updated_at=_FIXED_NOW,
        hashes=config_hashes(context, ConfigFileHasher()),
        request=ReconcileReceiptRequest(
            policy_result=PolicyApplyResult(
                added_rule_ids=["added-2"], revoked_rule_ids=["owned-1"]
            ),
            bootstrap=bootstrap,
            adopted_rule_ids=("adopted-2",),
            warnings=(GuardrailFinding("S03", "ports", "changed", "inspect"),),
        ),
    )
    data = reconciled.to_dict()
    assert data["status"] == "reconciled"
    assert data["updated_at"] == _FIXED_NOW
    assert data["policy"] == {"owned_rule_ids": ["added-2", "adopted-2"]}
    assert "revoked_rule_ids" not in data["policy"]
    assert data["last_backup"] == {"backup_id": "b1"}
    assert data["sandbox"] == {"name": "demo-api", "id": "old-id"}
    assert data["legacy_note"] == "keep"
    assert data["accepted_warnings"] == [{"code": "S03", "field": "ports", "source": "inspect"}]
    assert data["template"]["checks"] == bootstrap.checks
    assert data["workspace"] == context.workspace.to_dict()
    assert data["source"] == project_source(context)
    assert data["config_hashes"] == config_hashes(context, ConfigFileHasher())


def test_receipt_builder_restore_receipt_shape(repo_root: Path, tmp_path: Path) -> None:
    context = _loaded_context(repo_root, tmp_path)
    restored = ReceiptBuilder().build_restored(
        context,
        updated_at=_FIXED_NOW,
        hashes=config_hashes(context, ConfigFileHasher()),
        request=RestoreReceiptRequest(
            sandbox_id="restored-id",
            backup_id="backup-1",
            manifest={
                "project": "demo-api",
                "archive": {"sha256": "abc"},
                "sessions": {"count": 2},
            },
            warnings=(_warning(),),
        ),
    )
    data = restored.to_dict()
    assert list(data) == _RESTORE_KEYS
    for missing in ("policy", "connection", "inference", "opencode"):
        assert missing not in data
    assert data["status"] == "restored-unverified"
    assert data["updated_at"] == _FIXED_NOW
    assert data["security_mode"] == "enforced"
    assert data["workspace"] == context.workspace.to_dict()
    assert data["source"] == project_source(context)
    assert data["kits"] == []
    assert data["accepted_warnings"] == [
        {"code": "S02", "field": "workspace", "source": "environment"}
    ]
    assert data["config_hashes"] == config_hashes(context, ConfigFileHasher())
    assert data["sandbox"] == {"name": "demo-api", "id": "restored-id"}
    assert data["restore"] == {
        "backup_id": "backup-1",
        "source_project": "demo-api",
        "archive_sha256": "abc",
        "session_count": 2,
    }
    assert data["notes"] == _RESTORE_NOTE


def test_receipt_builder_backup_and_remove_updates(repo_root: Path, tmp_path: Path) -> None:
    context = _loaded_context(repo_root, tmp_path)
    update = BackupReceiptUpdate(
        backup_id="backup-2",
        created_at="2026-01-02T03:04:05Z",
        directory="/state/backups/backup-2",
        workspace_backup="guest-archive",
    )
    fresh = ReceiptBuilder().build_backup_updated(context, update)
    fresh_data = fresh.to_dict()
    assert list(fresh_data) == ["project", "last_backup"]
    assert "updated_at" not in fresh_data
    assert fresh_data["project"] == "demo-api"
    assert fresh_data["last_backup"] == {
        "backup_id": "backup-2",
        "created_at": "2026-01-02T03:04:05Z",
        "path": "/state/backups/backup-2",
        "complete": True,
        "workspace_backup": "guest-archive",
    }

    context.receipt = Receipt.from_dict(
        {
            "schema_version": 1,
            "project": "demo-api",
            "status": "commissioned",
            "updated_at": "previous-update",
            "policy": {"owned_rule_ids": ["rule-1"]},
        }
    )
    updated = ReceiptBuilder().build_backup_updated(context, update)
    updated_data = updated.to_dict()
    assert updated_data["status"] == "commissioned"
    assert updated_data["updated_at"] == "previous-update"
    assert updated_data["policy"] == {"owned_rule_ids": ["rule-1"]}
    assert updated_data["last_backup"] == fresh_data["last_backup"]

    context.receipt = updated
    removed = ReceiptBuilder().build_removed(
        context, removed_at=_FIXED_NOW, sandbox_id="removed-id"
    )
    removed_data = removed.to_dict()
    assert removed_data["status"] == "removed"
    assert removed_data["removed_at"] == _FIXED_NOW
    assert removed_data["updated_at"] == "previous-update"
    assert removed_data["sandbox"] == {"name": "demo-api", "id": "removed-id"}
    assert removed_data["last_backup"] == fresh_data["last_backup"]


def test_receipt_service_persists_provision_reconcile_and_restore(
    repo_root: Path, tmp_path: Path
) -> None:
    context = _loaded_context(repo_root, tmp_path)
    state = _StaticState()
    service = ReceiptService(state, ConfigFileHasher())
    bootstrap = _bootstrap()

    provision = service.write_commissioned(
        context,
        request=ProvisionReceiptRequest(
            sandbox_id="sandbox-id-123",
            policy_result=PolicyApplyResult(added_rule_ids=["rule-1"]),
            bootstrap=bootstrap,
            status="commissioned",
        ),
    )
    assert _last_written(state) is provision
    assert provision["status"] == "commissioned"
    assert provision["updated_at"] == _FIXED_NOW

    context.receipt = provision
    reconciled = service.write_reconciled(
        context,
        request=ReconcileReceiptRequest(
            policy_result=PolicyApplyResult(added_rule_ids=["rule-2"]),
            bootstrap=bootstrap,
            adopted_rule_ids=("rule-3",),
            warnings=(),
        ),
    )
    assert _last_written(state) is reconciled
    assert reconciled["status"] == "reconciled"
    assert reconciled["policy"] == {"owned_rule_ids": ["rule-1", "rule-2", "rule-3"]}

    restored = service.write_restored(
        context,
        request=RestoreReceiptRequest(
            sandbox_id="restored-id",
            backup_id="backup-1",
            manifest={"project": "demo-api"},
            warnings=(),
        ),
    )
    assert _last_written(state) is restored
    assert restored["status"] == "restored-unverified"
    assert "policy" not in restored


def test_receipt_service_persists_backup_and_remove(repo_root: Path, tmp_path: Path) -> None:
    context = _loaded_context(repo_root, tmp_path)
    context.receipt = Receipt.from_dict(
        {"schema_version": 1, "project": "demo-api", "status": "commissioned"}
    )
    state = _StaticState()
    service = ReceiptService(state, ConfigFileHasher())
    backed_up = service.record_backup(
        context,
        update=BackupReceiptUpdate(
            backup_id="backup-1",
            created_at="created",
            directory="/state/backups/backup-1",
            workspace_backup="guest-archive",
        ),
    )
    assert _last_written(state) is backed_up
    assert backed_up["last_backup"]["backup_id"] == "backup-1"
    context.receipt = backed_up
    removed = service.write_removed(context, sandbox_id="sandbox-9")
    assert _last_written(state) is removed
    assert removed["status"] == "removed"
    assert removed["removed_at"] == _FIXED_NOW
    assert removed["sandbox"] == {"name": "demo-api", "id": "sandbox-9"}


def test_project_context_exports_and_removed_legacy_shim() -> None:
    assert ProjectContext is context_service.ProjectContext
    assert ProjectContextPorts is context_service.ProjectContextPorts
    assert ProjectContextService is context_service.ProjectContextService
    for name in (
        "config_hashes",
        "kits_fingerprint",
        "network_fingerprint",
        "opencode_json",
        "project_path",
        "project_source",
        "recreation_reasons",
        "template_fingerprint",
        "warnings_fingerprint",
    ):
        assert getattr(context_service, name) is globals()[name]
        assert getattr(context_service, name).__module__ == "sandboxspec.services.project_context"
    assert receipt_owned_rule_ids is project_domain.receipt_owned_rule_ids
    assert receipt_sandbox_id is project_domain.receipt_sandbox_id
    assert receipt_config_hashes is project_domain.receipt_config_hashes
    assert receipt_workspace is project_domain.receipt_workspace
    assert not (_ROOT / "project.py").exists()
    for relative in (
        "services/project_context.py",
        "services/receipts.py",
        "services/verify_project.py",
        "bootstrap.py",
    ):
        assert "sandboxspec.project" not in _imports(_ROOT / relative), relative


def test_sources_use_shared_receipt_builder_and_no_private_project_access() -> None:
    receipt_callers: list[str] = []
    private_accesses: list[str] = []
    for path in sorted(_ROOT.rglob("*.py")):
        relative = path.relative_to(_ROOT).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "Receipt"
            ):
                receipt_callers.append(relative)
            if (
                isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name)
                and node.value.id == "project_model"
                and node.attr.startswith("_")
            ):
                private_accesses.append(f"{relative}:{node.lineno}:{node.attr}")
    assert sorted(set(receipt_callers)) == ["services/receipts.py"]
    assert private_accesses == []
    for relative in (
        "services/remove_project.py",
        "services/restore_project.py",
        "bootstrap.py",
    ):
        assert "ReceiptService" in (_ROOT / relative).read_text(encoding="utf-8")
    assert "build_receipt_service" in (_ROOT / "entrypoints" / "commands" / "backup.py").read_text(
        encoding="utf-8"
    )
    for path in sorted(_ROOT.rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        assert "_receipt_safe" not in source
        assert "project_model._" not in source
    verify_source = (_ROOT / "services" / "verify_project.py").read_text(encoding="utf-8")
    assert "safe_receipt_value" in verify_source
    assert "workspace_contract_record" in verify_source


class _OrderCatalog:
    """Catalog proxy recording port call order with a prepared project spec."""

    def __init__(self, inner: Any, events: list[str], project_spec: Any) -> None:
        self.inner = inner
        self.events = events
        self.project_spec = project_spec

    def platform(self) -> Any:
        self.events.append("platform")
        return self.inner.platform()

    def project(self, name: str | None = None, project_root: str | Path | None = None) -> Any:
        self.events.append("project")
        return self.project_spec

    def template(self, reference: str, project_root: str | Path | None = None) -> Any:
        self.events.append("template")
        return self.inner.template(reference, project_root=project_root)

    def profile(self, reference: str, project_root: str | Path | None = None) -> Any:
        self.events.append("profile")
        return self.inner.profile(reference, project_root=project_root)

    def secrets_catalog(self) -> Any:
        self.events.append("secrets")
        return self.inner.secrets_catalog()


class _OrderEnvironment:
    """Environment loader returning prepared files and recording its call."""

    def __init__(self, events: list[str], files: list[NativeEnvFile]) -> None:
        self.events = events
        self.files = files

    def load_composition(
        self, project: Any, *, project_root: str | Path | None = None
    ) -> list[NativeEnvFile]:
        self.events.append("environment")
        return self.files


class _OrderOpenCode:
    """OpenCode store proxy recording call order and compose arguments."""

    def __init__(self, events: list[str]) -> None:
        self.events = events
        self.calls: list[dict[str, Any]] = []

    def compose_config(
        self,
        files: Sequence[str],
        *,
        local_endpoint: str | None = None,
        inference_mode: str,
        project_root: str | Path | None = None,
        variables: Mapping[str, str] | None = None,
    ) -> dict[str, object]:
        self.events.append("opencode")
        self.calls.append(
            {
                "files": tuple(files),
                "local_endpoint": local_endpoint,
                "inference_mode": inference_mode,
                "project_root": project_root,
                "variables": None if variables is None else dict(variables),
            }
        )
        return {}

    def write_composed_config(self, path: str | Path, composed: Mapping[str, object]) -> Path:
        return Path(path)


class _OrderState:
    """State repository proxy returning no receipt while recording the read."""

    def __init__(self, events: list[str]) -> None:
        self.events = events

    def read_receipt(self, project_name: str) -> None:
        self.events.append("receipt")


class _FailingEnvironment:
    """Environment loader that fails for error propagation coverage."""

    def load_composition(
        self, project: Any, *, project_root: str | Path | None = None
    ) -> list[NativeEnvFile]:
        raise ConfigError("native layer load failed")


def _variable_project(repo_root: Path) -> Any:
    base = repository(repo_root).project("demo-api")
    local = base.inference.local
    assert local is not None
    inference = dataclasses.replace(
        base.inference,
        local=dataclasses.replace(local, endpoint="${OLLAMA_ENDPOINT}"),
    )
    network = dataclasses.replace(base.network, profiles=("base",))
    return dataclasses.replace(base, template="base", network=network, inference=inference)


def _env_file(tmp_path: Path, endpoint: str = "http://127.0.0.1:11500/v1") -> list[NativeEnvFile]:
    file = NativeEnvFile(
        reference="demo.sbxenv.yaml",
        path=tmp_path / "demo.sbxenv.yaml",
        data={"env": {"OLLAMA_ENDPOINT": endpoint}},
        sha256="a" * 64,
        warnings=(_warning(),),
    )
    return [file]


def _record_security(events: list[str]) -> Any:
    def record(project: Any, composed: Any, *, secrets_catalog: Any) -> list[Any]:
        events.append("security")
        return []

    return record


def _order_service(
    repo_root: Path,
    events: list[str],
    project_spec: Any,
    files: list[NativeEnvFile],
) -> tuple[ProjectContextService, _OrderOpenCode]:
    catalog = _OrderCatalog(repository(repo_root), events, project_spec)
    opencode = _OrderOpenCode(events)
    ports = ProjectContextPorts(
        catalog=catalog,
        environment=_OrderEnvironment(events, files),
        opencode_store=opencode,
        state=_OrderState(events),
        runner=_runner(),
    )
    return ProjectContextService(root=repo_root, ports=ports), opencode


def test_context_service_call_order_local_variables_and_typed_fields(
    repo_root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    events: list[str] = []
    monkeypatch.setattr(
        context_service.security_domain,
        "check_composition_security",
        _record_security(events),
    )
    files = _env_file(tmp_path)
    service, opencode = _order_service(repo_root, events, _variable_project(repo_root), files)

    context = service.load("demo-api")

    assert events == [
        "platform",
        "project",
        "environment",
        "template",
        "profile",
        "secrets",
        "opencode",
        "security",
        "receipt",
    ]
    assert context.local_endpoint == "http://127.0.0.1:11500/v1"
    assert context.project.inference.local is not None
    assert context.project.inference.local.endpoint == context.local_endpoint
    assert context.variables["OLLAMA_ENDPOINT"] == "http://127.0.0.1:11500/v1"
    assert context.variables["SANDBOXSPEC_LOCAL_ENDPOINT"] == context.local_endpoint
    assert context.variables["SANDBOXSPEC_LOCAL_DESTINATION"] == "127.0.0.1:11500"
    resolution = context.variable_resolutions["project.inference.local.endpoint"]
    assert resolution.template == "${OLLAMA_ENDPOINT}"
    assert resolution.names == ("OLLAMA_ENDPOINT",)
    assert context.files == files
    assert context.warnings == [_warning()]
    assert context.security_issues == []
    assert context.receipt is None
    assert context.project_root is None
    assert context.mode == "enforced"
    assert context.template.order == ["base"]
    assert opencode.calls == [
        {
            "files": tuple(context.project.opencode.files),
            "local_endpoint": context.local_endpoint,
            "inference_mode": "local-only",
            "project_root": None,
            "variables": context.variables,
        }
    ]


def test_context_service_hosted_project_without_local_inference(
    repo_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    base = repository(repo_root).project("demo-api")
    inference = InferenceSpec(mode="hosted", allow_hosted_data_transfer=True, local=None)
    project_spec = dataclasses.replace(
        base,
        template="base",
        network=dataclasses.replace(base.network, profiles=()),
        inference=inference,
    )
    events: list[str] = []
    monkeypatch.setattr(
        context_service.security_domain,
        "check_composition_security",
        _record_security(events),
    )
    service, opencode = _order_service(repo_root, events, project_spec, [])

    context = service.load("demo-api")

    assert events == [
        "platform",
        "project",
        "environment",
        "template",
        "secrets",
        "opencode",
        "security",
        "receipt",
    ]
    assert context.local_endpoint is None
    assert context.project.inference.local is None
    assert context.variables == {}
    assert context.variable_resolutions == {}
    assert context.warnings == []
    assert opencode.calls[-1]["local_endpoint"] is None
    assert opencode.calls[-1]["inference_mode"] == "hosted"


def test_context_service_propagates_environment_errors(repo_root: Path) -> None:
    ports = ProjectContextPorts(
        catalog=repository(repo_root),
        environment=_FailingEnvironment(),
        opencode_store=OpenCodeStore(repository(repo_root)),
        state=_StaticState(),
        runner=_runner(),
    )
    service = ProjectContextService(root=repo_root, ports=ports)
    with pytest.raises(ConfigError, match="native layer load failed"):
        service.load("demo-api")


def test_context_service_receipt_conflict_message_is_exact(repo_root: Path, tmp_path: Path) -> None:
    other_root = str((tmp_path / "other").resolve())
    receipt = Receipt.from_dict(
        {
            "project": "demo-api",
            "source": {"layout": "legacy", "project_root": other_root},
        }
    )
    ports = ProjectContextPorts(
        catalog=repository(repo_root),
        environment=SbxEnvironmentGateway(_runner(), catalog=repository(repo_root)),
        opencode_store=OpenCodeStore(repository(repo_root)),
        state=_StaticState(receipt),
        runner=_runner(),
    )
    service = ProjectContextService(root=repo_root, ports=ports)
    with pytest.raises(ConflictError) as exc_info:
        service.load("demo-api")
    assert str(exc_info.value) == (
        f"project name 'demo-api' is already recorded for another project root: "
        f"{other_root}; choose a different project name"
    )


def test_project_context_fields_defaults_types_and_mutation(
    repo_root: Path, tmp_path: Path
) -> None:
    expected_fields = [
        "root",
        "platform",
        "project",
        "state",
        "runner",
        "files",
        "template",
        "composed",
        "secrets_catalog",
        "opencode_config",
        "security_issues",
        "receipt",
        "project_root",
        "mode",
        "warnings",
        "variables",
        "variable_resolutions",
        "local_endpoint",
    ]
    fields = dataclasses.fields(ProjectContext)
    assert [field.name for field in fields] == expected_fields
    by_name = {field.name: field for field in fields}
    assert by_name["project_root"].default is None
    assert by_name["mode"].default == "enforced"
    assert by_name["warnings"].default_factory is list
    assert by_name["variables"].default_factory is dict
    assert by_name["variable_resolutions"].default_factory is dict
    assert by_name["local_endpoint"].default is None

    context = _loaded_context(repo_root, tmp_path)
    assert isinstance(context.files, list)
    assert isinstance(context.warnings, list)
    assert isinstance(context.opencode_config, dict)
    replacement = dataclasses.replace(context.project, template="base")
    context.project = replacement
    assert context.project == replacement
    receipt = Receipt.from_dict({"project": "demo-api", "status": "commissioned"})
    context.receipt = receipt
    assert context.receipt is receipt


def test_domain_source_workspace_endpoint_and_receipt_helpers(tmp_path: Path) -> None:
    catalog_root = tmp_path / "catalog"
    legacy = resolve_project_source(catalog_root, None)
    assert legacy == ProjectSource("legacy", str(catalog_root.resolve()))
    assert legacy.to_dict() == {
        "layout": "legacy",
        "project_root": str(catalog_root.resolve()),
    }
    assert list(legacy.to_dict()) == ["layout", "project_root"]
    workspace_root = (tmp_path / "workspace").resolve()
    workspace = resolve_project_source(catalog_root, workspace_root)
    assert workspace == ProjectSource("workspace", str(workspace_root))

    mountless = WorkspaceContract(mount="none", directory="/home/agent/workspace/demo")
    record = workspace_contract_record(mountless)
    assert record == {"mount": "none", "directory": "/home/agent/workspace/demo"}
    assert list(record) == ["mount", "directory"]
    host_root = (tmp_path / "host-root").resolve()
    host_root.mkdir()
    host = WorkspaceContract(
        mount="host",
        directory=str(host_root),
        git=WorkspaceGitSpec(mode="existing"),
    )
    assert workspace_contract_record(host) == {"mount": "host", "directory": str(host_root)}

    assert normalize_inference_endpoint("http://127.0.0.1:11434/v1") == (
        "http://127.0.0.1:11434/v1",
        "127.0.0.1:11434",
    )
    assert normalize_inference_endpoint("https://example.com/v1") == (
        "https://example.com/v1",
        "example.com:443",
    )
    assert normalize_inference_endpoint("http://[::1]:8080/v1")[1] == "[::1]:8080"
    with pytest.raises(ConfigError, match=r"custom\.where must be an absolute http\(s\) URL"):
        normalize_inference_endpoint("ftp://example.com", "custom.where")
    with pytest.raises(ConfigError, match=r"custom\.where must not embed credentials"):
        normalize_inference_endpoint("http://user:pass@example.com", "custom.where")

    legacy_receipt = Receipt.from_dict(
        {
            "sandbox": {"name": "demo", "id": "legacy-id"},
            "policy": {"owned_rule_ids": ("rule-a", "rule-b")},
        }
    )
    assert receipt_sandbox_id(legacy_receipt) == "legacy-id"
    assert receipt_owned_rule_ids(legacy_receipt) == ["rule-a", "rule-b"]
    malformed = Receipt.from_dict(
        {"sandbox": {"id": 7}, "policy": {"owned_rule_ids": "legacy-owned"}}
    )
    assert receipt_sandbox_id(malformed) is None
    assert receipt_owned_rule_ids(malformed) == "legacy-owned"


def test_hash_helpers_goldens_and_fingerprint_payloads(repo_root: Path, tmp_path: Path) -> None:
    context = _loaded_context(repo_root, tmp_path)
    hashes = config_hashes(context, ConfigFileHasher())
    assert list(hashes) == ["project", "environment", "opencode", "template", "network"]
    assert hashes == {
        "project": "24c28d43120dc0d379933626de958ae4fe35c93ad09520612607cf0952ec06af",
        "environment": {
            "config/environments/base.sbxenv.yaml": (
                "6658eafb41686e568b1911c99effc641ec9d7afe90ad130ec87e85a95cdbaf27"
            ),
            "config/environments/python.sbxenv.yaml": (
                "8411f9819a2fb1302be2623e674ed9eebd48476797a93b41ad073405399534ce"
            ),
            "projects/demo-api.sbxenv.yaml": (
                "2db095ada6b14b16eacce17705dc61f381f54e6872a76aaf44558659c5bb04bb"
            ),
        },
        "opencode": "7755faf47a8b259abcc6fa6c08242b13cc01a22c7bd0e4082b0a6951b5fbdaaa",
        "template": "8d6cf5ccbcbccd1824bdacb513db9045edd31f36d0df51f0ea0365274ff1243c",
        "network": "841126a069c461ce622dabe0279f041acbfb726cb59ef9a71b54430baebb9761",
    }
    assert config_hashes(context, ConfigFileHasher()) == hashes
    assert opencode_json(context) == opencode_json(context)
    assert project_path(context) == project_path(context)
    assert (
        project_source(context)
        == project_source(context)
        == {
            "layout": "legacy",
            "project_root": str(Path(repo_root).resolve()),
        }
    )
    hasher = ConfigFileHasher()
    assert hasher.file_sha256(project_path(context)) == config_files.file_sha256(
        project_path(context)
    )
    assert hasher.file_sha256_str("sample") == config_files.file_sha256_str("sample")
    expected_template = json.dumps(
        {
            "packages": context.template.packages,
            "checks": [check.to_dict() for check in context.template.checks],
            "recipes": [recipe.to_dict() for recipe in context.template.recipes],
        },
        sort_keys=True,
    )
    assert template_fingerprint(context) == expected_template
    assert kits_fingerprint(context) == "[]"
    assert warnings_fingerprint(context.warnings) == "[]"
    network_payload = {
        "allows": [list(rule.identity()) for rule in context.composed.allows],
        "denies": [list(rule.identity()) for rule in context.composed.denies],
        "suppressed": [list(rule.identity()) for rule in context.composed.suppressed_allows],
        "origins": {
            str(key): value
            for key, value in sorted(
                context.composed.origins.items(), key=lambda item: str(item[0])
            )
        },
    }
    assert network_fingerprint(context.composed) == json.dumps(network_payload, sort_keys=True)


def test_safe_receipt_value_preserves_tuples_and_stringifies_keys() -> None:
    redacted_input = "sk-abcdefghijklmnopqrstuvwx"
    value = {
        7: ("raw", redacted_input),
        "list": [redacted_input],
        "nested": {"key": redacted_input},
    }
    assert safe_receipt_value(value) == {
        "7": ("raw", redacted_input),
        "list": ["<redacted>"],
        "nested": {"key": "<redacted>"},
    }


def test_receipt_service_real_state_fixed_clock_and_project_logging(
    repo_root: Path,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    fixed = datetime(2031, 2, 3, 4, 5, 6, tzinfo=UTC)
    state = StateStore(tmp_path / "state", clock=lambda: fixed)
    expected_root = str(Path(repo_root).resolve())
    expected_absent = (
        "loaded project context: project=demo-api mode=enforced "
        f"root={expected_root} receipt=absent"
    )
    with caplog.at_level(logging.INFO, logger="sandboxspec.bootstrap"):
        context = load_project_context("demo-api", root=repo_root, state=state, runner=_runner())
    assert [
        record.getMessage() for record in caplog.records if record.name == "sandboxspec.bootstrap"
    ] == [expected_absent]
    bootstrap_result = _bootstrap()
    service = ReceiptService(state, ConfigFileHasher())
    request = ProvisionReceiptRequest(
        sandbox_id="sandbox-id-123",
        policy_result=None,
        bootstrap=bootstrap_result,
        status="commissioned",
        warnings=(),
    )
    with caplog.at_level(logging.INFO, logger="sandboxspec.services.receipts"):
        service.write_commissioned(context, request=request)
    stored = state.read_receipt("demo-api")
    assert stored is not None
    assert stored["updated_at"] == "2031-02-03T04:05:06Z"
    assert stored["status"] == "commissioned"
    assert stored["template"]["checks"] == bootstrap_result.checks

    caplog.clear()
    expected_present = (
        "loaded project context: project=demo-api mode=enforced "
        f"root={expected_root} receipt=present"
    )
    with caplog.at_level(logging.INFO, logger="sandboxspec.bootstrap"):
        reloaded = load_project_context("demo-api", root=repo_root, state=state, runner=_runner())
    assert [
        record.getMessage() for record in caplog.records if record.name == "sandboxspec.bootstrap"
    ] == [expected_present]
    reconciled = service.write_reconciled(
        reloaded,
        request=ReconcileReceiptRequest(
            policy_result=None,
            bootstrap=bootstrap_result,
            adopted_rule_ids=(),
            warnings=(),
        ),
    )
    assert reconciled["status"] == "reconciled"
    assert reconciled["updated_at"] == "2031-02-03T04:05:06Z"
    removed = service.write_removed(reloaded, sandbox_id="sandbox-id-123")
    assert removed["status"] == "removed"
    assert removed["updated_at"] == "2031-02-03T04:05:06Z"
    assert removed["removed_at"] == "2031-02-03T04:05:06Z"


def test_adapters_and_entry_helpers_accept_runner_and_state_ports() -> None:
    for name in (
        "sbx_environment.py",
        "sbx_guest.py",
        "sbx_policy.py",
        "sbx_secrets.py",
        "sbx_settings.py",
    ):
        text = (_ROOT / "adapters" / name).read_text(encoding="utf-8")
        assert "CommandRunner" in text
        assert "from sandboxspec.adapters.native_runner import Runner" not in text
    assert "CommandRunner" in (_ROOT / "bootstrap.py").read_text(encoding="utf-8")
    assert "CommandRunner" in (_ROOT / "adapters" / "ssh_config.py").read_text(encoding="utf-8")
    assert "CommandRunner" not in (_ROOT / "entrypoints" / "commands" / "connect.py").read_text(
        encoding="utf-8"
    )
    assert "StateRepository" in (_ROOT / "services" / "verify_project.py").read_text(
        encoding="utf-8"
    )
    assert "StateRepository" in (_ROOT / "services" / "restore_project.py").read_text(
        encoding="utf-8"
    )
    assert "ReceiptService" in (_ROOT / "services" / "remove_project.py").read_text(
        encoding="utf-8"
    )
    assert "ReceiptService" in (_ROOT / "services" / "restore_project.py").read_text(
        encoding="utf-8"
    )
    assert "FileHasher" in (_ROOT / "services" / "remove_project.py").read_text(encoding="utf-8")
    assert "ConfigFileHasher" in (_ROOT / "bootstrap.py").read_text(encoding="utf-8")
    assert "ReceiptService" in (_ROOT / "bootstrap.py").read_text(encoding="utf-8")
    assert "ConfigFileHasher" in (_ROOT / "bootstrap.py").read_text(encoding="utf-8")
    assert "build_receipt_service" in (_ROOT / "entrypoints" / "commands" / "backup.py").read_text(
        encoding="utf-8"
    )
