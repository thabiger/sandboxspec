"""Focused tests for typed receipts, state ports and the state adapter."""

from __future__ import annotations

import ast
import dataclasses
import hashlib
import json
import os
import sys
from collections.abc import Mapping
from dataclasses import FrozenInstanceError
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from sandboxspec import bootstrap, config
from sandboxspec.adapters import state_store
from sandboxspec.adapters.state_store import BackupIndex, StateStore
from sandboxspec.domain.errors import ConfigError, RuntimeFailure
from sandboxspec.domain.operations import LockWaitMode
from sandboxspec.domain.project import (
    BackupIndexEntry,
    Receipt,
    receipt_owned_rule_ids,
    receipt_sandbox_id,
)
from sandboxspec.services import ports
from tests.fake_runner import FakeRunner, result
from tests.support import load_project_context

FIXED_MOMENT = datetime(2031, 2, 3, 4, 5, 6, tzinfo=UTC)
FIXED_TIMESTAMP = "2031-02-03T04:05:06Z"
_FIXED_OFFSET = datetime(2031, 2, 3, 6, 5, 6, tzinfo=timezone(timedelta(hours=2)))
_NAIVE_MOMENT = FIXED_MOMENT.replace(tzinfo=None)


def _fixed_clock() -> datetime:
    return FIXED_MOMENT


def _other_clock() -> datetime:
    return datetime(2032, 1, 2, 3, 4, 5, tzinfo=UTC)


def _receipt_fixture() -> dict[str, object]:
    return {
        "schema_version": 1,
        "project": "demo-api",
        "status": "commissioned",
        "updated_at": FIXED_TIMESTAMP,
        "security_mode": "enforced",
        "workspace": {"mount": "none", "directory": "/home/agent/workspace/demo-api"},
        "source": {"layout": "legacy", "project_root": "/catalog"},
        "kits": [{"environment_file": "env.yaml", "entries": [{"source": "img"}]}],
        "accepted_warnings": [{"code": "S02", "field": "workspace", "source": "env.yaml"}],
        "config_hashes": {
            "project": "a" * 64,
            "environment": {"env.yaml": "b" * 64},
            "opencode": "c" * 64,
            "template": "d" * 64,
            "network": "e" * 64,
        },
        "sandbox": {"name": "demo-api", "id": "sandbox-id-123"},
        "policy": {"owned_rule_ids": ["rule-1"], "revoked_rule_ids": []},
        "template": {"name": "python", "order": ["base"], "packages": [], "checks": []},
        "opencode": {"files": ["config/opencode/base.json"], "connection": "desktop-ssh"},
        "connection": {"strategy": "desktop-ssh", "host_port": 49375},
        "inference": {
            "mode": "local-only",
            "allow_hosted_data_transfer": False,
            "local": {"endpoint": "http://127.0.0.1:11434/v1", "model_id": None},
        },
        "notes": ["Native state is authoritative."],
        "last_backup": {
            "backup_id": "demo-api-1",
            "created_at": FIXED_TIMESTAMP,
            "path": "/state/backups/demo-api-1",
            "complete": True,
            "workspace_backup": "guest-archive",
        },
        "restore": {"backup_id": "demo-api-1", "source_project": "source"},
        "removed_at": None,
        "legacy_extra": {"nested": [1, "two", {"deep": True}]},
    }


def _entry_fixture(restore_status: str | None = None) -> dict[str, object]:
    data: dict[str, object] = {
        "backup_id": "demo-api-1",
        "project": "demo-api",
        "path": "/state/backups/demo-api-1",
        "created_at": FIXED_TIMESTAMP,
        "complete": True,
    }
    if restore_status is not None:
        data["restore_test_status"] = restore_status
    data["legacy_extra"] = {"nested": [1, 2]}
    return data


class _TestSettings:
    def __init__(self, root: Path, clock: object = _fixed_clock) -> None:
        self._root = root
        self.clock = clock

    def state_root(self) -> Path:
        return self._root


def test_receipt_roundtrip_unknown_fields_equality_and_frozen() -> None:
    fixture = _receipt_fixture()
    receipt = Receipt.from_dict(fixture)

    assert receipt.to_dict() == fixture
    assert receipt == fixture
    assert receipt == Receipt.from_dict(fixture)
    assert hash(receipt) == hash(Receipt.from_dict(fixture))
    assert receipt.status == "commissioned"
    assert receipt.workspace == {"mount": "none", "directory": "/home/agent/workspace/demo-api"}
    assert receipt.extra["legacy_extra"] == {"nested": (1, "two", {"deep": True})}
    assert receipt["legacy_extra"] == {"nested": [1, "two", {"deep": True}]}
    with pytest.raises(FrozenInstanceError):
        receipt.status = "reconciled"  # type: ignore[misc]
    with pytest.raises(TypeError):
        receipt.workspace["mount"] = "host"  # type: ignore[index]
    with pytest.raises(AttributeError):
        receipt.kits.append({})  # type: ignore[union-attr]


def test_receipt_legacy_partial_updates_and_validation() -> None:
    legacy = {"schema_version": 1, "project": "demo-api", "status": "commissioned"}
    receipt = Receipt.from_dict(legacy)
    assert receipt.to_dict() == legacy
    assert Receipt.from_dict({}).to_dict() == {}
    assert not Receipt.from_dict({})

    updated = receipt.with_updates(
        status="reconciled",
        last_backup={"backup_id": "demo-api-1", "complete": True},
    )
    assert updated.status == "reconciled"
    assert updated.to_dict()["last_backup"] == {"backup_id": "demo-api-1", "complete": True}
    replaced = dataclasses.replace(receipt, status="removed")
    assert replaced.to_dict()["status"] == "removed"

    with pytest.raises(ConfigError, match=r"receipt\.schema_version must be 1"):
        Receipt.from_dict({"schema_version": 2})
    with pytest.raises(ConfigError, match="invalid project name for receipt"):
        Receipt(project="Bad_Name", status="commissioned")
    with pytest.raises(ConfigError, match=r"receipt\.security_mode must be one of"):
        Receipt(project="demo-api", status="commissioned", security_mode="invalid")
    with pytest.raises(ConfigError, match="receipt must be a mapping"):
        Receipt.from_dict(["not", "mapping"])  # type: ignore[arg-type]


def test_backup_index_entry_roundtrip_optional_fields_and_validation() -> None:
    for status in (None, "not-run", "passed"):
        fixture = _entry_fixture(status)
        entry = BackupIndexEntry.from_dict(fixture)
        assert entry.to_dict() == fixture
        assert entry == fixture
        assert entry == BackupIndexEntry.from_dict(fixture)
        assert list(entry.to_dict()) == list(fixture)
        assert hash(entry) == hash(BackupIndexEntry.from_dict(fixture))

    explicit_null = _entry_fixture()
    explicit_null["restore_test_status"] = None
    assert BackupIndexEntry.from_dict(explicit_null).to_dict() == explicit_null

    with pytest.raises(FrozenInstanceError):
        entry.project = "other"  # type: ignore[misc]
    with pytest.raises(ConfigError, match="invalid backup id"):
        BackupIndexEntry.from_dict({**_entry_fixture(), "backup_id": "Bad"})
    with pytest.raises(ConfigError, match="missing required field: complete"):
        BackupIndexEntry.from_dict(
            {
                "backup_id": "demo-api-1",
                "project": "demo-api",
                "path": "/x",
                "created_at": FIXED_TIMESTAMP,
            }
        )


def test_adapter_state_dirs_modes_receipts_and_evidence(tmp_path: Path) -> None:
    root = tmp_path / "state"
    root.mkdir(mode=0o755)
    store = StateStore(repo_root=tmp_path / "repo", settings=_TestSettings(root))
    assert store.root == root.resolve()
    assert store.clock is _fixed_clock
    for name in ("", "receipts", "locks", "plans", "backups", "evidence", "journal"):
        path = store.root if not name else store.root / name
        assert path.stat().st_mode & 0o777 == 0o700
    assert store.now() == FIXED_TIMESTAMP

    receipt_path = store.write_receipt("demo-api", Receipt.from_dict({"status": "provisioned"}))
    expected = {
        "project": "demo-api",
        "schema_version": 1,
        "status": "provisioned",
        "updated_at": FIXED_TIMESTAMP,
    }
    raw = receipt_path.read_text(encoding="utf-8")
    assert receipt_path.stat().st_mode & 0o777 == 0o600
    assert raw == json.dumps(expected, indent=2, sort_keys=True) + "\n"
    loaded = store.read_receipt("demo-api")
    assert isinstance(loaded, Receipt)
    assert loaded.status == "provisioned"
    assert store.read_receipt("missing") is None

    evidence_path = store.write_evidence("evidence.json", {"at": store.now(), "ok": True})
    assert evidence_path.stat().st_mode & 0o777 == 0o600
    assert json.loads(evidence_path.read_text(encoding="utf-8")) == {
        "at": FIXED_TIMESTAMP,
        "ok": True,
    }
    assert isinstance(store, ports.StateRepository)
    assert isinstance(store, (ports.ReceiptRepository, ports.EvidenceStore))


def test_adapter_journal_and_locks(tmp_path: Path) -> None:
    store = StateStore(
        tmp_path / "state",
        clock=_fixed_clock,
        settings=_TestSettings(tmp_path / "unused", _other_clock),
    )
    store.journal("demo.event", {"ok": True})
    journal = store.path("journal", "operations.jsonl")
    expected = {"at": FIXED_TIMESTAMP, "event": "demo.event", "details": {"ok": True}}
    assert journal.read_text(encoding="utf-8") == json.dumps(expected, sort_keys=True) + "\n"

    with (
        store.lock("demo-lock"),
        pytest.raises(RuntimeFailure, match="lock is already held: demo-lock"),
        store.lock("demo-lock", wait_mode=LockWaitMode.NONBLOCKING),
    ):
        pass
    with store.lock("demo-lock", wait_mode=LockWaitMode.NONBLOCKING):
        pass
    with pytest.raises(ConfigError, match="invalid lock name"), store.lock("Bad Lock"):
        pass
    assert isinstance(store, tuple(proto for proto in (ports.Journal, ports.Lock)))


def test_adapter_validation_atomic_helpers_and_clock_helpers(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state", clock=_fixed_clock)
    with pytest.raises(ConfigError, match="invalid evidence name"):
        store.write_evidence("../escape.json", {})
    with pytest.raises(ConfigError, match="invalid state path component"):
        store.path("..")
    with pytest.raises(ConfigError, match="invalid project name for receipt"):
        store.receipt_path("Bad_Name")
    with pytest.raises(ConfigError, match="runtime state must live outside"):
        StateStore(tmp_path / "repo/state", repo_root=tmp_path / "repo")
    non_mapping = store.receipt_path("demo-api")
    non_mapping.write_text("[]", encoding="utf-8")
    with pytest.raises(RuntimeFailure, match="receipt is not a mapping"):
        store.read_receipt("demo-api")

    binary = tmp_path / "atomic.bin"
    state_store.atomic_write_bytes(binary, b"payload", mode=0o640)
    text = tmp_path / "atomic.txt"
    state_store.atomic_write_text(text, "hello")
    assert binary.read_bytes() == b"payload"
    assert binary.stat().st_mode & 0o777 == 0o640
    assert text.read_text(encoding="utf-8") == "hello"
    assert text.stat().st_mode & 0o777 == 0o600
    hashed = state_store.hash_files({"b": text, "a": binary})
    assert hashed["a"] == hashlib.sha256(b"payload").hexdigest()
    assert hashed["b"] == hashlib.sha256(b"hello").hexdigest()

    assert state_store.utc_now(_fixed_clock) == FIXED_TIMESTAMP
    assert state_store.utc_now(lambda: _FIXED_OFFSET) == FIXED_TIMESTAMP
    assert state_store.format_backup_timestamp(_FIXED_OFFSET) == "20310203t040506z"
    with pytest.raises(ConfigError, match="timezone-aware UTC"):
        state_store.utc_now(lambda: _NAIVE_MOMENT)
    assert state_store.default_state_root(_TestSettings(tmp_path / "root")) == tmp_path / "root"


def test_adapter_explicit_clock_overrides_settings_and_requires_root(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state", settings=_TestSettings(tmp_path / "root"))
    assert store.clock is _fixed_clock
    explicit = StateStore(
        tmp_path / "other-state",
        settings=_TestSettings(tmp_path / "root"),
        clock=_other_clock,
    )
    assert explicit.now() == "2032-01-02T03:04:05Z"
    with pytest.raises(ConfigError, match="state root or settings"):
        StateStore()


def test_backup_index_typed_entries_find_latest_and_raw_format(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state", clock=_fixed_clock)
    index = BackupIndex(store)
    assert index.load() == []
    assert isinstance(index, ports.BackupIndexRepository)
    first = BackupIndexEntry.from_dict(_entry_fixture())
    second = BackupIndexEntry.from_dict(
        {
            **_entry_fixture("passed"),
            "backup_id": "demo-api-2",
            "created_at": "2031-02-04T00:00:00Z",
        }
    )
    incomplete = BackupIndexEntry.from_dict(
        {**_entry_fixture(), "backup_id": "demo-api-3", "complete": False}
    )
    passed = BackupIndexEntry.from_dict(
        {
            **_entry_fixture("passed"),
            "backup_id": "demo-api-4",
            "created_at": "2031-02-03T05:00:00Z",
        }
    )
    index.add(first)
    index.add(passed)
    index.add(second)
    index.add(incomplete)

    loaded = index.load()
    assert loaded == [first, passed, second, incomplete]
    assert all(isinstance(entry, BackupIndexEntry) for entry in loaded)
    assert index.find("demo-api-2") == second
    assert index.find("missing") is None
    assert index.latest("demo-api") == second
    assert index.latest("other") is None
    raw = json.loads(index.path.read_text(encoding="utf-8"))
    assert raw[0] == _entry_fixture()
    assert raw[1]["restore_test_status"] == "passed"


def test_backup_index_prune_keeps_newest_and_preserves_behavior(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state", clock=_fixed_clock)
    index = BackupIndex(store)
    first = BackupIndexEntry.from_dict(
        {**_entry_fixture(), "path": str(tmp_path / "backups" / "demo-api-1")}
    )
    second = BackupIndexEntry.from_dict(
        {
            **_entry_fixture(),
            "backup_id": "demo-api-2",
            "path": str(tmp_path / "backups" / "demo-api-2"),
            "created_at": "2031-02-04T00:00:00Z",
        }
    )
    for entry in (first, second):
        directory = Path(entry.path)
        directory.mkdir(parents=True)
        (directory / "backup.tar.gz").write_bytes(b"x")
        (directory / "manifest.json").write_text("{}", encoding="utf-8")
    index.add(first)
    index.add(second)
    assert index.prune(retention_count=2) == []

    leftover = Path(first.path) / "sessions"
    leftover.mkdir()
    (leftover / "session-1.json").write_text("{}", encoding="utf-8")
    assert index.prune(retention_count=1) == ["demo-api-1"]
    assert index.find("demo-api-1") is None
    assert index.find("demo-api-2") == second
    # rmdir failure leaves the leftover directory while the index drops it.
    assert leftover.is_dir()


def test_state_adapter_exports_and_active_settings_defaults(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in (
        "StateStore",
        "BackupIndex",
        "BackupIndexEntry",
        "atomic_write_bytes",
        "atomic_write_text",
        "atomic_write_json",
        "read_json",
        "hash_files",
        "secure_umask",
        "validate_backup_id",
        "utc_now",
        "default_state_root",
        "BACKUP_ID_RE",
        "RECEIPT_SCHEMA",
    ):
        assert hasattr(state_store, name)
    assert state_store.RECEIPT_SCHEMA == 1
    assert state_store.BACKUP_ID_RE.fullmatch("demo-api-20310203t040506z")
    assert not (Path(__file__).resolve().parents[2] / "src" / "sandboxspec" / "state.py").exists()

    settings = dataclasses.replace(
        config.AppSettings.from_environ({"SANDBOXSPEC_STATE": str(tmp_path / "state")}),
        clock=_fixed_clock,
    )
    with bootstrap.settings_scope(settings):
        active = bootstrap.current_settings()
        store = bootstrap.build_state()
        assert store.root == (tmp_path / "state").resolve()
        assert store.now() == FIXED_TIMESTAMP
        assert state_store.utc_now(active.clock) == FIXED_TIMESTAMP
        assert state_store.default_state_root(active) == tmp_path / "state"
    assert state_store.default_state_root(settings) == tmp_path / "state"
    assert state_store.utc_now(_fixed_clock) == FIXED_TIMESTAMP

    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    monkeypatch.delenv("SANDBOXSPEC_STATE", raising=False)
    assert state_store.default_state_root(config.current_settings()) == tmp_path / "xdg/sandboxspec"


def test_secure_umask_restores_previous_value() -> None:
    before = os.umask(0o022)
    os.umask(before)
    with state_store.secure_umask():
        current = os.umask(0o022)
        os.umask(current)
        assert current & 0o077 == 0o077
    after = os.umask(0o022)
    os.umask(after)
    assert after == before


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    result: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            result.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            result.add(node.module)
    return result


def test_ports_and_state_adapter_purity() -> None:
    root = Path(__file__).resolve().parents[2] / "src" / "sandboxspec"
    port_imports = _imports(root / "services/ports.py")
    assert {module for module in port_imports if module.startswith("sandboxspec.")} == {
        "sandboxspec.domain.catalog",
        "sandboxspec.domain.environment",
        "sandboxspec.domain.network",
        "sandboxspec.domain.operations",
        "sandboxspec.domain.project",
        "sandboxspec.domain.settings",
        "sandboxspec.domain.templates",
    }
    for module in port_imports - {
        "sandboxspec.domain.catalog",
        "sandboxspec.domain.environment",
        "sandboxspec.domain.network",
        "sandboxspec.domain.operations",
        "sandboxspec.domain.project",
        "sandboxspec.domain.settings",
        "sandboxspec.domain.templates",
    }:
        assert module.split(".")[0] in sys.stdlib_module_names

    adapter_imports = _imports(root / "adapters/state_store.py")
    assert "sandboxspec.config" not in adapter_imports
    sandbox_adapter_imports = {
        module for module in adapter_imports if module.startswith("sandboxspec.")
    }
    assert sandbox_adapter_imports <= {
        "sandboxspec.domain.errors",
        "sandboxspec.domain.operations",
        "sandboxspec.domain.project",
        "sandboxspec.services.ports",
        "sandboxspec.adapters.config_files",
    }

    domain_imports = _imports(root / "domain/project.py")
    assert "sandboxspec.config" not in domain_imports
    assert "sandboxspec.adapters" not in domain_imports
    assert "sandboxspec.domain.urls" in domain_imports
    assert not any(module.startswith("urllib") for module in domain_imports)

    legacy_importers: list[str] = []
    adapter_consumers: list[str] = []
    for path in sorted(root.rglob("*.py")):
        imports = _imports(path)
        relative = path.relative_to(root).as_posix()
        if "sandboxspec.state" in imports:
            legacy_importers.append(relative)
        if "sandboxspec.adapters.state_store" in imports and relative not in {
            "bootstrap.py",
            "adapters/archive_store.py",
            "adapters/state_store.py",
        }:
            adapter_consumers.append(relative)
    assert legacy_importers == []
    assert adapter_consumers == []


def test_typed_receipt_consumers_keep_legacy_compatibility(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state", clock=_fixed_clock)
    receipt = Receipt.from_dict(_receipt_fixture())
    store.write_receipt("demo-api", receipt)
    loaded = store.read_receipt("demo-api")
    assert loaded == receipt
    assert SimpleNamespace(receipt=loaded).receipt.updated_at == FIXED_TIMESTAMP
    assert isinstance(loaded.last_backup, Mapping)
    assert loaded.last_backup["backup_id"] == "demo-api-1"


def test_legacy_receipt_fixture_loads_with_unknown_keys_preserved(
    repo_root: Path, tmp_path: Path
) -> None:
    store = StateStore(tmp_path / "state", clock=_fixed_clock)
    legacy = {
        "schema_version": 1,
        "project": "demo-api",
        "status": "commissioned",
        "legacy_key": {"old": True},
    }
    store.receipt_path("demo-api").write_text(json.dumps(legacy), encoding="utf-8")

    def handler(argv: list[str], _kwargs: dict[str, object]):
        if argv[:3] == ["sbx", "env", "plan"]:
            return result(argv, stdout="ENVIRONMENT\n  Name: demo-api\n")
        if argv[:3] == ["sbx", "policy", "ls"]:
            return result(argv, stdout=json.dumps({"rules": []}))
        if argv[:2] == ["sbx", "ls"]:
            return result(argv, stdout="[]")
        return result(argv)

    context = load_project_context(
        "demo-api", root=repo_root, state=store, runner=FakeRunner(handler)
    )
    assert context.receipt is not None
    assert context.receipt == legacy
    assert context.receipt.status == "commissioned"
    assert context.receipt.extra == {"legacy_key": {"old": True}}
    assert receipt_sandbox_id(context.receipt) is None
    assert receipt_owned_rule_ids(context.receipt) == []
