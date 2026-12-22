"""Tests for backup creation, validation and restore flows."""

from __future__ import annotations

import dataclasses
import hashlib
import io
import json
import re
import shutil
import sys
import tarfile
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from sandboxspec import bootstrap, config
from sandboxspec.adapters.archive_store import ArchiveStore
from sandboxspec.adapters.state_store import BackupIndex, StateStore
from sandboxspec.domain.errors import (
    BackupError,
    Cancelled,
    ConfigError,
    ConflictError,
    SecurityBlock,
)
from sandboxspec.entrypoints import presentation
from sandboxspec.entrypoints.commands import restore as restore_command
from tests.fake_runner import (
    FakeRunner,
    inspect_payload,
    native_rule,
    result,
    sandbox_list,
    settings_payload,
)
from tests.support import create_backup, load_composition, repository, scaffold_project

_GIB = 1024**3
_PROBE_OUTPUT = "\n".join(
    [
        "USER=agent",
        "UID=1000",
        "HOME=/home/agent",
        "PWD=/home/agent/workspace",
        "ARCH=aarch64",
        "OS_ID=debian",
        "OS_VERSION=13",
        "OS_PRETTY=Debian GNU/Linux 13 (trixie)",
        "PYTHON=/usr/bin/python3",
        "GO=",
        "DOCKER=/usr/bin/docker",
        "VIM=/usr/bin/vim",
        "GIT=/usr/bin/git",
    ]
)


@pytest.fixture(autouse=True)
def _isolated_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        shutil,
        "disk_usage",
        lambda _path: SimpleNamespace(total=100 * _GIB, used=50 * _GIB, free=50 * _GIB),
    )
    for name in ("PROJECT", "BACKUP", "SANDBOXSPEC_CATALOG"):
        monkeypatch.delenv(name, raising=False)


def _write_archive(path: Path, member: str = "workspace/a.txt", data: bytes = b"hello") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "w:gz") as handle:
        info = tarfile.TarInfo(member)
        info.size = len(data)
        handle.addfile(info, io.BytesIO(data))


def _journal_events(state: StateStore) -> list[dict[str, Any]]:
    path = state.path("journal", "operations.jsonl")
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _split_target(value: str) -> tuple[str, str | None]:
    normalized = value.strip().lower().rstrip(".")
    if ":" in normalized:
        host, port = normalized.rsplit(":", 1)
        return host, port
    return normalized, None


def _resource_covers(resource: str, target: str) -> bool:
    resource_host, resource_port = _split_target(resource)
    target_host, target_port = _split_target(target)
    if resource_port is not None and target_port is not None and resource_port != target_port:
        return False
    if resource_host in {"**", "*"} or resource_host == target_host:
        return True
    if resource_host.startswith("*."):
        suffix = resource_host[1:]
        return target_host.endswith(suffix) and target_host != suffix[1:]
    return resource_host.startswith("**.") and target_host.endswith(resource_host[2:])


class _BackupNative:
    """Stateful in-memory fake native toolchain for backup and restore flows."""

    def __init__(self, name: str = "demo-api", *, sandbox_exists: bool = True) -> None:
        self.name = name
        self.sandbox_exists = sandbox_exists
        self.rules: list[dict[str, Any]] = []
        self.guest_files: dict[str, str] = {}
        self.inspect_overrides: dict[str, Any] = {}
        self.session_ids = ["s1"]
        self.tar_fail = False
        self.copy_fail = False
        self.archive_member = "workspace/a.txt"
        self.restore_tar_fail = False
        self._added = 0
        self.runner = FakeRunner(self.handle)

    @staticmethod
    def _option(argv: list[str], option: str) -> str | None:
        if option not in argv:
            return None
        index = argv.index(option)
        return argv[index + 1] if index + 1 < len(argv) else None

    def add_rule(self, decision: str, destination: str, sandbox: str) -> None:
        self._added += 1
        record = native_rule(
            f"added-{self._added}",
            decision,
            destination,
            scope=f"sandbox:{sandbox}",
            applies_to=f"sandbox:{sandbox}",
            sandbox_id=sandbox,
        )
        self.rules.append(record)

    def _policy_allowed(self, target: str, sandbox: str) -> bool:
        effective = [
            rule
            for rule in self.rules
            if rule["applies_to"] in {"all", "global"}
            or rule["scope"] == "global"
            or rule["sandbox_id"] == sandbox
            or rule["applies_to"] == f"sandbox:{sandbox}"
        ]
        for rule in effective:
            if rule["decision"] == "deny" and any(
                _resource_covers(str(resource), target) for resource in rule["resources"]
            ):
                return False
        return any(
            rule["decision"] == "allow"
            and any(_resource_covers(str(resource), target) for resource in rule["resources"])
            for rule in effective
        )

    def _copy(self, argv: list[str]):
        if len(argv) < 4:
            return result(argv, code=1, stderr="missing copy arguments")
        source, destination = argv[2], argv[3]
        if ":" in source and ":" not in destination:
            return self._copy_out(argv, destination)
        if ":" not in source and ":" in destination:
            return self._copy_in(argv, source, destination)
        return result(argv, code=1, stderr="unsupported copy")

    def _copy_out(self, argv: list[str], destination: str):
        if self.copy_fail:
            return result(argv, code=1, stderr="copy failed")
        _write_archive(Path(destination), self.archive_member)
        return result(argv)

    def _copy_in(self, argv: list[str], source: str, destination: str):
        guest_path = destination.split(":", 1)[1]
        if guest_path.endswith("/opencode/opencode.json"):
            self.guest_files[guest_path] = Path(source).read_text(encoding="utf-8")
        return result(argv)

    def _guest_exec(  # noqa: C901, PLR0911, PLR0912  fake guest dispatcher
        self, argv: list[str]
    ):
        command = argv[argv.index("--") + 1 :] if "--" in argv else []
        if len(command) >= 3 and command[:2] == ["/bin/sh", "-c"] and "id -un" in command[2]:
            return result(argv, stdout=_PROBE_OUTPUT + "\n")
        if command[:3] == ["opencode", "session", "list"]:
            return result(argv, stdout=json.dumps([{"id": item} for item in self.session_ids]))
        if command[:3] == ["opencode", "session", "export"]:
            return result(argv, stdout=json.dumps({"id": command[3]}))
        if command[:2] == ["tar", "-xzf"] and self.restore_tar_fail:
            return result(argv, code=1, stderr="tar: extract failed")
        if command[:2] == ["tar", "-czf"] and self.tar_fail:
            return result(argv, code=1, stderr="tar: failed")
        if command[:1] == ["git"]:
            if "rev-parse" in command and "--abbrev-ref" in command:
                return result(argv, stdout="main\n")
            if "rev-parse" in command:
                return result(argv, stdout="abc123\n")
            if "status" in command:
                return result(argv, stdout="")
            return result(argv)
        if command[:1] == ["cat"]:
            path = command[1] if len(command) > 1 else ""
            if path in self.guest_files:
                return result(argv, stdout=self.guest_files[path])
            return result(argv, code=1, stderr=f"cat: {path}: No such file or directory")
        return result(argv)

    def handle(  # noqa: C901, PLR0911, PLR0912  fake native CLI dispatcher
        self, argv: list[str], _kwargs: dict[str, Any]
    ):
        if argv == ["sbx", "settings", "ls", "--format", "json"]:
            visible = [item for item in settings_payload() if item["key"] != "feature.ssh"]
            return result(argv, stdout=json.dumps(visible))
        if argv[:3] == ["sbx", "settings", "get"]:
            record = next((item for item in settings_payload() if item["key"] == argv[3]), None)
            if record is None:
                return result(argv, code=1, stderr=f"unknown setting: {argv[3]}")
            return result(argv, stdout=json.dumps(record))
        if argv[:3] == ["sbx", "policy", "ls"]:
            return result(argv, stdout=json.dumps({"rules": self.rules}))
        if argv[:4] in (
            ["sbx", "policy", "allow", "network"],
            ["sbx", "policy", "deny", "network"],
        ):
            sandbox = self._option(argv, "--sandbox") or self.name
            self.add_rule(argv[2], argv[-1], sandbox)
            return result(argv)
        if argv[:4] == ["sbx", "policy", "rm", "network"]:
            rule_id = self._option(argv, "--id")
            self.rules = [rule for rule in self.rules if rule["id"] != rule_id]
            return result(argv)
        if argv[:4] == ["sbx", "policy", "check", "network"]:
            sandbox = self._option(argv, "--sandbox") or self.name
            target = argv[-1]
            allowed = self._policy_allowed(target, sandbox)
            payload = {
                "allowed": allowed,
                "target": target,
                "context": f"sandbox:{sandbox}",
                "rule": "test-rule",
                "reason": "" if allowed else "Denied by test rule",
            }
            return result(argv, code=0 if allowed else 1, stdout=json.dumps(payload))
        if argv[:3] == ["sbx", "env", "plan"]:
            return result(argv, stdout=f"ENVIRONMENT\n  Name: {self.name}\n")
        if argv[:3] == ["sbx", "env", "create"]:
            self.sandbox_exists = True
            return result(argv)
        if argv[:2] == ["sbx", "ls"]:
            records = sandbox_list(self.name) if self.sandbox_exists else []
            return result(argv, stdout=json.dumps(records))
        if argv[:2] == ["sbx", "inspect"]:
            if not self.sandbox_exists:
                return result(argv, code=1, stderr=f"sandbox not found: {self.name}")
            return result(
                argv, stdout=json.dumps(inspect_payload(self.name, **self.inspect_overrides))
            )
        if argv[:2] == ["sbx", "cp"]:
            return self._copy(argv)
        if argv[:2] == ["sbx", "exec"]:
            return self._guest_exec(argv)
        return result(argv)


def _demo_inputs(repo_root: Path):
    project_data = repository(repo_root).project("demo-api")
    files = load_composition(repo_root, project_data)
    platform = repository(repo_root).platform()
    return project_data, files, platform


def _seed_backup(
    state: StateStore,
    *,
    backup_id: str = "demo-backup-1",
    source_project: str = "demo-api",
    sessions: int = 1,
) -> Path:
    directory = state.path("backups", backup_id)
    directory.mkdir(parents=True)
    archive = directory / "backup.tar.gz"
    _write_archive(archive)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    if sessions:
        session_dir = directory / "sessions"
        session_dir.mkdir(mode=0o700)
        (session_dir / "session-s1.json").write_text('{"id": "s1"}', encoding="utf-8")
    manifest = {
        "schema_version": 1,
        "backup_id": backup_id,
        "project": source_project,
        "workspace": "/home/agent/workspace/demo-api",
        "workspace_backup": "guest-archive",
        "complete": True,
        "archive": {"path": "backup.tar.gz", "sha256": digest},
        "sessions": {
            "count": sessions,
            "ids": ["s1"] if sessions else [],
            "path": "sessions" if sessions else None,
        },
    }
    (directory / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    BackupIndex(state).add(
        {
            "backup_id": backup_id,
            "project": source_project,
            "path": str(directory),
            "created_at": "2026-01-01T00:00:00Z",
            "complete": True,
        }
    )
    return directory


def _seed_host_skipped_backup(state: StateStore, *, backup_id: str = "host-backup-1") -> Path:
    directory = state.path("backups", backup_id)
    directory.mkdir(parents=True)
    manifest = {
        "schema_version": 1,
        "backup_id": backup_id,
        "project": "host-api",
        "workspace_backup": "host-skipped",
        "complete": True,
        "archive": None,
        "categories_included": ["sessions", "configuration"],
    }
    (directory / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    BackupIndex(state).add(
        {
            "backup_id": backup_id,
            "project": "host-api",
            "path": str(directory),
            "created_at": "2026-01-01T00:00:00Z",
            "complete": True,
        }
    )
    return directory


def _restore_target(repo_root: Path, tmp_path: Path, name: str = "restore-target") -> Path:
    target_dir = (tmp_path / name).resolve()
    target_dir.mkdir()
    (target_dir / "pyproject.toml").write_text(f"[project]\nname = '{name}'\n", encoding="utf-8")
    scaffold_project(target_dir, catalog_root=repo_root)
    return target_dir


def _restore_plan_and_apply(capsys: pytest.CaptureFixture[str], backup_id: str) -> tuple[str, str]:
    with pytest.raises(Cancelled, match="interactive confirmation is unavailable"):
        restore_command.main(["--backup", backup_id])
    plan_output = capsys.readouterr().out
    match = re.search(r"^plan hash: ([0-9a-f]{64})$", plan_output, re.MULTILINE)
    assert match is not None, plan_output
    assert restore_command.main(["--backup", backup_id, "--confirm-hash", match.group(1)]) == 0
    return plan_output, capsys.readouterr().out


def test_create_backup_success_writes_manifest_sessions_and_index(  # noqa: PLR0915  contract test
    repo_root: Path, tmp_path: Path
) -> None:
    project_data, files, platform = _demo_inputs(repo_root)
    state = StateStore(tmp_path / "state")
    native = _BackupNative()

    result_obj = create_backup(
        native.runner,
        state=state,
        project=project_data,
        files=files,
        platform=platform,
        repo_root=repo_root,
    )

    assert result_obj.backup_id.startswith("demo-api-")
    assert result_obj.directory == state.path("backups", result_obj.backup_id)
    assert result_obj.directory.is_dir()
    assert not state.path("backups", f".{result_obj.backup_id}.tmp").exists()
    manifest = ArchiveStore().load_manifest(result_obj.directory)
    assert manifest == result_obj.manifest
    assert manifest["schema_version"] == 1
    assert manifest["project"] == "demo-api"
    assert manifest["sandbox_name"] == "demo-api"
    assert manifest["sandbox_id"] == "sandbox-id-123"
    assert manifest["workspace_backup"] == "guest-archive"
    assert manifest["complete"] is True
    assert manifest["restore_test_status"] == "not-run"
    assert manifest["categories_included"] == ["source", "git", "sessions", "configuration"]
    assert ".env" in manifest["categories_excluded"]
    archive = result_obj.directory / "backup.tar.gz"
    archive_digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    assert result_obj.archive_sha256 == archive_digest
    assert manifest["archive"] == {
        "path": "backup.tar.gz",
        "sha256": archive_digest,
        "compressed_bytes": archive.stat().st_size,
        "members": 1,
    }
    assert manifest["sessions"] == {"count": 1, "ids": ["s1"], "path": "sessions"}
    assert result_obj.session_ids == ["s1"]
    session_file = result_obj.directory / "sessions/session-s1.json"
    assert session_file.is_file()
    assert session_file.stat().st_mode & 0o777 == 0o600
    assert manifest["git"] == {"branch": "main", "head": "abc123", "dirty": False}
    assert set(manifest["configuration_hashes"]) == {
        "config/environments/base.sbxenv.yaml",
        "config/environments/python.sbxenv.yaml",
        "projects/demo-api.sbxenv.yaml",
        "project",
        "opencode",
    }
    assert set(manifest["configuration_hashes"]["opencode"]) == {
        "config/opencode/base.json",
        "config/opencode/local.json",
    }
    assert BackupIndex(state).load() == [
        {
            "backup_id": result_obj.backup_id,
            "project": "demo-api",
            "path": str(result_obj.directory),
            "created_at": manifest["created_at"],
            "complete": True,
            "restore_test_status": "not-run",
        }
    ]
    events = _journal_events(state)
    assert events[-1]["event"] == "backup.created"
    assert events[-1]["details"] == {"project": "demo-api", "backup_id": result_obj.backup_id}
    assert any(call[:2] == ["sbx", "cp"] for call in native.runner.calls)
    assert any(call[:2] == ["sbx", "exec"] and "tar" in call for call in native.runner.calls)


def test_create_backup_uses_injected_clock_for_id_manifest_and_journal(
    repo_root: Path, tmp_path: Path
) -> None:
    fixed = datetime(2031, 2, 3, 4, 5, 6, tzinfo=UTC)
    project_data, files, platform = _demo_inputs(repo_root)
    settings = dataclasses.replace(config.AppSettings.from_environ({}), clock=lambda: fixed)
    state = StateStore(tmp_path / "state", settings=settings)
    native = _BackupNative()

    result_obj = create_backup(
        native.runner,
        state=state,
        project=project_data,
        files=files,
        platform=platform,
        repo_root=repo_root,
    )

    assert result_obj.backup_id == "demo-api-20310203t040506z"
    assert result_obj.directory == state.path("backups", result_obj.backup_id)
    assert result_obj.manifest["created_at"] == "2031-02-03T04:05:06Z"
    assert BackupIndex(state).load()[0]["created_at"] == "2031-02-03T04:05:06Z"
    events = _journal_events(state)
    assert events[-1]["at"] == "2031-02-03T04:05:06Z"


def test_create_backup_requires_confirmation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    digest = "a" * 64
    with pytest.raises(Cancelled) as missing:
        presentation.require_confirmation(
            digest=digest,
            provided_hash=None,
            prompt="Create this backup now?",
            typed_value="demo-api",
        )
    assert str(missing.value) == (
        "interactive confirmation is unavailable; rerun with the exact --confirm-hash"
    )
    with pytest.raises(Cancelled) as mismatch:
        presentation.require_confirmation(
            digest=digest,
            provided_hash="b" * 64,
            prompt="Create this backup now?",
            typed_value="demo-api",
        )
    assert str(mismatch.value) == "confirmation hash does not match the current reviewed plan"
    assert (
        presentation.require_confirmation(
            digest=digest,
            provided_hash=digest,
            prompt="Create this backup now?",
            typed_value="demo-api",
        )
        is None
    )


@pytest.mark.parametrize(
    ("attribute", "value", "message"),
    [
        ("tar_fail", True, "guest tar failed"),
        ("archive_member", "../evil", "escapes the workspace"),
    ],
)
def test_create_backup_cleans_host_staging_on_failure(
    repo_root: Path,
    tmp_path: Path,
    attribute: str,
    value: Any,
    message: str,
) -> None:
    project_data, files, platform = _demo_inputs(repo_root)
    state = StateStore(tmp_path / "state")
    native = _BackupNative()
    setattr(native, attribute, value)

    with pytest.raises(BackupError, match=message):
        create_backup(
            native.runner,
            state=state,
            project=project_data,
            files=files,
            platform=platform,
            repo_root=repo_root,
        )

    assert list(state.path("backups").iterdir()) == []
    assert BackupIndex(state).load() == []
    assert all(entry["event"] != "backup.created" for entry in _journal_events(state))


def test_create_backup_copy_failure_cleans_host_staging(repo_root: Path, tmp_path: Path) -> None:
    project_data, files, platform = _demo_inputs(repo_root)
    state = StateStore(tmp_path / "state")
    native = _BackupNative()
    native.copy_fail = True

    with pytest.raises(BackupError, match="native backup copy failed"):
        create_backup(
            native.runner,
            state=state,
            project=project_data,
            files=files,
            platform=platform,
            repo_root=repo_root,
        )

    assert list(state.path("backups").iterdir()) == []
    guest_tar = next(
        call for call in native.runner.calls if call[:2] == ["sbx", "exec"] and "tar" in call
    )
    guest_archive = guest_tar[guest_tar.index("-czf") + 1]
    # the guest /tmp archive is left behind when sbx cp fails;
    # host staging is cleaned.
    assert guest_archive.startswith("/tmp/sandboxspec-")  # noqa: S108  documented guest path
    assert not any(
        call[:2] == ["sbx", "exec"] and "rm" in call and guest_archive in call
        for call in native.runner.calls
    )


def test_create_backup_host_mounted_skips_source_archive(repo_root: Path, tmp_path: Path) -> None:
    project_dir = (tmp_path / "host-api").resolve()
    project_dir.mkdir()
    (project_dir / "pyproject.toml").write_text("[project]\nname = 'host-api'\n", encoding="utf-8")
    scaffold_project(project_dir, catalog_root=repo_root, host_workspace=True)
    project_data = repository(repo_root).project(None, project_root=project_dir)
    files = load_composition(repo_root, project_data, project_root=project_dir)
    platform = repository(repo_root).platform()
    state = StateStore(tmp_path / "state")
    native = _BackupNative(name="host-api")
    native.inspect_overrides = {
        "workspace": str(project_dir),
        "host_mounts": [],
        "effective_working_dir": str(project_dir),
    }

    result_obj = create_backup(
        native.runner,
        state=state,
        project=project_data,
        files=files,
        platform=platform,
        repo_root=repo_root,
        project_root=project_dir,
    )

    assert result_obj.archive_sha256 is None
    assert result_obj.manifest["workspace_backup"] == "host-skipped"
    assert result_obj.manifest["archive"] is None
    assert result_obj.manifest["categories_included"] == ["sessions", "configuration"]
    assert result_obj.manifest["git"] is None
    assert any("host-owned" in note for note in result_obj.manifest["notes"])
    assert not (result_obj.directory / "backup.tar.gz").exists()
    assert not any(call[:2] == ["sbx", "cp"] for call in native.runner.calls)
    assert not any(call[:2] == ["sbx", "exec"] and "tar" in call for call in native.runner.calls)
    assert (
        ArchiveStore().validate_backup(result_obj.directory, max_uncompressed_gib=5)
        == result_obj.manifest
    )


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (None, "manifest is missing"),
        ("not json", "invalid JSON"),
        (json.dumps({"schema_version": 2}), "unsupported or malformed"),
    ],
)
def test_validate_backup_rejects_missing_or_malformed_manifest(
    tmp_path: Path,
    content: str | None,
    message: str,
) -> None:
    directory = tmp_path / "backup"
    directory.mkdir()
    if content is not None:
        (directory / "manifest.json").write_text(content, encoding="utf-8")
    with pytest.raises(BackupError, match=message):
        ArchiveStore().validate_backup(directory, max_uncompressed_gib=1)


def _valid_manifest(directory: Path) -> dict[str, Any]:
    archive = directory / "backup.tar.gz"
    if not archive.exists():
        _write_archive(archive)
    return {
        "schema_version": 1,
        "backup_id": "demo-backup-1",
        "project": "demo-api",
        "workspace_backup": "guest-archive",
        "complete": True,
        "archive": {
            "path": "backup.tar.gz",
            "sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
        },
        "sessions": {"count": 0, "ids": [], "path": None},
    }


def test_validate_backup_rejects_incomplete_missing_and_unsupported_archive_cases(
    tmp_path: Path,
) -> None:
    directory = tmp_path / "backup"
    directory.mkdir()

    manifest = _valid_manifest(directory)
    manifest["complete"] = False
    (directory / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(BackupError, match="not marked complete"):
        ArchiveStore().validate_backup(directory, max_uncompressed_gib=1)

    manifest = _valid_manifest(directory)
    manifest["archive"] = None
    (directory / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(BackupError, match="archive metadata is missing"):
        ArchiveStore().validate_backup(directory, max_uncompressed_gib=1)

    manifest = _valid_manifest(directory)
    manifest["archive"]["path"] = "missing.tar.gz"
    (directory / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(BackupError, match="backup archive is missing"):
        ArchiveStore().validate_backup(directory, max_uncompressed_gib=1)

    manifest = _valid_manifest(directory)
    manifest["workspace_backup"] = "other"
    (directory / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(BackupError, match="unsupported backup workspace mode"):
        ArchiveStore().validate_backup(directory, max_uncompressed_gib=1)


def test_validate_backup_host_skipped_manifest_rules(tmp_path: Path) -> None:
    directory = tmp_path / "host-backup"
    directory.mkdir()
    manifest = {
        "schema_version": 1,
        "backup_id": "host-api-1",
        "project": "host-api",
        "workspace_backup": "host-skipped",
        "complete": True,
        "archive": None,
        "categories_included": ["sessions", "configuration"],
    }
    (directory / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    assert ArchiveStore().validate_backup(directory, max_uncompressed_gib=1) == manifest

    invalid_cases = [
        ({**manifest, "archive": {"path": "backup.tar.gz"}}, "must not declare an archive"),
        (
            {**manifest, "categories_included": ["source", "sessions"]},
            "must not include source or git categories",
        ),
        ({**manifest, "complete": False}, "backup is not marked complete"),
    ]
    for invalid, message in invalid_cases:
        (directory / "manifest.json").write_text(json.dumps(invalid), encoding="utf-8")
        with pytest.raises(BackupError, match=message):
            ArchiveStore().validate_backup(directory, max_uncompressed_gib=1)


def test_restore_flow_success_writes_receipt_and_journal(  # noqa: PLR0915  contract test
    repo_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    isolated_state: Path,
) -> None:
    state = StateStore(isolated_state)
    backup_id = "demo-backup-1"
    backup_dir = _seed_backup(state, backup_id=backup_id)
    manifest = ArchiveStore().load_manifest(backup_dir)
    target_name = "restore-target"
    target_dir = _restore_target(repo_root, tmp_path, target_name)
    native = _BackupNative(name=target_name, sandbox_exists=False)
    monkeypatch.setattr(bootstrap, "build_runner", lambda _settings: native.runner)
    monkeypatch.chdir(target_dir)

    plan_output, apply_output = _restore_plan_and_apply(capsys, backup_id)

    assert "== Restore plan ==" in plan_output
    assert f"Restore backup {backup_id}" in plan_output
    assert "Source project: demo-api" in plan_output
    assert f"Target project: {target_name}" in plan_output
    assert f"Target workspace: /home/agent/workspace/{target_name}" in plan_output
    assert f"Archive: {backup_dir}/backup.tar.gz" in plan_output
    assert (
        "Restore re-applies current trusted policy and configuration, not old policy."
        in plan_output
    )
    assert f"\nRestored {backup_id} into {target_name} (sandbox-id-123)." in apply_output
    assert (
        "Restore is not verified until tests, hashes and application checks pass." in apply_output
    )

    create_calls = [call for call in native.runner.calls if call[:3] == ["sbx", "env", "create"]]
    assert len(create_calls) == 1
    assert create_calls[0][:5] == ["sbx", "env", "create", "--name", target_name]
    assert any(call[:4] == ["sbx", "policy", "allow", "network"] for call in native.runner.calls)
    assert any(
        call[:2] == ["sbx", "cp"] and "sandboxspec-restore-" in call[3]
        for call in native.runner.calls
    )
    assert any(
        call[:2] == ["sbx", "exec"] and "tar" in call and "-xzf" in call
        for call in native.runner.calls
    )
    assert any(
        call[:2] == ["sbx", "exec"] and "session" in call and "import" in call
        for call in native.runner.calls
    )

    receipt = state.read_receipt(target_name)
    assert receipt is not None
    assert receipt["status"] == "restored-unverified"
    assert receipt["sandbox"] == {"name": target_name, "id": "sandbox-id-123"}
    assert receipt["restore"] == {
        "backup_id": backup_id,
        "source_project": "demo-api",
        "archive_sha256": manifest["archive"]["sha256"],
        "session_count": 1,
    }
    # restore writes an incomplete receipt without policy, connection, inference
    # or opencode.
    for missing in ("policy", "connection", "inference", "opencode"):
        assert missing not in receipt
    events = _journal_events(state)
    assert any(
        entry["event"] == "restore.complete"
        and entry["details"]
        == {
            "project": target_name,
            "backup_id": backup_id,
            "sandbox_id": "sandbox-id-123",
        }
        for entry in events
    )


def test_restore_ignores_guest_extraction_failure(
    repo_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    isolated_state: Path,
) -> None:
    state = StateStore(isolated_state)
    backup_id = "demo-backup-1"
    _seed_backup(state, backup_id=backup_id)
    target_name = "restore-target"
    target_dir = _restore_target(repo_root, tmp_path, target_name)
    native = _BackupNative(name=target_name, sandbox_exists=False)
    native.restore_tar_fail = True
    monkeypatch.setattr(bootstrap, "build_runner", lambda _settings: native.runner)
    monkeypatch.chdir(target_dir)

    _, apply_output = _restore_plan_and_apply(capsys, backup_id)

    # the failed guest `tar -xzf` return code is ignored and restore still
    # reports success.
    assert f"Restored {backup_id} into {target_name} (sandbox-id-123)." in apply_output
    assert any(
        call[:2] == ["sbx", "exec"] and "tar" in call and "-xzf" in call
        for call in native.runner.calls
    )
    receipt = state.read_receipt(target_name)
    assert receipt is not None
    assert receipt["status"] == "restored-unverified"


def test_restore_refuses_host_skipped_same_name_and_missing_index(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    isolated_state: Path,
) -> None:
    state = StateStore(isolated_state)
    _seed_host_skipped_backup(state)
    with pytest.raises(SecurityBlock, match="restore is not available for host-skipped backups"):
        restore_command.main(["--backup", "host-backup-1"])

    _seed_backup(state)
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SecurityBlock, match="restore must target a different project name"):
        restore_command.main(["--project", "demo-api", "--backup", "demo-backup-1"])

    with pytest.raises(ConflictError, match="backup is not in the local index"):
        restore_command.main(["--backup", "missing-backup"])


def test_restore_wraps_target_context_domain_error_with_cause(
    repo_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    isolated_state: Path,
) -> None:
    state = StateStore(isolated_state)
    backup_id = "demo-backup-1"
    _seed_backup(state, backup_id=backup_id)
    target_dir = _restore_target(repo_root, tmp_path, "restore-target")
    monkeypatch.chdir(target_dir)
    cause = ConfigError("invalid target composition")

    def fail_load_context(*_args: Any, **_kwargs: Any) -> Any:
        raise cause

    monkeypatch.setattr(bootstrap, "load_project_context", fail_load_context)
    with pytest.raises(
        ConflictError, match="target project composition does not exist or is invalid"
    ) as exc_info:
        restore_command.main(["--backup", backup_id])
    assert exc_info.value.__cause__ is cause


def test_restore_refuses_existing_target_sandbox(
    repo_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    isolated_state: Path,
) -> None:
    state = StateStore(isolated_state)
    backup_id = "demo-backup-1"
    _seed_backup(state, backup_id=backup_id)
    target_name = "restore-target"
    target_dir = _restore_target(repo_root, tmp_path, target_name)
    native = _BackupNative(name=target_name, sandbox_exists=True)
    monkeypatch.setattr(bootstrap, "build_runner", lambda _settings: native.runner)
    monkeypatch.chdir(target_dir)

    with pytest.raises(ConflictError, match="target sandbox already exists"):
        restore_command.main(["--backup", backup_id])
