"""Focused tests for the host baseline service over fake ports."""

from __future__ import annotations

import ast
import dataclasses
import inspect
import logging
import sys
from collections.abc import Generator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from sandboxspec.adapters.sbx_settings import _parse_metadata
from sandboxspec.domain.errors import ConflictError, SecurityBlock
from sandboxspec.domain.operations import LockWaitMode
from sandboxspec.domain.plan import digest_for
from sandboxspec.domain.settings import (
    SettingChange,
    SettingMeta,
    platform_keys,
)
from sandboxspec.entrypoints import presentation
from sandboxspec.services.host_baseline import HostBaselinePorts, HostBaselineService
from tests.fake_runner import settings_payload
from tests.support import repository

FIXED_TIMESTAMP = "2031-02-03T04:05:06Z"
PLATFORM_SHA = "a" * 64


class _FakeCatalog:
    def __init__(self, platform: Any, path: Path, sha: str = PLATFORM_SHA) -> None:
        self.platform_spec = platform
        self.path = path
        self.sha = sha
        self.platform_calls = 0
        self.path_calls = 0
        self.hash_calls: list[Path] = []

    def platform(self) -> Any:
        self.platform_calls += 1
        return self.platform_spec

    def platform_config_path(self) -> Path:
        self.path_calls += 1
        return self.path

    def file_sha256(self, path: str | Path) -> str:
        self.hash_calls.append(Path(path))
        return self.sha


class _FakeGateway:
    def __init__(self, metadata: dict[str, SettingMeta]) -> None:
        self.metadata = dict(metadata)
        self.next_after: dict[str, SettingMeta] | None = None
        self.load_calls: list[tuple[str, ...]] = []
        self.executed: list[SettingChange] = []
        self.on_execute: Any = None

    def load_metadata(self, extra_keys: Sequence[str] = ()) -> dict[str, SettingMeta]:
        self.load_calls.append(tuple(extra_keys))
        if self.executed and self.next_after is not None:
            result = self.next_after
            self.next_after = None
            return result
        return dict(self.metadata)

    def get_metadata(self, key: str) -> SettingMeta:
        return self.metadata[key]

    def execute(self, change: SettingChange) -> None:
        if self.on_execute is not None:
            self.on_execute()
        self.executed.append(change)
        current = self.metadata[change.key]
        if change.action == "set":
            self.metadata[change.key] = dataclasses.replace(
                current, value=change.desired, source="override"
            )
        else:
            self.metadata[change.key] = dataclasses.replace(
                current, value=current.default, source="default"
            )


class _FakeState:
    def __init__(self, timestamp: str = FIXED_TIMESTAMP) -> None:
        self.timestamp = timestamp
        self.lock_calls: list[str] = []
        self.lock_active = False
        self.evidence: dict[str, tuple[Path, object]] = {}
        self.journal_events: list[tuple[str, dict[str, object]]] = []

    @contextmanager
    def lock(
        self, name: str, *, wait_mode: LockWaitMode = LockWaitMode.BLOCKING
    ) -> Generator[None, None, None]:
        self.lock_calls.append(name)
        self.lock_active = True
        try:
            yield
        finally:
            self.lock_active = False

    def now(self) -> str:
        return self.timestamp

    def write_evidence(self, name: str, value: object) -> Path:
        path = Path("/state/evidence") / name
        self.evidence[name] = (path, value)
        return path

    def journal(self, event: str, details: Mapping[str, object]) -> None:
        self.journal_events.append((event, dict(details)))


def _issue(code: str, message: str) -> Any:
    return SimpleNamespace(code=code, message=message)


def _metadata() -> dict[str, SettingMeta]:
    return _parse_metadata(settings_payload())


def _no_policy_issues() -> list[Any]:
    return []


def _service(
    repo_root: Path,
    tmp_path: Path,
    *,
    metadata: dict[str, SettingMeta] | None = None,
    security_issues: Any = None,
    policy_issues: Any = None,
) -> tuple[HostBaselineService, _FakeCatalog, _FakeGateway, _FakeState]:
    platform_spec = repository(repo_root).platform()
    catalog = _FakeCatalog(platform_spec, tmp_path / "platform.yaml")
    gateway = _FakeGateway(metadata if metadata is not None else _metadata())
    store = _FakeState()
    service = HostBaselineService(
        HostBaselinePorts(
            catalog=catalog,
            settings_gateway=gateway,
            state=store,
            security_issues=security_issues or (lambda _platform, _meta: []),
            policy_issues=policy_issues or _no_policy_issues,
        )
    )
    return service, catalog, gateway, store


def test_service_plan_builds_exact_reviewed_plan_and_collects_fresh(
    repo_root: Path,
    tmp_path: Path,
) -> None:
    service, catalog, gateway, _state = _service(repo_root, tmp_path)
    platform_spec = catalog.platform_spec
    expected_keys = tuple(platform_keys(platform_spec))

    planned = service.plan()
    setting_plan = presentation.format_setting_plan(planned.changes)
    expected_body = "\n".join(
        [
            f"Configuration: {catalog.path} sha256={PLATFORM_SHA}",
            "Scope: host-global Docker Sandboxes settings",
            "",
            setting_plan,
            "",
            "Independent security assertions:",
            "  = mandatory baseline currently satisfied",
            "",
            "Daemon restarts are never performed automatically. Any setting marked",
            "`requires daemon restart` needs a separate operator decision.",
        ]
    )
    assert planned.plan.title == "Host baseline plan"
    assert planned.plan.body == expected_body
    assert planned.plan.digest == digest_for(
        "Host baseline plan", expected_body, PLATFORM_SHA, setting_plan, ""
    )
    assert planned.platform is platform_spec
    assert planned.platform_path == catalog.path
    assert planned.platform_sha256 == PLATFORM_SHA
    assert planned.reviewed is planned.plan
    assert [change.key for change in planned.changes] == [
        "feature.ssh",
        "ssh.agentForwardingEnabled",
        "ssh.autoCreate",
        "browser.enabled",
        "clipboard.imagePaste",
        "skills.defaultMode",
        "sandbox.fuse",
        "mounts.allowSensitiveState",
        "model.server.enabled",
        "env.rememberHostCommands",
    ]
    changed = next(change for change in planned.changes if change.key == "model.server.enabled")
    assert changed.action == "set"
    assert changed.argv == ("sbx", "settings", "set", "model.server.enabled", "false")
    assert catalog.platform_calls == 1
    assert catalog.path_calls == 1
    assert catalog.hash_calls == [catalog.path]
    assert gateway.load_calls == [expected_keys]
    assert gateway.executed == []

    second = service.plan()
    assert second.plan == planned.plan
    assert catalog.platform_calls == 2
    assert gateway.load_calls == [expected_keys, expected_keys]


def test_service_plan_and_check_render_issues_in_security_then_policy_order(
    repo_root: Path,
    tmp_path: Path,
) -> None:
    service, catalog, gateway, state = _service(
        repo_root,
        tmp_path,
        security_issues=lambda _platform, _meta: [_issue("S03", "bad setting")],
        policy_issues=lambda: [_issue("S04", "no global deny")],
    )
    planned = service.plan()
    setting_plan = presentation.format_setting_plan(planned.changes)
    assert (
        "Independent security assertions:\n  ! [S03] bad setting\n  ! [S04] no global deny"
    ) in planned.plan.body
    assert "mandatory baseline currently satisfied" not in planned.plan.body
    assert planned.plan.digest == digest_for(
        "Host baseline plan",
        planned.plan.body,
        PLATFORM_SHA,
        setting_plan,
        "S03:bad setting\nS04:no global deny",
    )

    issues = service.check()
    assert [(issue.code, issue.message) for issue in issues] == [
        ("S03", "bad setting"),
        ("S04", "no global deny"),
    ]
    assert catalog.platform_calls == 2
    assert len(gateway.load_calls) == 2
    assert gateway.executed == []
    assert state.lock_calls == []
    assert state.evidence == {}
    assert state.journal_events == []


def test_service_apply_success_writes_exact_evidence_journal_and_lock(
    repo_root: Path,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO)
    service, _catalog, gateway, state = _service(repo_root, tmp_path)
    planned = service.plan()
    gateway.on_execute = lambda: _assert_locked(state)
    result = service.apply(planned)

    changed = next(change for change in planned.changes if change.key == "model.server.enabled")
    skipped_keys = [
        change.key for change in planned.changes if change.key != "model.server.enabled"
    ]
    assert state.lock_calls == ["host-settings"]
    assert state.lock_active is False
    assert gateway.executed == [changed]
    assert len(gateway.load_calls) == 3
    assert result.plan_digest == planned.plan.digest
    assert result.applied == (changed,)
    assert tuple(change.key for change in result.skipped) == tuple(skipped_keys)
    assert result.restart_required is False
    assert result.post_issues == ()
    assert result.passed is True
    expected_path = Path("/state/evidence/platform-apply-2031-02-03T040506Z.json")
    assert result.evidence_path == expected_path
    evidence = {
        "schema_version": 1,
        "at": FIXED_TIMESTAMP,
        "platform_file_sha256": PLATFORM_SHA,
        "plan_digest": planned.plan.digest,
        "applied": [
            {
                "key": "model.server.enabled",
                "action": "set",
                "native_argv": ["sbx", "settings", "set", "model.server.enabled", "false"],
                "requires_restart": False,
            }
        ],
        "skipped": skipped_keys,
        "restart_required": False,
        "post_assertions": [],
    }
    assert state.evidence == {"platform-apply-2031-02-03T040506Z.json": (expected_path, evidence)}
    assert state.journal_events == [
        (
            "platform.apply",
            {"evidence": str(expected_path), "applied": 1},
        )
    ]
    assert "applied host setting changes: applied=1 skipped=9" in caplog.text


def _assert_locked(state: _FakeState) -> None:
    assert state.lock_active is True


def test_service_apply_restart_required_and_post_issues(
    repo_root: Path,
    tmp_path: Path,
) -> None:
    metadata = _metadata()
    metadata["browser.enabled"] = dataclasses.replace(
        metadata["browser.enabled"],
        value=True,
        source="override",
        requires_restart=True,
    )
    post_issue = _issue("S04", "no global deny")
    service, _catalog, _gateway, state = _service(
        repo_root,
        tmp_path,
        metadata=metadata,
        policy_issues=lambda: [post_issue],
    )
    planned = service.plan()
    result = service.apply(planned)

    assert [change.key for change in result.applied] == [
        "browser.enabled",
        "model.server.enabled",
    ]
    assert result.restart_required is True
    assert result.post_issues == (post_issue,)
    assert result.passed is False
    assert len(result.skipped) == 8
    assert result.evidence_path.name == "platform-apply-2031-02-03T040506Z.json"
    _path, evidence = state.evidence[result.evidence_path.name]
    assert isinstance(evidence, dict)
    assert evidence["restart_required"] is True
    assert evidence["post_assertions"] == [{"code": "S04", "message": "no global deny"}]
    assert [entry["key"] for entry in evidence["applied"]] == [
        "browser.enabled",
        "model.server.enabled",
    ]
    assert state.journal_events[0][1] == {"evidence": str(result.evidence_path), "applied": 2}


def test_service_apply_rejects_stale_and_missing_plan_preconditions(
    repo_root: Path,
    tmp_path: Path,
) -> None:
    service, _catalog, gateway, state = _service(repo_root, tmp_path)
    planned = service.plan()
    gateway.metadata["model.server.enabled"] = dataclasses.replace(
        gateway.metadata["model.server.enabled"], value=False, source="override"
    )
    with pytest.raises(ConflictError) as excinfo:
        service.apply(planned)
    assert str(excinfo.value) == (
        "settings plan is stale for model.server.enabled: observed False, plan expected True"
    )
    assert gateway.executed == []
    assert state.evidence == {}
    assert state.journal_events == []

    service, _catalog, gateway, state = _service(repo_root, tmp_path)
    planned = service.plan()
    del gateway.metadata["model.server.enabled"]
    with pytest.raises(ConflictError) as excinfo:
        service.apply(planned)
    assert str(excinfo.value) == "setting disappeared before apply: model.server.enabled"
    assert gateway.executed == []
    assert state.evidence == {}


def test_service_apply_rejects_nonconvergence_and_missing_post_state(
    repo_root: Path,
    tmp_path: Path,
) -> None:
    service, _catalog, gateway, state = _service(repo_root, tmp_path)
    planned = service.plan()
    gateway.metadata["model.server.enabled"] = dataclasses.replace(
        gateway.metadata["model.server.enabled"], value=True, source="override"
    )
    gateway.next_after = dict(gateway.metadata)
    with pytest.raises(ConflictError) as excinfo:
        service.apply(planned)
    assert str(excinfo.value) == (
        "effective value did not converge for model.server.enabled: True (source: override)"
    )
    assert len(gateway.executed) == 1
    assert state.evidence == {}
    assert state.journal_events == []

    service, _catalog, gateway, state = _service(repo_root, tmp_path)
    planned = service.plan()
    gateway.next_after = {}
    with pytest.raises(ConflictError) as excinfo:
        service.apply(planned)
    assert str(excinfo.value) == "setting disappeared after apply: model.server.enabled"
    assert state.evidence == {}
    assert state.journal_events == []


def test_service_apply_rejects_blocked_env_override_before_metadata_load(
    repo_root: Path,
    tmp_path: Path,
) -> None:
    metadata = _metadata()
    metadata["model.server.enabled"] = dataclasses.replace(
        metadata["model.server.enabled"], source="envvar"
    )
    service, _catalog, gateway, state = _service(repo_root, tmp_path, metadata=metadata)
    planned = service.plan()
    plan_loads = len(gateway.load_calls)

    with pytest.raises(SecurityBlock) as excinfo:
        service.apply(planned)
    assert str(excinfo.value) == (
        "settings plan is blocked by environment overrides: model.server.enabled"
    )
    assert len(gateway.load_calls) == plan_loads
    assert gateway.executed == []
    assert state.evidence == {}
    assert state.journal_events == []
    assert state.lock_calls == ["host-settings"]
    assert state.lock_active is False


def test_service_apply_has_no_confirmed_flag_and_uses_approved_plan(
    repo_root: Path,
    tmp_path: Path,
) -> None:
    _service(repo_root, tmp_path)
    signature = inspect.signature(HostBaselineService.apply)
    assert "confirmed" not in signature.parameters
    assert list(signature.parameters) == ["self", "approved"]


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            modules.add(node.module)
    return modules


def test_host_baseline_service_imports_only_domain_plan_settings_and_ports() -> None:
    root = Path(__file__).resolve().parents[2] / "src" / "sandboxspec"
    imports = _imports(root / "services" / "host_baseline.py")
    sandbox_imports = {module for module in imports if module.startswith("sandboxspec.")}
    assert sandbox_imports
    for module in sandbox_imports:
        assert module.startswith("sandboxspec.domain") or module == "sandboxspec.services.ports"
    forbidden = {
        "sandboxspec.config",
        "sandboxspec.bootstrap",
        "sandboxspec.adapters",
        "sandboxspec.entrypoints",
        "yaml",
        "subprocess",
        "socket",
        "http",
        "urllib",
        "tarfile",
        "fcntl",
        "tempfile",
        "shutil",
        "os",
    }
    for module in imports - sandbox_imports:
        assert module not in forbidden
        assert module.split(".", 1)[0] in sys.stdlib_module_names
