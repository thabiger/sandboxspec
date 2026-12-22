"""Focused tests for settings, verification and receipt behavior."""

from __future__ import annotations

import json
import logging
from collections.abc import Mapping
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from sandboxspec.adapters.sbx_settings import SbxSettingsGateway
from sandboxspec.domain import settings as domain_settings
from sandboxspec.domain.errors import CapabilityError, ConfigError, ConflictError
from sandboxspec.domain.guardrails import GuardrailFinding
from sandboxspec.domain.network import PolicyApplyResult
from sandboxspec.domain.operations import Confirmation
from sandboxspec.domain.project import Receipt, WorkspaceContract
from sandboxspec.domain.settings import (
    ApplyResult,
    SettingChange,
    SettingMeta,
    SettingType,
    platform_keys,
)
from sandboxspec.entrypoints import presentation
from sandboxspec.services import host_baseline, receipts, verify_project
from sandboxspec.services.host_baseline import HostBaselinePorts, HostBaselineService
from sandboxspec.services.receipts import ReceiptBuilder, RestoreReceiptRequest
from tests.fake_runner import FakeRunner, result, setting
from tests.support import repository

_FIXED_TIMESTAMP = "2031-02-03T04:05:06Z"
_SAMPLE = "sk-abcdefghijklmnopqrstuvwxyz"


def _meta(
    key: str,
    native_type: Any,
    value: Any = None,
    *,
    source: str = "default",
    requires_restart: bool = False,
) -> SettingMeta:
    return SettingMeta(
        key=key,
        type=native_type,
        value=value,
        default=None,
        source=source,
        requires_restart=requires_restart,
    )


def test_type_spec_table_serializes_all_types_and_preserves_unknown_fallback() -> None:
    cases = [
        ("bool", False, "false"),
        ("int", -4, "-4"),
        ("float", 2, "2.0"),
        ("string", "hello", "hello"),
        ("json", {"é": [1, True, None]}, '{"é":[1,true,null]}'),
    ]
    for native_type, value, expected in cases:
        assert domain_settings.serialize_value(_meta("k", native_type), value) == expected

    legacy = _meta("k", "legacy-custom")
    assert legacy.type == "legacy-custom"
    assert domain_settings.serialize_value(legacy, {"z": "é", "a": 1}) == '{"z":"é","a":1}'
    with pytest.raises(ConfigError) as excinfo:
        domain_settings.serialize_value(legacy, None)
    assert str(excinfo.value) == "null is not a supported value for native setting k"
    change = SettingChange("set", "k", None, 1, "default", "legacy-custom", ("sbx",))
    assert change.native_type == "legacy-custom"

    with pytest.raises(ConfigError, match="k is a native bool; got str"):
        domain_settings.serialize_value(_meta("k", SettingType.BOOL), "false")
    with pytest.raises(ConfigError, match="k requires a finite float"):
        domain_settings.serialize_value(_meta("k", SettingType.FLOAT), float("nan"))
    with pytest.raises(ConfigError, match="k may not contain control characters"):
        domain_settings.serialize_value(_meta("k", SettingType.STRING), "line\nbreak")
    with pytest.raises(ConfigError, match="value is not JSON-compatible"):
        domain_settings.serialize_value(_meta("k", SettingType.JSON), {1, 2})


def test_convergence_helpers_preserve_action_order_and_messages() -> None:
    set_change = SettingChange(
        "set", "a", 1, 2, "override", "int", ("sbx", "settings", "set", "a", "2")
    )
    unset_change = SettingChange(
        "unset", "b", "x", None, "override", "string", ("sbx", "settings", "unset", "b")
    )
    post = {
        "a": _meta("a", "int", 2, source="override"),
        "b": _meta("b", "string", "d", source="default"),
    }
    domain_settings.verify_apply_convergence([set_change, unset_change], post)

    with pytest.raises(ConflictError) as excinfo:
        domain_settings.verify_apply_convergence(
            [set_change, unset_change],
            {"a": post["a"]},
        )
    assert str(excinfo.value) == "setting disappeared after apply: b"

    with pytest.raises(ConflictError) as excinfo:
        domain_settings.verify_apply_convergence(
            [set_change, unset_change],
            {
                "a": _meta("a", "int", 3, source="override"),
                "b": _meta("b", "string", "x", source="override"),
            },
        )
    assert str(excinfo.value) == "effective value did not converge for a: 3 (source: override)"

    with pytest.raises(ConflictError) as excinfo:
        domain_settings.verify_apply_convergence(
            [unset_change],
            {"b": _meta("b", "string", "x", source="override")},
        )
    assert str(excinfo.value) == "setting override still present after unset: b"

    domain_settings.verify_apply_convergence(
        [unset_change],
        {"b": _meta("b", "string", "x", source="envvar")},
    )


def test_assertion_helpers_preserve_order_sources_and_reasons() -> None:
    metadata = {
        "equal": _meta("equal", "int", 1),
        "env": _meta("env", "int", 2, source="envvar"),
        "bool": _meta("bool", "int", 1, source="override"),
    }
    violations = domain_settings.check_assertions(
        metadata,
        {"missing": True, "equal": 1.0, "env": 1, "bool": True, "absent": 0},
    )
    assert [
        (item.key, item.expected, item.actual, item.source, item.reason) for item in violations
    ] == [
        ("missing", True, None, "missing", "native setting is not installed"),
        ("env", 1, 2, "envvar", "environment variable supplies a different effective value"),
        ("bool", True, 1, "override", "effective value differs"),
        ("absent", 0, None, "missing", "native setting is not installed"),
    ]


def test_plan_helpers_cover_unchanged_envvar_and_unknown_types() -> None:
    metadata = {
        "same_env": _meta("same_env", "int", 7, source="envvar"),
        "changed_env": _meta("changed_env", "int", 1, source="envvar", requires_restart=True),
        "same_default": _meta("same_default", "string", "d"),
        "unset_default": _meta("unset_default", "string", "d"),
        "unset_env": _meta("unset_env", "string", "e", source="envvar"),
        "legacy": _meta("legacy", "custom", {"a": 1}),
    }
    changes = domain_settings.plan_settings(
        metadata,
        {
            "same_env": 7,
            "changed_env": 2,
            "same_default": "d",
            "legacy": {"b": "é"},
        },
        ["unset_default", "unset_env"],
    )
    by_key = {change.key: change for change in changes}
    assert [change.key for change in changes] == [
        "same_env",
        "changed_env",
        "same_default",
        "legacy",
        "unset_default",
        "unset_env",
    ]
    assert by_key["same_env"].effective_unchanged is True
    assert by_key["same_env"].blocked_reason is None
    assert by_key["changed_env"].requires_restart is True
    assert by_key["changed_env"].blocked_reason == (
        "effective value for changed_env is supplied by an environment variable; "
        "setting an override would not change the effective value"
    )
    assert by_key["same_default"].effective_unchanged is True
    assert by_key["same_default"].blocked_reason is None
    assert by_key["legacy"].argv == ("sbx", "settings", "set", "legacy", '{"b":"é"}')
    assert by_key["legacy"].native_type == "custom"
    assert by_key["unset_default"].effective_unchanged is True
    assert by_key["unset_default"].blocked_reason is None
    assert by_key["unset_env"].effective_unchanged is False
    assert by_key["unset_env"].blocked_reason == (
        "effective value for unset_env is supplied by an environment variable; "
        "unsetting the stored override will not change the effective value"
    )


def test_adapter_hidden_metadata_helper_preserves_query_order_and_warning(
    caplog: pytest.LogCaptureFixture,
) -> None:
    def handler(argv: list[str], _kwargs: dict[str, Any]):
        if argv == ["sbx", "settings", "ls", "--format", "json"]:
            return result(argv, stdout=json.dumps([setting("listed", "int", 1, default=0)]))
        if argv == ["sbx", "settings", "get", "hidden.ok", "--json"]:
            return result(
                argv, stdout=json.dumps(setting("hidden.ok", "bool", value=True, default=False))
            )
        if argv == ["sbx", "settings", "get", "hidden.bad", "--json"]:
            return result(argv, stdout="not-json")
        raise AssertionError(argv)

    runner = FakeRunner(handler)
    caplog.set_level(logging.WARNING, logger="sandboxspec.adapters.sbx_settings")
    metadata = SbxSettingsGateway(runner).load_metadata(
        ["listed", "hidden.ok", "hidden.bad", "hidden.ok"]
    )
    assert metadata["hidden.ok"].value is True
    assert metadata["hidden.ok"].type is SettingType.BOOL
    assert "hidden.bad" not in metadata
    assert runner.calls == [
        ["sbx", "settings", "ls", "--format", "json"],
        ["sbx", "settings", "get", "hidden.ok", "--json"],
        ["sbx", "settings", "get", "hidden.bad", "--json"],
    ]
    warnings = [
        record.getMessage()
        for record in caplog.records
        if record.name == "sandboxspec.adapters.sbx_settings"
    ]
    assert warnings == [
        "hidden setting metadata unavailable: key=hidden.bad "
        "error=could not parse `sbx settings get hidden.bad --json`"
    ]


def test_host_baseline_setting_plan_formatting_matches_presentation() -> None:
    changes = [
        SettingChange(
            "set",
            "same",
            1,
            1,
            "default",
            "int",
            ("sbx", "settings", "set", "same", "1"),
            requires_restart=True,
            effective_unchanged=True,
        ),
        SettingChange(
            "set",
            "changed",
            1,
            2,
            "override",
            "int",
            ("sbx", "settings", "set", "changed", "2"),
            requires_restart=True,
        ),
        SettingChange(
            "set",
            "blocked",
            1,
            2,
            "envvar",
            "int",
            ("sbx", "settings", "set", "blocked", "2"),
            blocked_reason=f"blocked token {_SAMPLE}",
        ),
    ]
    expected = "\n".join(
        [
            "  = same: already effective (source: default)",
            "      sbx settings set same 1",
            "  ~ changed: 1 -> 2 (source: override)",
            "      requires daemon restart after apply",
            "      sbx settings set changed 2",
            "  ~ blocked: 1 -> 2 (source: envvar)",
            "      BLOCKED: blocked token <redacted>",
            "      sbx settings set blocked 2",
        ]
    )
    rendered = domain_settings.format_setting_plan(changes)
    assert rendered == expected
    assert host_baseline.format_setting_plan is domain_settings.format_setting_plan
    assert not hasattr(host_baseline, "_format_setting_plan")
    assert rendered == presentation.format_setting_plan(changes)
    assert domain_settings.format_setting_plan([]) == "No host settings changes."
    assert presentation.format_setting_plan([]) == "No host settings changes."


class _Lock:
    def __init__(self, events: list[str]) -> None:
        self.events = events

    def __enter__(self) -> None:
        self.events.append("lock.enter")

    def __exit__(self, *args: object) -> bool:
        self.events.append("lock.exit")
        return False


class _RecordingHostState:
    def __init__(self, events: list[str]) -> None:
        self.events = events
        self.evidence_writes: list[tuple[str, object]] = []
        self.journal_events: list[tuple[str, dict[str, object]]] = []

    def lock(self, name: str) -> _Lock:
        self.events.append(f"lock:{name}")
        return _Lock(self.events)

    def now(self) -> str:
        self.events.append("state.now")
        return _FIXED_TIMESTAMP

    def write_evidence(self, name: str, value: object) -> Path:
        self.events.append("state.write_evidence")
        self.evidence_writes.append((name, value))
        return Path("/state/evidence") / name

    def journal(self, event: str, details: Mapping[str, object]) -> None:
        self.events.append("state.journal")
        self.journal_events.append((event, dict(details)))


class _RecordingHostCatalog:
    def __init__(self, events: list[str]) -> None:
        self.events = events

    def platform_config_path(self) -> Path:
        self.events.append("catalog.platform_config_path")
        return Path("/catalog/platform.yaml")

    def file_sha256(self, path: str | Path) -> str:
        self.events.append("catalog.file_sha256")
        return "a" * 64


def _recorded_host_apply(
    repo_root: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[Any, ...]:
    events: list[str] = []
    change = SettingChange(
        "set",
        "k",
        1,
        2,
        "override",
        "int",
        ("sbx", "settings", "set", "k", "2"),
        requires_restart=True,
    )
    platform_spec = repository(repo_root).platform()
    gateway = object()
    calls: list[tuple[object, list[SettingChange], bool, tuple[str, ...]]] = []

    def fake_apply(
        active_gateway: object,
        changes: list[SettingChange],
        *,
        confirmation: Confirmation,
        extra_keys: tuple[str, ...] = (),
    ) -> ApplyResult:
        events.append("apply")
        calls.append((active_gateway, list(changes), confirmation, tuple(extra_keys)))
        return ApplyResult(applied=[change], skipped=[], restart_required=True, post_metadata={})

    monkeypatch.setattr(host_baseline, "apply_settings_with_gateway", fake_apply)
    state = _RecordingHostState(events)

    def security_issues(_platform: object, _metadata: object) -> list[object]:
        events.append("security.issues")
        return []

    def policy_issues() -> list[object]:
        events.append("policy.issues")
        return []

    service = HostBaselineService(
        HostBaselinePorts(
            catalog=_RecordingHostCatalog(events),
            settings_gateway=gateway,
            state=state,
            security_issues=security_issues,
            policy_issues=policy_issues,
        )
    )
    approved = SimpleNamespace(
        changes=(change,),
        platform=platform_spec,
        plan=SimpleNamespace(digest="d" * 64),
    )
    applied = service.apply(approved)
    return applied, calls, state, events, gateway, change, platform_spec


def test_host_baseline_apply_delegates_to_shared_apply_helper(
    repo_root: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    applied, calls, _state, _events, gateway, change, platform_spec = _recorded_host_apply(
        repo_root, monkeypatch
    )
    assert calls == [
        (gateway, [change], Confirmation.CONFIRMED, tuple(platform_keys(platform_spec)))
    ]
    assert applied.plan_digest == "d" * 64
    assert applied.applied == (change,)
    assert applied.skipped == ()
    assert applied.restart_required is True
    assert applied.post_issues == ()
    assert applied.evidence_path == Path("/state/evidence/platform-apply-2031-02-03T040506Z.json")


def test_host_baseline_apply_preserves_evidence_and_journal_order(
    repo_root: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _applied, _calls, state, events, _gateway, _change, _platform = _recorded_host_apply(
        repo_root, monkeypatch
    )
    assert state.evidence_writes == [
        (
            "platform-apply-2031-02-03T040506Z.json",
            {
                "schema_version": 1,
                "at": _FIXED_TIMESTAMP,
                "platform_file_sha256": "a" * 64,
                "plan_digest": "d" * 64,
                "applied": [
                    {
                        "key": "k",
                        "action": "set",
                        "native_argv": ["sbx", "settings", "set", "k", "2"],
                        "requires_restart": True,
                    }
                ],
                "skipped": [],
                "restart_required": True,
                "post_assertions": [],
            },
        )
    ]
    evidence = state.evidence_writes[0][1]
    assert isinstance(evidence, dict)
    assert list(evidence) == [
        "schema_version",
        "at",
        "platform_file_sha256",
        "plan_digest",
        "applied",
        "skipped",
        "restart_required",
        "post_assertions",
    ]
    assert list(evidence["applied"][0]) == ["key", "action", "native_argv", "requires_restart"]
    assert state.journal_events == [
        (
            "platform.apply",
            {
                "evidence": "/state/evidence/platform-apply-2031-02-03T040506Z.json",
                "applied": 1,
            },
        )
    ]
    assert events == [
        "lock:host-settings",
        "lock.enter",
        "apply",
        "lock.exit",
        "security.issues",
        "policy.issues",
        "state.now",
        "catalog.platform_config_path",
        "catalog.file_sha256",
        "state.write_evidence",
        "state.journal",
    ]


def test_verify_failure_helper_logs_exact_templates_and_redacts(
    caplog: pytest.LogCaptureFixture,
) -> None:
    context = SimpleNamespace(
        project=SimpleNamespace(name="demo-api", inference=SimpleNamespace(mode="local-only"))
    )
    templates = [
        "workspace contract check failed: project=%s error=%s",
        "host baseline check failed: project=%s error=%s",
        "network policy check failed: project=%s error=%s",
    ]
    with caplog.at_level(logging.WARNING, logger="sandboxspec.services.verify_project"):
        for template in templates:
            detail = verify_project._redacted_check_failure(
                context,
                CapabilityError(f"failed {_SAMPLE}"),
                log_message=template,
            )
            assert detail == "failed <redacted>"
    assert [record.getMessage() for record in caplog.records] == [
        "workspace contract check failed: project=demo-api error=failed <redacted>",
        "host baseline check failed: project=demo-api error=failed <redacted>",
        "network policy check failed: project=demo-api error=failed <redacted>",
    ]


def test_verify_guest_parse_secret_failure_and_unwrapped_app_errors(
    caplog: pytest.LogCaptureFixture,
) -> None:
    assert verify_project._parse_guest_config('{"a": 1}') == ({"a": 1}, None)
    assert verify_project._parse_guest_config("{bad") == (None, "guest config is not valid JSON")
    assert verify_project._parse_guest_config("[]") == (None, "guest config is not a JSON object")

    context = SimpleNamespace(
        project=SimpleNamespace(name="demo-api", inference=SimpleNamespace(mode="local-only"))
    )
    caplog.set_level(logging.WARNING, logger="sandboxspec.services.verify_project")
    assert verify_project._secret_failure(context, "could not parse native secret metadata") == [
        "could not parse native secret metadata"
    ]
    assert [record.getMessage() for record in caplog.records] == [
        "could not parse native secret metadata: project=demo-api"
    ]

    class _Guest:
        def read_opencode_config(self, sandbox: str) -> object:
            raise CapabilityError(f"guest failed {_SAMPLE}")

    with pytest.raises(CapabilityError, match="guest failed"):
        verify_project._guest_config_checks(context, _Guest())

    class _Secrets:
        def read_secret_metadata(self) -> object:
            raise CapabilityError(f"secret failed {_SAMPLE}")

    with pytest.raises(CapabilityError, match="secret failed"):
        verify_project._secret_warnings(context, _Secrets())


def test_receipt_builder_context_and_restore_helpers_preserve_shape_and_order() -> None:
    workspace = WorkspaceContract(mount="none", directory="/home/agent/workspace/demo-api")
    context = SimpleNamespace(
        project=SimpleNamespace(name="demo-api", workspace=workspace),
        root=Path("/catalog"),
        project_root=None,
        mode="enforced",
        files=[],
        receipt=None,
    )
    restored = ReceiptBuilder().build_restored(
        context,
        updated_at=_FIXED_TIMESTAMP,
        hashes={"project": "abc"},
        request=RestoreReceiptRequest(
            sandbox_id="restored-id",
            backup_id="backup-1",
            manifest={
                "project": "demo-api",
                "archive": {"sha256": "abc"},
                "sessions": {"count": 2},
            },
            warnings=(GuardrailFinding("S02", "workspace", "host mount exposed", "environment"),),
        ),
    )
    data = restored.to_dict()
    assert list(data) == [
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
    for missing in ("policy", "connection", "inference", "opencode"):
        assert missing not in data
    assert data["restore"] == {
        "backup_id": "backup-1",
        "source_project": "demo-api",
        "archive_sha256": "abc",
        "session_count": 2,
    }
    assert data["workspace"] == {
        "mount": "none",
        "directory": "/home/agent/workspace/demo-api",
    }
    assert data["source"] == {"layout": "legacy", "project_root": "/catalog"}
    assert data["config_hashes"] == {"project": "abc"}
    assert data["kits"] == []
    assert data["accepted_warnings"] == [
        {"code": "S02", "field": "workspace", "source": "environment"}
    ]
    assert data["notes"] == [
        "Application tests and GUI checks remain required before declaring recovery verified."
    ]

    merged_context = SimpleNamespace(
        receipt=Receipt.from_dict(
            {
                "schema_version": 1,
                "project": "demo-api",
                "status": "commissioned",
                "policy": {"owned_rule_ids": ["old"]},
            }
        )
    )
    assert receipts._owned_rule_ids(
        merged_context,
        PolicyApplyResult(added_rule_ids=["added"], revoked_rule_ids=["removed"]),
        ("adopted",),
    ) == {"old", "added", "adopted"}
