"""Focused tests for the settings domain, native adapter and compatibility shim."""

from __future__ import annotations

import ast
import dataclasses
import json
import logging
import sys
from pathlib import Path
from typing import Any

import pytest

from sandboxspec import settings
from sandboxspec.adapters import sbx_settings
from sandboxspec.adapters.sbx_settings import SbxSettingsGateway
from sandboxspec.domain import settings as domain_settings
from sandboxspec.domain.errors import (
    CapabilityError,
    ConfigError,
    ConflictError,
    SecurityBlock,
)
from sandboxspec.domain.settings import (
    AssertionViolation,
    SettingChange,
    SettingMeta,
    SettingType,
)
from sandboxspec.services.ports import NativeSettingsGateway
from tests.fake_runner import FakeRunner, result, setting, settings_payload


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            modules.add(node.module)
    return modules


def _meta(
    key: str,
    native_type: str | SettingType,
    value: Any,
    **overrides: Any,
) -> SettingMeta:
    fields = {"default": None, "source": "default", **overrides}
    return SettingMeta(key=key, type=native_type, value=value, **fields)


def test_domain_settings_is_pure_and_adapter_has_no_config_or_shim_import() -> None:
    root = Path(__file__).resolve().parents[2] / "src" / "sandboxspec"
    domain_imports = _imports(root / "domain" / "settings.py")
    assert domain_imports
    sandbox_imports = {module for module in domain_imports if module.startswith("sandboxspec.")}
    assert sandbox_imports
    assert all(module.startswith("sandboxspec.domain") for module in sandbox_imports)
    assert "sandboxspec.adapters" not in domain_imports
    assert "sandboxspec.settings" not in domain_imports
    assert "sandboxspec.config" not in domain_imports
    for module in domain_imports - sandbox_imports:
        assert module.split(".", 1)[0] in sys.stdlib_module_names

    adapter_imports = _imports(root / "adapters" / "sbx_settings.py")
    assert "sandboxspec.config" not in adapter_imports
    assert "sandboxspec.settings" not in adapter_imports
    assert "sandboxspec.adapters.native_runner" in adapter_imports
    assert "sandboxspec.domain.settings" in adapter_imports


def test_setting_type_enum_and_legacy_string_coercion() -> None:
    assert [setting_type.value for setting_type in SettingType] == [
        "bool",
        "int",
        "float",
        "string",
        "json",
    ]
    assert SettingType("bool") is SettingType.BOOL
    assert SettingType.BOOL == "bool"
    assert isinstance(SettingType.BOOL, str)
    assert str(SettingType.BOOL) == "bool"
    assert f"{SettingType.INT}" == "int"

    meta = SettingMeta("k", "int", 1, 0, "default")
    assert meta.type is SettingType.INT
    assert meta.type.value == "int"
    change = SettingChange("set", "k", 1, 2, "default", "int", ("sbx", "settings"))
    assert change.native_type is SettingType.INT
    assert change == SettingChange(
        "set", "k", 1, 2, "default", SettingType.INT, ("sbx", "settings")
    )


def test_models_are_frozen_and_apply_result_remains_mutable() -> None:
    meta = _meta("k", "int", 1)
    change = SettingChange("set", "k", 1, 2, "default", "int", ("sbx", "settings", "set"))
    violation = AssertionViolation("k", 1, 2, "override", "effective value differs")
    with pytest.raises(dataclasses.FrozenInstanceError):
        meta.source = "override"
    with pytest.raises(dataclasses.FrozenInstanceError):
        change.key = "other"
    with pytest.raises(dataclasses.FrozenInstanceError):
        violation.reason = "other"

    applied = domain_settings.ApplyResult()
    applied.applied.append(change)
    applied.skipped.append(change)
    applied.restart_required = True
    applied.post_metadata["k"] = meta
    assert applied.applied == [change]
    assert applied.restart_required is True


@pytest.mark.parametrize(
    ("native_type", "value", "expected"),
    [
        (SettingType.BOOL, True, "true"),
        (SettingType.BOOL, False, "false"),
        (SettingType.INT, 42, "42"),
        (SettingType.INT, -3, "-3"),
        (SettingType.FLOAT, 1.5, "1.5"),
        (SettingType.FLOAT, 2, "2.0"),
        (SettingType.STRING, "a b", "a b"),
        (SettingType.JSON, {"k": ["é", 1, True, None]}, '{"k":["é",1,true,null]}'),
    ],
)
def test_serialize_all_types_exactly(native_type: SettingType, value: Any, expected: str) -> None:
    assert domain_settings.serialize_value(_meta("k", native_type, None), value) == expected


def test_null_and_type_errors_preserve_exact_messages() -> None:
    for native_type in SettingType:
        with pytest.raises(ConfigError) as excinfo:
            domain_settings.serialize_value(_meta("k", native_type, None), None)
        assert str(excinfo.value) == "null is not a supported value for native setting k"

    cases = [
        ("bool", "false", "k is a native bool; got str"),
        ("int", True, "k is a native int; got bool"),
        ("int", 1.0, "k is a native int; got float"),
        ("float", True, "k is a native float; got bool"),
        ("float", float("nan"), "k requires a finite float"),
        ("float", float("inf"), "k requires a finite float"),
        ("string", 3, "k is a native string; got int"),
        ("string", "line\nbreak", "k may not contain control characters"),
        ("json", {1, 2}, "k is a native JSON value; value is not JSON-compatible"),
        ("json", {"x": float("nan")}, "k is a native JSON value; value is not JSON-compatible"),
    ]
    for native_type, bad_value, message in cases:
        with pytest.raises(ConfigError) as excinfo:
            domain_settings.serialize_value(_meta("k", native_type, None), bad_value)
        assert str(excinfo.value) == message


def test_semantic_equality_and_assertions_are_strict_for_bools() -> None:
    assert domain_settings._semantic_equal(left=True, right=True)
    assert not domain_settings._semantic_equal(left=True, right=1)
    assert domain_settings._semantic_equal(left=1, right=1.0)
    assert not domain_settings._semantic_equal(left=float("nan"), right=float("nan"))

    metadata = {
        "k": _meta("k", "int", 1, source="default"),
        "env": _meta("env", "int", 2, source="envvar"),
    }
    assert domain_settings.check_assertions(metadata, {"k": 1.0}) == []
    violations = domain_settings.check_assertions(metadata, {"k": True, "env": 1, "missing": True})
    assert [(item.key, item.source, item.reason) for item in violations] == [
        ("k", "default", "effective value differs"),
        ("env", "envvar", "environment variable supplies a different effective value"),
        ("missing", "missing", "native setting is not installed"),
    ]


def test_plan_settings_preserves_argv_effective_and_blocked_semantics() -> None:
    metadata = {
        "same": _meta("same", "bool", value=False, default=False),
        "changed": _meta("changed", "int", 1, default=0, source="override", requires_restart=True),
        "envset": _meta("envset", "string", "x", source="envvar"),
        "defaulted": _meta("defaulted", "string", "d", default="d", source="default"),
        "envunset": _meta("envunset", "string", "y", default="d", source="envvar"),
    }
    changes = domain_settings.plan_settings(
        metadata,
        {"same": False, "changed": 2, "envset": "z"},
        ["defaulted", "envunset"],
    )
    by_key = {change.key: change for change in changes}
    assert [change.key for change in changes] == [
        "same",
        "changed",
        "envset",
        "defaulted",
        "envunset",
    ]
    assert by_key["same"].effective_unchanged is True
    assert by_key["changed"].argv == ("sbx", "settings", "set", "changed", "2")
    assert by_key["changed"].requires_restart is True
    assert by_key["changed"].native_type is SettingType.INT
    assert by_key["envset"].blocked_reason == (
        "effective value for envset is supplied by an environment variable; "
        "setting an override would not change the effective value"
    )
    assert by_key["defaulted"].effective_unchanged is True
    assert by_key["defaulted"].action == "unset"
    assert by_key["defaulted"].argv == ("sbx", "settings", "unset", "defaulted")
    assert by_key["envunset"].blocked_reason == (
        "effective value for envunset is supplied by an environment variable; "
        "unsetting the stored override will not change the effective value"
    )


def test_plan_settings_missing_metadata_errors_keep_distinct_messages() -> None:
    with pytest.raises(CapabilityError) as excinfo:
        domain_settings.plan_settings({}, {"missing": 1}, [])
    assert str(excinfo.value) == (
        "native setting 'missing' is not present in the installed metadata; "
        "refusing to guess its type or default"
    )
    with pytest.raises(CapabilityError) as excinfo:
        domain_settings.plan_settings({}, {}, ["missing"])
    assert str(excinfo.value) == (
        "native setting 'missing' is not present in the installed metadata; "
        "refusing to guess its type"
    )


class _FakeSettingsGateway:
    def __init__(self, metadata: dict[str, SettingMeta]) -> None:
        self.metadata = dict(metadata)
        self.before: dict[str, SettingMeta] | None = None
        self.after: dict[str, SettingMeta] | None = None
        self.load_calls: list[tuple[str, ...]] = []
        self.executed: list[SettingChange] = []

    def load_metadata(self, extra_keys: tuple[str, ...] = ()) -> dict[str, SettingMeta]:
        self.load_calls.append(tuple(extra_keys))
        if len(self.load_calls) == 1 and self.before is not None:
            return dict(self.before)
        if len(self.load_calls) > 1 and self.after is not None:
            return dict(self.after)
        return dict(self.metadata)

    def get_metadata(self, key: str) -> SettingMeta:
        return self.metadata[key]

    def execute(self, change: SettingChange) -> None:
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


def test_apply_settings_with_fake_gateway_converges_and_skips() -> None:
    metadata = {
        "same": _meta("same", "bool", value=False, default=False),
        "k": _meta("k", "int", 1, default=0, requires_restart=True),
        "u": _meta("u", "string", "x", default="d", source="override"),
    }
    changes = domain_settings.plan_settings(metadata, {"same": False, "k": 5}, ["u"])
    gateway = _FakeSettingsGateway(metadata)
    assert isinstance(gateway, NativeSettingsGateway)
    result_value = settings.apply_settings_with_gateway(
        gateway, changes, confirmed=True, extra_keys=("k", "u")
    )
    assert result_value.applied == [changes[1], changes[2]]
    assert result_value.skipped == [changes[0]]
    assert result_value.restart_required is True
    assert result_value.post_metadata["k"].value == 5
    assert result_value.post_metadata["u"].source == "default"
    assert gateway.executed == [changes[1], changes[2]]
    assert gateway.load_calls == [("k", "u"), ("k", "u")]


def test_apply_settings_confirmation_and_envvar_blocks_before_loading() -> None:
    metadata = {"k": _meta("k", "int", 1, source="envvar")}
    changes = domain_settings.plan_settings(metadata, {"k": 2}, [])
    gateway = _FakeSettingsGateway(metadata)
    with pytest.raises(SecurityBlock) as excinfo:
        settings.apply_settings_with_gateway(gateway, changes, confirmed=False)
    assert str(excinfo.value) == "explicit confirmation is required before applying host settings"
    assert gateway.load_calls == []

    with pytest.raises(SecurityBlock) as excinfo:
        settings.apply_settings_with_gateway(gateway, changes, confirmed=True)
    assert str(excinfo.value) == "settings plan is blocked by environment overrides: k"
    assert gateway.load_calls == []


def test_apply_settings_rejects_stale_and_missing_before_execute() -> None:
    metadata = {"k": _meta("k", "int", 1, default=0)}
    changes = domain_settings.plan_settings(metadata, {"k": 2}, [])
    gateway = _FakeSettingsGateway(metadata)
    gateway.before = {"k": dataclasses.replace(metadata["k"], value=9)}
    with pytest.raises(ConflictError) as excinfo:
        settings.apply_settings_with_gateway(gateway, changes, confirmed=True)
    assert str(excinfo.value) == ("settings plan is stale for k: observed 9, plan expected 1")
    assert gateway.executed == []

    gateway = _FakeSettingsGateway(metadata)
    gateway.before = {}
    with pytest.raises(ConflictError) as excinfo:
        settings.apply_settings_with_gateway(gateway, changes, confirmed=True)
    assert str(excinfo.value) == "setting disappeared before apply: k"
    assert gateway.executed == []


def test_apply_settings_rejects_non_convergence_and_missing_after_execute() -> None:
    metadata = {"k": _meta("k", "int", 1, default=0)}
    changes = domain_settings.plan_settings(metadata, {"k": 2}, [])
    gateway = _FakeSettingsGateway(metadata)
    gateway.after = {"k": dataclasses.replace(metadata["k"], value=99, source="override")}
    with pytest.raises(ConflictError) as excinfo:
        settings.apply_settings_with_gateway(gateway, changes, confirmed=True)
    assert str(excinfo.value) == ("effective value did not converge for k: 99 (source: override)")
    assert gateway.executed == changes

    gateway = _FakeSettingsGateway(metadata)
    gateway.after = {}
    with pytest.raises(ConflictError) as excinfo:
        settings.apply_settings_with_gateway(gateway, changes, confirmed=True)
    assert str(excinfo.value) == "setting disappeared after apply: k"

    metadata = {"k": _meta("k", "int", 1, default=0, source="override")}
    changes = domain_settings.plan_settings(metadata, {}, ["k"])
    gateway = _FakeSettingsGateway(metadata)
    gateway.after = dict(metadata)
    with pytest.raises(ConflictError) as excinfo:
        settings.apply_settings_with_gateway(gateway, changes, confirmed=True)
    assert str(excinfo.value) == "setting override still present after unset: k"


@pytest.mark.parametrize(
    ("stdout", "message"),
    [
        ("not-json", "could not parse `sbx settings ls --format json`"),
        ("{}", "sbx settings metadata is not a JSON array"),
        ("[1]", "settings metadata entry 0 is not an object"),
        ("[{}]", "settings metadata entry 0 has no key"),
        (
            '[{"key":"k","type":"bogus"}]',
            "unsupported native setting type for k: 'bogus'",
        ),
    ],
)
def test_adapter_load_metadata_parse_errors_are_exact(stdout: str, message: str) -> None:
    runner = FakeRunner(lambda argv, _kwargs: result(argv, stdout=stdout))
    with pytest.raises(CapabilityError) as excinfo:
        SbxSettingsGateway(runner).load_metadata()
    assert str(excinfo.value) == message


def test_adapter_get_metadata_parse_error_and_execute_argv() -> None:
    def handler(argv: list[str], _kwargs: dict[str, Any]):
        if argv[:3] == ["sbx", "settings", "get"]:
            return result(argv, stdout="not-json")
        return result(argv)

    gateway = SbxSettingsGateway(FakeRunner(handler))
    with pytest.raises(CapabilityError) as excinfo:
        gateway.get_metadata("feature.ssh")
    assert str(excinfo.value) == "could not parse `sbx settings get feature.ssh --json`"

    runner = FakeRunner(lambda argv, _kwargs: result(argv))
    change = SettingChange(
        "set",
        "new.setting",
        1,
        2,
        "default",
        "int",
        ("sbx", "settings", "set", "new.setting", "2"),
    )
    SbxSettingsGateway(runner).execute(change)
    assert runner.calls == [["sbx", "settings", "set", "new.setting", "2"]]


def test_adapter_hidden_metadata_query_and_redacted_warning(
    caplog: pytest.LogCaptureFixture,
) -> None:
    sample_value = "sk-abcdefghijklmnopqrstuvwxyz"

    def handler(argv: list[str], _kwargs: dict[str, Any]):
        if argv == ["sbx", "settings", "ls", "--format", "json"]:
            return result(argv, stdout=json.dumps([setting("new.setting", "int", 1, default=0)]))
        if argv[:3] == ["sbx", "settings", "get"]:
            if argv[3] == "hidden.ok":
                return result(
                    argv,
                    stdout=json.dumps(setting("hidden.ok", "bool", value=True, default=False)),
                )
            raise CapabilityError(f"metadata failed for {sample_value}")
        raise AssertionError(argv)

    runner = FakeRunner(handler)
    caplog.set_level(logging.WARNING)
    metadata = SbxSettingsGateway(runner).load_metadata(
        ["new.setting", "hidden.ok", "hidden.missing"]
    )
    assert metadata["hidden.ok"].value is True
    assert metadata["hidden.ok"].type is SettingType.BOOL
    assert "hidden.missing" not in metadata
    assert runner.calls == [
        ["sbx", "settings", "ls", "--format", "json"],
        ["sbx", "settings", "get", "hidden.ok", "--json"],
        ["sbx", "settings", "get", "hidden.missing", "--json"],
    ]
    warnings = [
        record.getMessage()
        for record in caplog.records
        if record.name == "sandboxspec.adapters.sbx_settings"
    ]
    assert len(warnings) == 1
    assert "hidden setting metadata unavailable: key=hidden.missing error=" in warnings[0]
    assert "<redacted>" in warnings[0]
    assert sample_value not in warnings[0]


def test_adapter_loads_real_shape_payload_and_satisfies_port() -> None:
    def handler(argv: list[str], _kwargs: dict[str, Any]):
        if argv == ["sbx", "settings", "ls", "--format", "json"]:
            return result(argv, stdout=json.dumps(settings_payload()))
        if argv[:3] == ["sbx", "settings", "get"]:
            record = next(
                (item for item in settings_payload() if item["key"] == argv[3]),
                None,
            )
            if record is None:
                raise CapabilityError("unknown setting")
            return result(argv, stdout=json.dumps(record))
        return result(argv)

    gateway = SbxSettingsGateway(FakeRunner(handler))
    assert isinstance(gateway, NativeSettingsGateway)
    metadata = gateway.load_metadata()
    assert metadata["feature.ssh"].type is SettingType.JSON
    assert metadata["feature.ssh"].value["enabled"] is True
    metadata = gateway.load_metadata(["feature.ssh", "hidden.missing"])
    assert "hidden.missing" not in metadata
    assert gateway.get_metadata("new.setting").key == "new.setting"


def test_shim_reexports_domain_and_adapter_and_formats_plan() -> None:
    assert settings.SettingMeta is domain_settings.SettingMeta
    assert settings.SettingChange is domain_settings.SettingChange
    assert settings.SettingType is domain_settings.SettingType
    assert settings.AssertionViolation is domain_settings.AssertionViolation
    assert settings.ApplyResult is domain_settings.ApplyResult
    assert settings.plan_settings is domain_settings.plan_settings
    assert settings.check_assertions is domain_settings.check_assertions
    assert settings.serialize_value is domain_settings.serialize_value
    assert settings.platform_keys is domain_settings.platform_keys
    assert settings._parse_metadata is sbx_settings._parse_metadata
    assert settings.TRUE_TEXT == "true"
    assert settings.FALSE_TEXT == "false"
    assert settings.CONTROL_CHAR_LIMIT == 0x20
    for name in (
        "SettingMeta",
        "SettingChange",
        "AssertionViolation",
        "ApplyResult",
        "SettingType",
        "load_metadata",
        "get_metadata",
        "plan_settings",
        "check_assertions",
        "serialize_value",
        "platform_keys",
        "format_setting_plan",
        "apply_settings",
        "_parse_metadata",
    ):
        assert name in settings.__all__

    change = SettingChange(
        "set",
        "k",
        1,
        2,
        "override",
        "int",
        ("sbx", "settings", "set", "k", "2"),
        blocked_reason="token sk-abcdefghijklmnopqrstuvwxyz blocked",
    )
    rendered = settings.format_setting_plan([change])
    assert "  ~ k: 1 -> 2 (source: override)" in rendered
    assert "BLOCKED:" in rendered
    assert "<redacted>" in rendered
    assert "sk-abcdefghijklmnopqrstuvwxyz" not in rendered
    assert "sbx settings set k 2" in rendered
    assert settings.format_setting_plan([]) == "No host settings changes."


def test_shim_wrappers_delegate_to_adapter() -> None:
    def handler(argv: list[str], _kwargs: dict[str, Any]):
        if argv == ["sbx", "settings", "ls", "--format", "json"]:
            return result(argv, stdout=json.dumps(settings_payload()))
        if argv[:3] == ["sbx", "settings", "get"]:
            record = next(
                (item for item in settings_payload() if item["key"] == argv[3]),
                None,
            )
            if record is None:
                raise CapabilityError("unknown setting")
            return result(argv, stdout=json.dumps(record))
        raise AssertionError(argv)

    runner = FakeRunner(handler)
    metadata = settings.load_metadata(runner, ["hidden.missing"])
    assert metadata["new.setting"].type is SettingType.INT
    assert settings.get_metadata(runner, "feature.ssh").key == "feature.ssh"
