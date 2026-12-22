from __future__ import annotations

import json
from typing import Any

import pytest

from sandboxspec.adapters.sbx_settings import SbxSettingsGateway
from sandboxspec.domain import settings
from sandboxspec.domain.errors import CapabilityError, ConfigError, ConflictError, SecurityBlock
from sandboxspec.domain.operations import Confirmation
from sandboxspec.services.host_baseline import apply_settings_with_gateway
from tests.fake_runner import FakeRunner, result, settings_payload


class SettingsState:
    def __init__(self) -> None:
        self.records = {item["key"]: dict(item) for item in settings_payload()}

    def payload(self) -> list[dict[str, Any]]:
        return list(self.records.values())

    def handler(  # noqa: C901, PLR0911, PLR0912  fake settings dispatcher
        self, argv: list[str], _kwargs: dict[str, Any]
    ):
        if argv[:3] == ["sbx", "settings", "ls"]:
            return result(argv, stdout=json.dumps(self.payload()))
        if argv[:3] == ["sbx", "settings", "get"]:
            key = argv[3]
            if key not in self.records:
                return result(argv, 1, stderr="unknown setting")
            return result(argv, stdout=json.dumps(self.records[key]))
        if argv[:3] == ["sbx", "settings", "set"]:
            key, raw = argv[3], argv[4]
            record = self.records[key]
            native_type = record["type"]
            if native_type == "bool":
                value = raw == "true"
            elif native_type == "int":
                value = int(raw)
            elif native_type == "float":
                value = float(raw)
            elif native_type == "json":
                value = json.loads(raw)
            else:
                value = raw
            record["value"] = value
            record["source"] = "override"
            return result(argv)
        if argv[:3] == ["sbx", "settings", "unset"]:
            key = argv[3]
            record = self.records[key]
            record["value"] = record["default"]
            record["source"] = "default"
            return result(argv)
        return None


def test_metadata_parse_and_types() -> None:
    state = SettingsState()
    runner = FakeRunner(state.handler)
    metadata = SbxSettingsGateway(runner).load_metadata()
    assert metadata["feature.ssh"].type == "json"
    assert metadata["feature.ssh"].value["enabled"] is True
    assert metadata["ssh.agentForwardingEnabled"].requires_restart is True


def test_missing_hidden_setting_metadata_is_skipped() -> None:
    state = SettingsState()
    metadata = SbxSettingsGateway(FakeRunner(state.handler)).load_metadata(["hidden.missing"])
    assert "hidden.missing" not in metadata


def test_serialize_native_types() -> None:
    metadata = SbxSettingsGateway(FakeRunner(SettingsState().handler)).load_metadata()
    assert settings.serialize_value(metadata["ssh.autoCreate"], value=False) == "false"
    assert settings.serialize_value(metadata["new.setting"], 4) == "4"
    assert settings.serialize_value(metadata["skills.defaultMode"], "off") == "off"
    assert (
        settings.serialize_value(metadata["kit.allowedSources"], ["docker.io/"]) == '["docker.io/"]'
    )
    with pytest.raises(ConfigError):
        settings.serialize_value(metadata["ssh.autoCreate"], "false")
    with pytest.raises(ConfigError):
        settings.serialize_value(metadata["new.setting"], value=True)


def test_plan_set_and_unset() -> None:
    metadata = SbxSettingsGateway(FakeRunner(SettingsState().handler)).load_metadata()
    changes = settings.plan_settings(
        metadata,
        {"skills.defaultMode": "off", "new.setting": 2},
        ["ssh.autoCreate"],
    )
    by_key = {change.key: change for change in changes}
    assert by_key["skills.defaultMode"].effective_unchanged is True
    assert by_key["new.setting"].action == "set"
    assert by_key["ssh.autoCreate"].action == "unset"
    assert by_key["ssh.autoCreate"].effective_unchanged is True


def test_plan_env_override_blocks() -> None:
    state = SettingsState()
    state.records["new.setting"]["source"] = "envvar"
    state.records["new.setting"]["value"] = 1
    metadata = SbxSettingsGateway(FakeRunner(state.handler)).load_metadata()
    plan = settings.plan_settings(metadata, {"new.setting": 2}, [])
    assert plan[0].blocked_reason
    with pytest.raises(SecurityBlock):
        apply_settings_with_gateway(
            SbxSettingsGateway(FakeRunner(state.handler)), plan, confirmation=Confirmation.CONFIRMED
        )


def test_apply_converges_and_unset() -> None:
    state = SettingsState()
    runner = FakeRunner(state.handler)
    metadata = SbxSettingsGateway(runner).load_metadata()
    plan = settings.plan_settings(metadata, {"new.setting": 5}, ["ssh.agentForwardingEnabled"])
    applied = apply_settings_with_gateway(
        SbxSettingsGateway(runner), plan, confirmation=Confirmation.CONFIRMED
    )
    assert applied.applied
    assert state.records["new.setting"]["value"] == 5
    assert state.records["ssh.agentForwardingEnabled"]["source"] == "default"


def test_stale_plan_is_rejected() -> None:
    state = SettingsState()
    runner = FakeRunner(state.handler)
    metadata = SbxSettingsGateway(runner).load_metadata()
    plan = settings.plan_settings(metadata, {"new.setting": 5}, [])
    state.records["new.setting"]["value"] = 4
    with pytest.raises(ConflictError, match="stale"):
        apply_settings_with_gateway(
            SbxSettingsGateway(runner), plan, confirmation=Confirmation.CONFIRMED
        )


def test_missing_setting_is_capability_error() -> None:
    metadata = SbxSettingsGateway(FakeRunner(SettingsState().handler)).load_metadata()
    with pytest.raises(CapabilityError):
        settings.plan_settings(metadata, {"not.installed": 1}, [])


def test_assertions_report_env_override() -> None:
    metadata = SbxSettingsGateway(FakeRunner(SettingsState().handler)).load_metadata()
    violations = settings.check_assertions(metadata, {"new.setting": 2})
    assert violations
    assert violations[0].key == "new.setting"
    violations = settings.check_assertions(metadata, {"missing.key": True})
    assert violations
    assert violations[0].source == "missing"
