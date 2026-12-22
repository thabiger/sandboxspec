from __future__ import annotations

import json
from pathlib import Path

import pytest

from sandboxspec.adapters.sbx_guest import SbxGuestGateway
from sandboxspec.domain import opencode as opencode_domain
from sandboxspec.domain import variables
from sandboxspec.domain.errors import ConfigError, SecurityBlock
from tests.fake_runner import FakeRunner, result
from tests.support import compose_opencode_config


def test_compose_actual_local_config(repo_root: Path) -> None:
    endpoint = "http://127.0.0.1:11434/v1"
    composed = compose_opencode_config(
        repo_root,
        ["config/opencode/base.json", "config/opencode/local.json"],
        local_endpoint=endpoint,
        inference_mode="local-only",
        variables={variables.LOCAL_ENDPOINT_VAR: endpoint},
    )
    assert composed["model"] == "local/llama"
    assert composed["providers"]["local"]["settings"]["baseURL"] == endpoint


def test_endpoint_mismatch_rejected(repo_root: Path) -> None:
    with pytest.raises(SecurityBlock, match="disagrees"):
        compose_opencode_config(
            repo_root,
            ["config/opencode/base.json", "config/opencode/local.json"],
            local_endpoint="http://other:1234/v1",
            inference_mode="local-only",
            variables={variables.LOCAL_ENDPOINT_VAR: "http://192.0.2.10:1234/v1"},
        )


def test_provider_settings_resolve_project_variables(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    target = root / "config" / "opencode"
    target.mkdir(parents=True)
    (target / "provider.json").write_text(
        json.dumps(
            {
                "model": "external/model",
                "providers": {
                    "external": {
                        "settings": {"baseURL": "http://${OLLAMA_HOST}:11434/v1"},
                        "models": {"model": {"name": "Model"}},
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    composed = compose_opencode_config(
        root,
        ["config/opencode/provider.json"],
        local_endpoint=None,
        inference_mode="hosted",
        variables={"OLLAMA_HOST": "192.0.2.5"},
    )
    assert composed["providers"]["external"]["settings"]["baseURL"] == "http://192.0.2.5:11434/v1"


def test_provider_settings_undefined_variable_rejected(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    target = root / "config" / "opencode"
    target.mkdir(parents=True)
    (target / "provider.json").write_text(
        json.dumps(
            {"providers": {"external": {"settings": {"baseURL": "http://${MISSING}:1/v1"}}}}
        ),
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="undefined variable: MISSING"):
        compose_opencode_config(
            root,
            ["config/opencode/provider.json"],
            local_endpoint=None,
            inference_mode="hosted",
            variables={},
        )


def test_secret_in_json_rejected(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    target = root / "config" / "opencode"
    target.mkdir(parents=True)
    (target / "bad.json").write_text(
        json.dumps(
            {
                "$schema": "https://opencode.ai/config.json",
                "apiKey": "sk-abcdefghijklmnopqrstuvwxyz",
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(SecurityBlock, match="credential"):
        compose_opencode_config(
            root,
            ["config/opencode/bad.json"],
            local_endpoint="http://x:1/v1",
            inference_mode="local-only",
        )


def test_merge_arrays_replace_and_objects_merge() -> None:
    base = {"a": {"b": 1, "c": [1, 2]}, "d": [1]}
    override = {"a": {"c": [3]}, "d": [2]}
    assert opencode_domain.merge_json(base, override) == {"a": {"b": 1, "c": [3]}, "d": [2]}


def test_managed_subset_allows_preserved_native_keys() -> None:
    desired = {
        "model": "local/llama",
        "providers": {"local": {"settings": {"baseURL": "http://x"}}},
    }
    actual = {
        **desired,
        "mcp": {"mcp-gateway": {"type": "remote"}},
    }
    assert opencode_domain.managed_config_matches(desired, actual) == []
    assert opencode_domain.managed_config_matches(desired, {"model": "other"})


def test_deploy_config_normalizes_guest_ownership(tmp_path: Path) -> None:
    composed = tmp_path / "opencode.json"
    composed.write_text('{"$schema": "https://opencode.ai/config.json"}', encoding="utf-8")
    calls: list[list[str]] = []

    def handler(argv: list[str], _kwargs: dict):
        calls.append(argv)
        if "cat" in argv:
            return result(argv, stdout='{"$schema": "https://opencode.ai/config.json"}')
        return result(argv)

    SbxGuestGateway(FakeRunner(handler)).deploy_opencode_config("demo-api", composed)
    chown = next(call for call in calls if "chown" in call)
    assert "-u" in chown
    assert "root" in chown
    assert "agent:agent" in chown


def test_session_list_and_export(tmp_path: Path) -> None:
    def handler(argv: list[str], _kwargs: dict):
        if "session" in argv and "list" in argv:
            return result(argv, stdout=json.dumps([{"id": "s1"}, {"id": "s2"}]))
        if "session" in argv and "export" in argv:
            return result(argv, stdout=json.dumps({"session": argv[-1]}))
        return None

    runner = FakeRunner(handler)
    sessions = SbxGuestGateway(runner).list_sessions("demo-api", "/home/agent/workspace/demo-api")
    assert sessions == ["s1", "s2"]
    exported = SbxGuestGateway(runner).export_sessions(
        "demo-api", "/home/agent/workspace/demo-api", tmp_path
    )
    assert exported == ["s1", "s2"]
    assert (tmp_path / "session-s1.json").exists()
    assert oct((tmp_path / "session-s1.json").stat().st_mode & 0o777) == "0o600"
