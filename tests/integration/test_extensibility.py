from __future__ import annotations

import dataclasses
import json
import shutil
from pathlib import Path
from typing import Any

import pytest
import yaml

from sandboxspec.adapters.native_runner import CommandResult
from sandboxspec.adapters.sbx_policy import SbxPolicyGateway
from sandboxspec.adapters.sbx_settings import SbxSettingsGateway
from sandboxspec.domain import network, settings, variables
from sandboxspec.domain.errors import ConfigError, RuntimeFailure, SecurityBlock
from tests.fake_runner import FakeRunner, result, settings_payload
from tests.support import (
    compose_opencode_config,
    compose_profiles,
    load_composition,
    load_native_env,
    plan_environment,
    repository,
    resolve_template,
    scaffold_project,
)


def _temp_repo(repo_root: Path, tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    shutil.copytree(repo_root / "config", root / "config")
    shutil.copytree(repo_root / "projects", root / "projects")
    return root


def _metadata(records: list[dict[str, Any]]) -> dict[str, settings.SettingMeta]:
    runner = FakeRunner(lambda argv, _kwargs: result(argv, stdout=json.dumps(records)))
    return SbxSettingsGateway(runner).load_metadata()


def _env_file(path: Path, data: dict[str, Any]) -> Path:
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def test_e01_new_supported_setting_requires_no_python_mapping(
    repo_root: Path, tmp_path: Path
) -> None:
    root = _temp_repo(repo_root, tmp_path)
    platform = repository(root).platform()
    metadata = _metadata(settings_payload())
    changes = settings.plan_settings(metadata, {**platform.sbx.settings.set, "new.setting": 7}, [])
    change = next(item for item in changes if item.key == "new.setting")
    assert change.argv == ("sbx", "settings", "set", "new.setting", "7")


def test_e02_typed_values_are_single_literal_argv() -> None:
    metadata = {
        "b": settings.SettingMeta("b", "bool", value=True, default=True, source="default"),
        "i": settings.SettingMeta("i", "int", 1, 1, "default"),
        "f": settings.SettingMeta("f", "float", 1.0, 1.0, "default"),
        "s": settings.SettingMeta("s", "string", "x", "x", "default"),
        "j": settings.SettingMeta("j", "json", [], [], "default"),
    }
    assert settings.serialize_value(metadata["b"], value=False) == "false"
    assert settings.serialize_value(metadata["i"], 42) == "42"
    assert settings.serialize_value(metadata["f"], 1.5) == "1.5"
    assert settings.serialize_value(metadata["s"], "a b") == "a b"
    assert settings.serialize_value(metadata["j"], {"k": [1]}) == '{"k":[1]}'


def test_e03_unset_is_explicit(repo_root: Path, tmp_path: Path) -> None:
    root = _temp_repo(repo_root, tmp_path)
    platform = repository(root).platform()
    remaining_set = {
        key: value
        for key, value in platform.sbx.settings.set.items()
        if key != "ssh.agentForwardingEnabled"
    }
    updated_settings = dataclasses.replace(
        platform.sbx.settings,
        set=remaining_set,
        unset=("ssh.agentForwardingEnabled",),
    )
    updated_sbx = dataclasses.replace(platform.sbx, settings=updated_settings)
    platform = dataclasses.replace(platform, sbx=updated_sbx)
    metadata = _metadata(settings_payload())
    change = settings.plan_settings(
        metadata,
        platform.sbx.settings.set,
        platform.sbx.settings.unset,
    )[-1]
    assert change.action == "unset"
    assert change.argv == ("sbx", "settings", "unset", "ssh.agentForwardingEnabled")


def test_e04_assertion_for_new_setting() -> None:
    metadata = _metadata(settings_payload())
    assert settings.check_assertions(metadata, {"new.setting": 1}) == []
    assert settings.check_assertions(metadata, {"new.setting": 2})


def test_e05_environment_override_wins_and_blocks() -> None:
    records = settings_payload()
    for record in records:
        if record["key"] == "new.setting":
            record["source"] = "envvar"
            record["value"] = 2
    metadata = _metadata(records)
    plan = settings.plan_settings(metadata, {"new.setting": 1}, [])
    assert plan[0].blocked_reason
    assert settings.check_assertions(metadata, {"new.setting": 1})


def test_e06_safe_native_option_passes_through(repo_root: Path, tmp_path: Path) -> None:
    root = _temp_repo(repo_root, tmp_path)
    path = _env_file(
        root / "config/environments/custom.sbxenv.yaml",
        {
            "schemaVersion": "1",
            "name": "demo-api",
            "agent": "opencode",
            "sandboxOptions": {"cpus": 2, "memory": "4g", "pullPolicy": "missing"},
        },
    )
    loaded = load_native_env(root, "config/environments/custom.sbxenv.yaml")
    runner = FakeRunner(lambda argv, _kwargs: result(argv, stdout="plan"))
    argv, _ = plan_environment(runner, [loaded], "demo-api")
    assert str(path) in argv
    assert "pullPolicy" not in " ".join(argv)


def test_e07_resource_and_port_changes_use_native_plan(repo_root: Path, tmp_path: Path) -> None:
    root = _temp_repo(repo_root, tmp_path)
    project = repository(root).project("demo-api")
    files = load_composition(root, project)
    assert len(files) == 3
    runner = FakeRunner(lambda argv, _kwargs: result(argv, stdout="plan"))
    argv, _ = plan_environment(runner, files, "demo-api")
    assert argv[1:4] == ["env", "plan", "--name"]
    assert "--force" not in argv
    assert str(files[0].path) in argv
    assert str(files[-1].path) in argv


def test_e08_native_opencode_property_preserved(repo_root: Path, tmp_path: Path) -> None:
    root = _temp_repo(repo_root, tmp_path)
    extra = {
        "$schema": "https://opencode.ai/config.json",
        "customVendorProperty": {"enabled": True},
        "providers": {"local": {"settings": {"baseURL": "http://192.0.2.10:1234/v1"}}},
        "model": "local/llama",
    }
    (root / "config/opencode/extra.json").write_text(json.dumps(extra), encoding="utf-8")
    composed = compose_opencode_config(
        root,
        ["config/opencode/extra.json"],
        local_endpoint="http://192.0.2.10:1234/v1",
        inference_mode="local-only",
    )
    assert composed["customVendorProperty"] == {"enabled": True}


def test_e09_add_template_package_and_check(repo_root: Path, tmp_path: Path) -> None:
    root = _temp_repo(repo_root, tmp_path)
    template = root / "config/templates/python.yaml"
    data = yaml.safe_load(template.read_text(encoding="utf-8"))
    data["packages"]["apt"].append("sqlite3")
    data["checks"].append({"argv": ["sqlite3", "--version"]})
    template.write_text(yaml.safe_dump(data), encoding="utf-8")
    chain = resolve_template(root, "python")
    assert "sqlite3" in chain.packages
    assert any(check.argv[0] == "sqlite3" for check in chain.checks)


def test_e10_new_template_extends_and_cycle(repo_root: Path, tmp_path: Path) -> None:
    root = _temp_repo(repo_root, tmp_path)
    (root / "config/templates/extra.yaml").write_text(
        "schema_version: 1\nextends: [python]\npackages:\n  apt: [sqlite3]\n",
        encoding="utf-8",
    )
    chain = resolve_template(root, "extra")
    assert chain.order == ["base", "python", "extra"]
    assert "sqlite3" in chain.packages
    (root / "config/templates/loop-a.yaml").write_text(
        "schema_version: 1\nextends: [loop-b]\n", encoding="utf-8"
    )
    (root / "config/templates/loop-b.yaml").write_text(
        "schema_version: 1\nextends: [loop-a]\n", encoding="utf-8"
    )
    with pytest.raises(ConfigError, match="cycle"):
        resolve_template(root, "loop-a")


def test_e11_new_exact_profile_destination(repo_root: Path, tmp_path: Path) -> None:
    root = _temp_repo(repo_root, tmp_path)
    (root / "config/profiles/extra.yaml").write_text(
        "schema_version: 1\n"
        "sbx:\n"
        "  policy:\n"
        "    allow:\n"
        "      network:\n"
        "        - destination: extra.example.com:443\n",
        encoding="utf-8",
    )
    composed = compose_profiles(root, ["extra"], [], [])
    assert [rule.destination for rule in composed.allows] == ["extra.example.com:443"]


def test_e12_new_project_reuses_layers(repo_root: Path, tmp_path: Path) -> None:
    root = _temp_repo(repo_root, tmp_path)
    project = repository(root).project("demo-api").to_dict()
    project["name"] = "new-project"
    project["workspace"]["directory"] = "/home/agent/workspace/new-project"
    (root / "projects/new-project.yaml").write_text(yaml.safe_dump(project), encoding="utf-8")
    loaded = repository(root).project("new-project")
    assert loaded.name == "new-project"
    assert list(loaded.environment.files) == project["environment"]["files"]


def test_e13_vault_reference_layer_no_fetch(repo_root: Path, tmp_path: Path) -> None:
    root = _temp_repo(repo_root, tmp_path)
    reference = "config/environments/hosted.sbxenv.yaml"
    _env_file(
        root / reference,
        {
            "schemaVersion": "1",
            "name": "demo-api",
            "agent": "opencode",
            "secrets": {"anthropic": {"ref": "op://vault/item/api-key"}},
        },
    )
    loaded = load_native_env(root, reference)
    assert loaded.data["secrets"]["anthropic"]["ref"].startswith("op://")
    assert "value" not in loaded.data["secrets"]["anthropic"]


def test_e14_forbidden_host_hook_blocked(repo_root: Path, tmp_path: Path) -> None:
    root = _temp_repo(repo_root, tmp_path)
    reference = "config/environments/host-hook.sbxenv.yaml"
    _env_file(
        root / reference,
        {
            "schemaVersion": "1",
            "name": "demo-api",
            "agent": "opencode",
            "lifecycle": {"initialize": [{"command": "touch /tmp/pwned"}]},
        },
    )
    with pytest.raises(SecurityBlock, match="lifecycle"):
        load_native_env(root, reference)


def test_e17_native_kits_pass_through_without_custom_source_restrictions(
    repo_root: Path, tmp_path: Path
) -> None:
    root = _temp_repo(repo_root, tmp_path)
    reference = "projects/demo-api.sbxenv.yaml"
    path = root / reference
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["kits"] = [
        "docker.io/sbx/playwright:1.61.1",
        {"source": "./kits/local-tool", "args": {"version": "1"}},
        "git+https://github.com/example/kits?ref=main",
    ]
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    loaded = load_native_env(root, reference)
    assert loaded.data["kits"] == data["kits"]
    assert loaded.warnings == ()
    runner = FakeRunner(lambda argv, _kwargs: result(argv, stdout="plan"))
    argv, _ = plan_environment(runner, [loaded], "demo-api")
    assert str(path) in argv
    assert "--skip-host-commands" not in argv


def test_e18_warn_mode_accepts_host_exposing_fields(repo_root: Path, tmp_path: Path) -> None:
    root = _temp_repo(repo_root, tmp_path)
    reference = "projects/demo-api.sbxenv.yaml"
    path = root / reference
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["workspace"] = "."
    data["lifecycle"] = {"postCreate": [{"command": "true"}]}
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    project = repository(root).project("demo-api")
    project = dataclasses.replace(
        project, security=dataclasses.replace(project.security, mode="warn")
    )
    files = load_composition(root, project)
    warnings = [finding for env in files for finding in env.warnings]
    assert {finding.field for finding in warnings} == {"workspace", "lifecycle"}
    with pytest.raises(SecurityBlock, match="lifecycle"):
        load_native_env(root, reference, mode="enforced")


def test_e19_host_workspace_contract_accepted_under_enforced(
    repo_root: Path, tmp_path: Path
) -> None:
    root = _temp_repo(repo_root, tmp_path)
    project_dir = tmp_path / "host-workspace"
    project_dir.mkdir()
    scaffold_project(project_dir, catalog_root=root, host_workspace=True)
    project = repository(root).project(None, project_root=project_dir)
    assert project.security.mode == "enforced"
    assert project.workspace.mount == "host"
    assert project.workspace.directory == str(project_dir.resolve())
    files = load_composition(root, project, project_root=project_dir)
    assert [finding for env in files for finding in env.warnings] == []
    assert files[-1].data["workspace"] == ".."


def test_e15_native_failure_is_clear_and_no_fallback(repo_root: Path, tmp_path: Path) -> None:
    root = _temp_repo(repo_root, tmp_path)
    project = repository(root).project("demo-api")
    files = load_composition(root, project)
    runner = FakeRunner(
        lambda argv, _kwargs: CommandResult(tuple(argv), 1, "", "unsupported option", 0.0)
    )
    with pytest.raises(RuntimeFailure, match="unsupported option"):
        plan_environment(runner, files, "demo-api")
    assert all("--cloud" not in call for call in runner.calls)


def test_e16_direct_native_rule_is_drift_not_adopted(repo_root: Path, tmp_path: Path) -> None:
    root = _temp_repo(repo_root, tmp_path)
    project = repository(root).project("demo-api")
    assert project.inference.local is not None
    composed = compose_profiles(
        root,
        project.network.profiles,
        [],
        [],
        variables={
            variables.LOCAL_ENDPOINT_VAR: project.inference.local.endpoint,
            variables.LOCAL_DESTINATION_VAR: "127.0.0.1:11434",
        },
    )
    native = [
        {
            "id": "manual",
            "name": "manual",
            "policy_id": "local-policy",
            "scope": "sandbox:demo-api",
            "applies_to": "sandbox:demo-api",
            "resource_type": "network",
            "decision": "allow",
            "resources": ["manual.example.com:443"],
            "protocols": ["tcp"],
            "origin": "local",
            "layer": "local",
            "status": "active",
            "editable": True,
            "sandbox_id": "demo-api",
            "actions": ["net:connect:tcp"],
        }
    ]
    rules = SbxPolicyGateway(
        FakeRunner(lambda argv, _kwargs: result(argv, stdout=json.dumps({"rules": native})))
    ).list_rules()
    plan = network.plan_policy(
        sandbox="demo-api", desired=composed, native_rules=rules, owned_rule_ids=[]
    )
    assert [rule.id for rule in plan.unmanaged] == ["manual"]
    assert all(operation.native_rule_id != "manual" for operation in plan.operations)
