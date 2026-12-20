from __future__ import annotations

from pathlib import Path

import pytest

from sandboxspec import config
from sandboxspec.errors import ConfigError, SecurityBlock


def test_duplicate_yaml_key_rejected(tmp_path: Path) -> None:
    path = tmp_path / "duplicate.yaml"
    path.write_text("a: 1\na: 2\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="duplicate YAML key"):
        config.load_yaml(path)


def test_yaml_merge_key_rejected(tmp_path: Path) -> None:
    path = tmp_path / "merge.yaml"
    path.write_text("base: &b {a: 1}\nchild:\n  <<: *b\n  b: 2\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="merge keys"):
        config.load_yaml(path)


def test_duplicate_json_key_rejected(tmp_path: Path) -> None:
    path = tmp_path / "duplicate.json"
    path.write_text('{"a": 1, "a": 2}', encoding="utf-8")
    with pytest.raises(ConfigError, match="duplicate JSON key"):
        config.load_json(path)


def test_config_path_escape_rejected(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    with pytest.raises(ConfigError, match="may not contain"):
        config.resolve_repo_path(root, "../outside.yaml")


def test_platform_loads_actual_repo(repo_root: Path) -> None:
    platform = config.load_platform(repo_root)
    assert platform["sbx"]["settings"]["set"]["feature.ssh"]["enabled"] is True
    assert platform["sbx"]["settings"]["set"]["skills.defaultMode"] == "off"
    assert platform["security"]["assertions"]["sandbox"]["mountless"] is True


def test_project_loads_actual_repo(repo_root: Path) -> None:
    project = config.load_project(repo_root, "demo-api")
    assert project["name"] == "demo-api"
    assert project["environment"]["files"][-1] == "projects/demo-api.sbxenv.yaml"
    assert project["workspace"]["directory"] == "/home/agent/workspace/demo-api"
    assert project["inference"]["mode"] == "local-only"


def test_project_name_regex_and_reserved() -> None:
    with pytest.raises(ConfigError):
        config.validate_project_name("Bad_Name")
    with pytest.raises(ConfigError):
        config.validate_project_name("-leading")
    with pytest.raises(ConfigError):
        config.validate_project_name("default")


def test_native_env_allowed_and_forbidden(tmp_path: Path) -> None:
    allowed = {
        "schemaVersion": "1",
        "name": "demo-api",
        "agent": "opencode",
        "ports": [{"sandbox": 8080, "host": 8080, "hostIP": "127.0.0.1", "protocol": "tcp4"}],
        "sandboxOptions": {"cpus": 2, "memory": "4g", "skills": "off", "fuse": False},
    }
    config_path = tmp_path / "allowed.sbxenv.yaml"
    import yaml

    config_path.write_text(yaml.safe_dump(allowed), encoding="utf-8")
    loaded = config.load_yaml(config_path)
    from sandboxspec import environment

    environment.validate_native_environment(loaded, "allowed.sbxenv.yaml")

    forbidden = dict(allowed)
    forbidden["workspace"] = "."
    with pytest.raises(SecurityBlock, match="workspace mount"):
        environment.validate_native_environment(forbidden, "forbidden.sbxenv.yaml")


@pytest.mark.parametrize(
    "mutation, message",
    [
        ({"lifecycle": {"initialize": []}}, "host lifecycle"),
        ({"mcp": {"servers": []}}, "MCP"),
        ({"bindings": {}}, "bindings"),
        ({"secrets": {"openai": {"value": "secret"}}}, "literal secret"),
        ({"secrets": {"openai": {"command": "cat key"}}}, "command secret"),
        ({"sandboxOptions": {"gpu": True}}, "GPU"),
        ({"sandboxOptions": {"display": True}}, "display"),
        ({"sandboxOptions": {"usb": ["0:1"]}}, "USB"),
        ({"sandboxOptions": {"writableEnvFiles": True}}, "writable"),
        ({"sandboxOptions": {"fuse": True}}, "FUSE"),
        ({"sandboxOptions": {"skills": "readonly"}}, "skills"),
        ({"ports": [{"sandbox": 80, "host": 80, "hostIP": "0.0.0.0"}]}, "loopback"),
    ],
)
def test_native_env_forbidden_fields(mutation: dict, message: str) -> None:
    from sandboxspec import environment

    data = {"schemaVersion": "1", "agent": "opencode", **mutation}
    with pytest.raises(SecurityBlock, match=message):
        environment.validate_native_environment(data, "test.sbxenv.yaml")


def test_rule_validation_rejects_wildcard_allow_and_allows_wildcard_deny() -> None:
    with pytest.raises(ConfigError, match="wildcard"):
        config.validate_rule({"destination": "*.example.com:443"}, "allow", decision="allow")
    deny = config.validate_rule({"destination": "*.example.com:443"}, "deny", decision="deny")
    assert deny["destination"] == "*.example.com:443"


def test_rule_requires_explicit_port_for_allow() -> None:
    with pytest.raises(ConfigError, match="explicit port"):
        config.validate_rule({"destination": "pypi.org"}, "allow", decision="allow")


def test_project_security_mode_defaults_and_validates(repo_root: Path, tmp_path: Path) -> None:
    import shutil

    import yaml

    project = config.load_project(repo_root, "demo-api")
    assert project["security"]["mode"] == "enforced"
    root = tmp_path / "repo"
    shutil.copytree(repo_root / "config", root / "config")
    shutil.copytree(repo_root / "projects", root / "projects")
    path = root / "projects/demo-api.yaml"
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    raw["security"] = {"mode": "warn"}
    path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    assert config.load_project(root, "demo-api")["security"]["mode"] == "warn"
    raw["security"] = {"mode": "strict"}
    path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    with pytest.raises(ConfigError, match="enforced, warn"):
        config.load_project(root, "demo-api")
