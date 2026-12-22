from __future__ import annotations

import pytest

from sandboxspec.domain import environment, variables
from sandboxspec.domain.environment import NativeEnvFile
from sandboxspec.domain.errors import ConfigError


def test_resolve_string_substitutes_strict_placeholders() -> None:
    result = variables.resolve_with_info(
        "http://${OLLAMA_HOST}:11434/v1",
        {"OLLAMA_HOST": "127.0.0.1"},
        "endpoint",
    )
    assert result.resolved == "http://127.0.0.1:11434/v1"
    assert result.names == ("OLLAMA_HOST",)
    assert "template: http://${OLLAMA_HOST}:11434/v1" in result.display()


def test_resolve_rejects_undefined_and_empty_variables() -> None:
    with pytest.raises(ConfigError, match="undefined variable: HOST"):
        variables.resolve_string("http://${HOST}:11434/v1", {}, "endpoint")
    with pytest.raises(ConfigError, match="empty variable: HOST"):
        variables.resolve_string("http://${HOST}:11434/v1", {"HOST": ""}, "endpoint")


def test_validate_template_rejects_malformed_placeholders() -> None:
    with pytest.raises(ConfigError, match="unterminated"):
        variables.validate_template("http://${HOST:11434/v1", "endpoint")
    with pytest.raises(ConfigError, match="invalid variable placeholder"):
        variables.validate_template("http://${bad-name}:11434/v1", "endpoint")


def test_resolve_is_single_pass_and_rejects_nested_placeholder() -> None:
    with pytest.raises(ConfigError, match="nested variable"):
        variables.resolve_string(
            "http://${OUTER}:11434/v1",
            {"OUTER": "${INNER}", "INNER": "127.0.0.1"},
            "endpoint",
        )
    assert variables.resolve_string("http://127.0.0.1:11434/v1", {}, "endpoint") == (
        "http://127.0.0.1:11434/v1"
    )


def test_collect_variables_merges_layers_and_rejects_reserved_names(tmp_path) -> None:
    first = NativeEnvFile(
        "one", tmp_path / "one.yaml", {"env": {"HOST": "192.0.2.1", "OTHER": "x"}}, "0"
    )
    second = NativeEnvFile("two", tmp_path / "two.yaml", {"env": {"HOST": "192.0.2.2"}}, "0")
    assert environment.collect_variables([first, second]) == {"HOST": "192.0.2.2", "OTHER": "x"}

    reserved = NativeEnvFile(
        "bad",
        tmp_path / "bad.yaml",
        {"env": {variables.LOCAL_ENDPOINT_VAR: "http://x:1"}},
        "0",
    )
    with pytest.raises(ConfigError, match="reserved variable name"):
        environment.collect_variables([first, reserved])
