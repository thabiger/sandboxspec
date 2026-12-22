from __future__ import annotations

import stat
from pathlib import Path

import pytest

from sandboxspec import bootstrap
from sandboxspec.adapters.native_runner import Runner, display_argv, redact_text
from sandboxspec.domain.errors import CapabilityError, RuntimeFailure, SecurityBlock
from sandboxspec.domain.operations import CommandFailureMode, CommandOptions


def _fake_tool(directory: Path, name: str, body: str) -> Path:
    path = directory / name
    path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def test_argv_is_literal_and_shell_is_not_used(tmp_path: Path) -> None:
    _fake_tool(tmp_path, "sbx", 'printf "<%s>\\n" "$@"\n')
    runner = Runner(path_env=str(tmp_path), env={"PATH": str(tmp_path)})
    result = runner.run(["sbx", "literal; rm -rf /", "$(id)", "two words"])
    assert result.returncode == 0
    assert "<literal; rm -rf />" in result.stdout
    assert "<$(id)>" in result.stdout
    assert "<two words>" in result.stdout


def test_cloud_argv_rejected(tmp_path: Path) -> None:
    _fake_tool(tmp_path, "sbx", "exit 0\n")
    runner = Runner(path_env=str(tmp_path), env={"PATH": str(tmp_path)})
    with pytest.raises(SecurityBlock):
        runner.run(["sbx", "--cloud", "ls"])


def test_cloud_environment_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SBX_CLOUD", "1")
    settings = bootstrap.load_settings()
    with pytest.raises(SecurityBlock):
        bootstrap.build_runner(settings)


def test_missing_executable_is_a_capability_error(tmp_path: Path) -> None:
    runner = Runner(path_env=str(tmp_path), env={"PATH": str(tmp_path)})
    with pytest.raises(CapabilityError):
        runner.run(["does-not-exist"])


def test_nonzero_failure_is_runtime_failure(tmp_path: Path) -> None:
    _fake_tool(tmp_path, "sbx", "echo bad >&2; exit 7\n")
    runner = Runner(path_env=str(tmp_path), env={"PATH": str(tmp_path)})
    with pytest.raises(RuntimeFailure, match="command failed"):
        runner.run(["sbx", "anything"])
    result = runner.run(
        ["sbx", "anything"],
        options=CommandOptions(failure_mode=CommandFailureMode.RETURN),
    )
    assert result.returncode == 7


def test_redaction() -> None:
    text = "token sk-abcdefghijklmnopqrstuvwxyz and sbx-cs-abcdefghijk and Bearer abcdef"
    redacted = redact_text(text)
    assert "sk-abcdefghijklmnopqrstuvwxyz" not in redacted
    assert "sbx-cs-abcdefghijk" not in redacted
    assert "<redacted>" in redacted


def test_display_argv_quotes_and_redacts() -> None:
    rendered = display_argv(["sbx", "set", "token", "sk-abcdefghijklmnopqrstuvwxyz"])
    assert "sk-abcdefghijklmnopqrstuvwxyz" not in rendered
    assert "<redacted>" in rendered
