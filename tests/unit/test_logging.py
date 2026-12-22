"""Focused tests for logging setup, stderr diagnostics and secret redaction."""

from __future__ import annotations

import io
import json
import logging
import stat
import sys
from pathlib import Path
from typing import Any

import pytest

from sandboxspec import bootstrap, config
from sandboxspec.adapters.native_runner import CommandResult, Runner
from sandboxspec.adapters.sbx_guest import SbxGuestGateway
from sandboxspec.adapters.state_store import StateStore
from sandboxspec.domain.errors import AppError, CapabilityError
from sandboxspec.entrypoints import cli
from sandboxspec.entrypoints.cli import main as app_main
from sandboxspec.entrypoints.commands import discover as discover_command
from tests.fake_runner import FakeRunner, inspect_payload, result
from tests.support import plan_backup, repository

_HANDLER_NAME = "sandboxspec-stderr"
_SAMPLE_VALUE = "sk-1234567890abcdefghij"


def _stderr_handlers() -> list[logging.Handler]:
    return [
        handler for handler in logging.getLogger().handlers if handler.get_name() == _HANDLER_NAME
    ]


def _plan_handler(argv: list[str], _kwargs: dict[str, Any]) -> CommandResult:
    if argv[:3] == ["sbx", "env", "plan"]:
        return result(argv, stdout="ENVIRONMENT\n  Name: demo-api\n")
    if argv[:3] == ["sbx", "policy", "ls"]:
        return result(argv, stdout=json.dumps({"rules": []}))
    if argv[:2] == ["sbx", "ls"]:
        return result(argv, stdout="[]")
    return result(argv)


def _inspect_handler(argv: list[str], _kwargs: dict[str, Any]) -> CommandResult:
    if argv[:2] == ["sbx", "inspect"]:
        return result(argv, stdout=json.dumps(inspect_payload("demo-api")))
    return result(argv)


def _discover_handler(argv: list[str], _kwargs: dict[str, Any]) -> CommandResult:
    if argv == ["sbx", "version"]:
        raise CapabilityError(f"probe failed with {_SAMPLE_VALUE}")
    return result(argv)


def test_configure_logging_is_idempotent_and_preserves_handlers() -> None:
    cli.configure_logging()
    handlers = _stderr_handlers()
    assert len(handlers) == 1
    total = len(logging.getLogger().handlers)
    cli.configure_logging()
    assert len(_stderr_handlers()) == 1
    assert len(logging.getLogger().handlers) == total


def test_default_logging_hides_info_and_writes_warning_to_stderr(
    capsys: pytest.CaptureFixture[str],
) -> None:
    cli.configure_logging()
    capsys.readouterr()
    probe = logging.getLogger("sandboxspec.test_probe")
    probe.info("hidden info %s", "value")
    assert capsys.readouterr().err == ""
    probe.warning("visible warning %s", "value")
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "WARNING: visible warning value\n"


def test_configured_handler_writes_to_replaced_stderr(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cli.configure_logging()
    buffer = io.StringIO()
    monkeypatch.setattr(sys, "stderr", buffer)
    logging.getLogger("sandboxspec.test_probe").warning("replaced stderr probe")
    assert "WARNING: replaced stderr probe\n" in buffer.getvalue()


def test_repeated_entrypoint_calls_keep_single_handler_and_stdout(
    capsys: pytest.CaptureFixture[str],
) -> None:
    cli.configure_logging()
    assert len(_stderr_handlers()) == 1
    assert app_main(["--help"]) == 0
    first = capsys.readouterr()
    assert app_main(["--help"]) == 0
    second = capsys.readouterr()
    assert len(_stderr_handlers()) == 1
    assert first.err == second.err == ""
    assert first.out == second.out
    assert first.out.startswith("usage: sandboxspec <command> [options]\n")


def test_representative_command_stdout_and_stderr_are_unchanged(
    capsys: pytest.CaptureFixture[str],
) -> None:
    user_root = config.user_config_root()
    assert app_main(["config", "path"]) == 0
    captured = capsys.readouterr()
    assert captured.out == f"{user_root}\nexists: no\n"
    assert captured.err == ""


def test_project_plan_logs_identifiers_to_stderr_and_keeps_stdout_separate(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cli.configure_logging()
    settings = bootstrap.load_settings()
    app = bootstrap.build_app(settings, runner_factory=lambda: FakeRunner(_plan_handler))
    caplog.set_level(logging.INFO)
    with bootstrap.settings_scope(settings), bootstrap.use_app(app):
        assert app_main(["plan", "--project", "demo-api"]) == 0
    captured = capsys.readouterr()
    assert captured.out.startswith("== Project provisioning plan ==\n")
    assert "loaded project context" not in captured.out
    assert "INFO:" not in captured.out
    records = [record for record in caplog.records if record.name == "sandboxspec.bootstrap"]
    loaded = next(record for record in records if "loaded project context" in record.getMessage())
    assert "demo-api" in loaded.getMessage()
    assert "%s" in str(loaded.msg)
    assert loaded.args
    assert captured.err == ""


def test_handled_failure_log_redacts_secret_and_keeps_stdout(
    repo_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cli.configure_logging()
    project_data = repository(repo_root).project("demo-api")
    state = StateStore(tmp_path / "state")

    def fail_sessions(*_args: object, **_kwargs: object) -> list[str]:
        raise AppError(f"session listing failed with {_SAMPLE_VALUE}")

    monkeypatch.setattr(SbxGuestGateway, "list_sessions", fail_sessions)
    capsys.readouterr()
    plan = plan_backup(FakeRunner(_inspect_handler), state=state, project=project_data)
    assert plan.project == "demo-api"
    records = [
        record for record in caplog.records if record.name == "sandboxspec.services.backup_project"
    ]
    warning = next(record for record in records if record.levelno == logging.WARNING)
    message = warning.getMessage()
    assert "demo-api" in message
    assert _SAMPLE_VALUE not in message
    assert "<redacted>" in message
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("WARNING: ")
    assert _SAMPLE_VALUE not in captured.err
    assert "<redacted>" in captured.err


def test_runner_logs_redacted_argv_without_secret(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cli.configure_logging()
    tool = tmp_path / "fake-tool"
    tool.write_text("#!/bin/sh\nprintf '%s\\n' \"$2\"\n", encoding="utf-8")
    tool.chmod(tool.stat().st_mode | stat.S_IXUSR)
    runner = Runner(path_env=str(tmp_path), env={"PATH": str(tmp_path)})
    caplog.set_level(logging.INFO)
    completed = runner.run(["fake-tool", "--token", _SAMPLE_VALUE])
    messages = [
        record.getMessage()
        for record in caplog.records
        if record.name == "sandboxspec.adapters.native_runner"
    ]
    assert any("native command completed" in message for message in messages)
    assert all(_SAMPLE_VALUE not in message for message in messages)
    assert any("<redacted>" in message for message in messages)
    assert completed.stdout == _SAMPLE_VALUE + "\n"
    captured = capsys.readouterr()
    assert _SAMPLE_VALUE not in captured.out
    assert captured.err == ""


def test_discover_unavailable_probe_keeps_default_stderr_clean_and_log_is_redacted(
    isolated_state: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cli.configure_logging()
    runner = FakeRunner(_discover_handler)
    settings = bootstrap.load_settings()
    app = bootstrap.build_app(settings, runner_factory=lambda: runner)
    capsys.readouterr()
    with bootstrap.settings_scope(settings), bootstrap.use_app(app):
        assert app_main(["discover"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "Read-only discovery evidence written to " in captured.out
    assert _SAMPLE_VALUE not in captured.out
    caplog.clear()
    caplog.set_level(logging.INFO)
    evidence = discover_command.discover(runner)
    assert evidence["commands"]
    messages = [
        record.getMessage()
        for record in caplog.records
        if record.name == "sandboxspec.services.discover_capabilities"
    ]
    assert any("sbx version" in message for message in messages)
    assert all(_SAMPLE_VALUE not in message for message in messages)
    assert any("<redacted>" in message for message in messages)


def test_cli_error_stderr_is_not_duplicated_by_logging(
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    cli.configure_logging()
    assert app_main(["plan", "--project", "missing-project"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == (
        "error: project composition not found: projects/missing-project.yaml or "
        ".sandbox/sandbox.yaml\n"
    )
    assert caplog.records == []
