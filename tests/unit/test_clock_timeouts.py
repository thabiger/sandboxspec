"""Deterministic UTC clock injection and command timeout policy tests."""

from __future__ import annotations

import ast
import dataclasses
import json
import stat
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from sandboxspec import bootstrap, config
from sandboxspec.adapters import native_runner
from sandboxspec.adapters.native_runner import Runner
from sandboxspec.adapters.state_store import StateStore, utc_now
from sandboxspec.domain.operations import CommandOptions
from sandboxspec.entrypoints.commands import discover as discover_command
from sandboxspec.entrypoints.commands import verify as verify_command
from tests.fake_runner import FakeRunner
from tests.support import new_backup_id

FIXED_MOMENT = datetime(2031, 2, 3, 4, 5, 6, tzinfo=UTC)
FIXED_TIMESTAMP = "2031-02-03T04:05:06Z"
FIXED_COMPACT = "2031-02-03T040506Z"


def fixed_clock() -> datetime:
    return FIXED_MOMENT


def other_clock() -> datetime:
    return datetime(2032, 1, 2, 3, 4, 5, tzinfo=UTC)


def test_utc_now_uses_injected_clock_and_normalizes_to_utc() -> None:
    assert utc_now(clock=fixed_clock) == FIXED_TIMESTAMP
    offset = datetime(2031, 2, 3, 6, 5, 6, tzinfo=timezone(timedelta(hours=2)))
    assert utc_now(clock=lambda: offset) == FIXED_TIMESTAMP


def test_app_settings_clock_and_timeout_are_frozen_and_replaceable() -> None:
    defaults = config.AppSettings.from_environ({})
    assert defaults.clock is config.utc_clock
    assert defaults.command_timeout == 120.0

    tuned = dataclasses.replace(defaults, clock=fixed_clock, command_timeout=7.5)
    assert tuned.clock is fixed_clock
    assert tuned.command_timeout == 7.5
    with pytest.raises(dataclasses.FrozenInstanceError):
        tuned.command_timeout = 9.0  # type: ignore[misc]


def test_state_store_receipts_and_journal_use_settings_clock(tmp_path: Path) -> None:
    settings = dataclasses.replace(config.AppSettings.from_environ({}), clock=fixed_clock)
    store = StateStore(tmp_path / "state", repo_root=tmp_path / "repo", settings=settings)

    receipt_path = store.write_receipt("demo-api", {"status": "provisioned"})
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert receipt["updated_at"] == FIXED_TIMESTAMP

    store.journal("demo.event", {"ok": True})
    journal = store.path("journal", "operations.jsonl").read_text(encoding="utf-8")
    assert json.loads(journal.splitlines()[0]) == {
        "at": FIXED_TIMESTAMP,
        "event": "demo.event",
        "details": {"ok": True},
    }


def test_state_store_explicit_clock_overrides_settings(tmp_path: Path) -> None:
    settings = dataclasses.replace(config.AppSettings.from_environ({}), clock=fixed_clock)
    store = StateStore(
        tmp_path / "state",
        repo_root=tmp_path / "repo",
        settings=settings,
        clock=other_clock,
    )
    assert store.now() == "2032-01-02T03:04:05Z"


def test_active_settings_snapshot_clock_is_used_by_defaults(tmp_path: Path) -> None:
    first = dataclasses.replace(
        config.AppSettings.from_environ({"SANDBOXSPEC_STATE": str(tmp_path / "state")}),
        clock=fixed_clock,
    )
    second = dataclasses.replace(first, clock=other_clock)

    with bootstrap.settings_scope(first):
        assert utc_now(bootstrap.current_settings().clock) == FIXED_TIMESTAMP
        store = StateStore(repo_root=tmp_path / "repo", settings=bootstrap.current_settings())
        assert store.root == (tmp_path / "state").resolve()
        assert store.now() == FIXED_TIMESTAMP
        with bootstrap.settings_scope(second):
            assert utc_now(bootstrap.current_settings().clock) == "2032-01-02T03:04:05Z"
        assert utc_now(bootstrap.current_settings().clock) == FIXED_TIMESTAMP


def test_new_backup_id_uses_injected_clock_and_preserves_format() -> None:
    assert new_backup_id("demo-api", clock=fixed_clock) == "demo-api-20310203t040506z"
    offset = datetime(2031, 2, 3, 6, 5, 6, tzinfo=timezone(timedelta(hours=2)))
    assert new_backup_id("demo-api", clock=lambda: offset) == "demo-api-20310203t040506z"


def test_discover_evidence_names_use_injected_clock(
    isolated_state: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    settings = dataclasses.replace(
        config.AppSettings.from_environ({"SANDBOXSPEC_STATE": str(isolated_state)}),
        clock=fixed_clock,
    )
    app = bootstrap.build_app(settings, runner_factory=FakeRunner)
    with bootstrap.settings_scope(settings), bootstrap.use_app(app):
        assert discover_command.main([]) == 0
    output = capsys.readouterr().out
    expected = isolated_state / "evidence" / f"discover-{FIXED_COMPACT}.json"
    assert f"Read-only discovery evidence written to {expected}" in output
    assert expected.is_file()
    evidence = json.loads(expected.read_text(encoding="utf-8"))
    assert evidence["at"] == FIXED_TIMESTAMP


def test_verify_evidence_names_use_context_store_clock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    settings = dataclasses.replace(config.AppSettings.from_environ({}), clock=fixed_clock)
    store = StateStore(tmp_path / "state", repo_root=tmp_path / "repo", settings=settings)
    context = SimpleNamespace(project=SimpleNamespace(name="demo-api"), state=store)
    report = SimpleNamespace(project="demo-api", checks=[], warnings=[], failed=0)
    fake_service = SimpleNamespace(verify=lambda _context: report)
    monkeypatch.setattr(bootstrap, "build_verify_project_service", lambda _context: fake_service)
    app = bootstrap.build_app(settings, runner_factory=FakeRunner)
    monkeypatch.setattr(app, "project_context", lambda _project=None: context)
    with bootstrap.settings_scope(settings), bootstrap.use_app(app):
        assert verify_command.main([]) == 0
    output = capsys.readouterr().out
    expected = store.path("evidence", f"verify-demo-api-{FIXED_COMPACT}.json")
    assert f"Evidence: {expected}" in output
    evidence = json.loads(expected.read_text(encoding="utf-8"))
    assert evidence["at"] == FIXED_TIMESTAMP


def test_build_runner_passes_settings_command_timeout() -> None:
    defaults = config.AppSettings.from_environ({"PATH": "/usr/bin"})
    assert bootstrap.build_runner(defaults).timeout == 120.0
    assert Runner().timeout == 120.0

    tuned = dataclasses.replace(defaults, command_timeout=7.5)
    assert bootstrap.build_runner(tuned).timeout == 7.5
    with bootstrap.settings_scope(tuned):
        assert bootstrap.build_runner().timeout == 7.5


def test_runner_timeout_policy_and_interactive_no_timeout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tool = tmp_path / "sbx"
    tool.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    tool.chmod(tool.stat().st_mode | stat.S_IXUSR)
    captured: list[dict[str, Any]] = []

    def fake_run(_command: list[str], **kwargs: Any) -> SimpleNamespace:
        captured.append(dict(kwargs))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(native_runner.subprocess, "run", fake_run)
    runner = Runner(path_env=str(tmp_path), env={"PATH": str(tmp_path)}, timeout=7.5)
    runner.run(["sbx", "ls"])
    runner.run(["sbx", "ls"], options=CommandOptions(timeout=60))
    runner.run(["sbx", "ls"], options=CommandOptions(timeout=0))
    assert [call["timeout"] for call in captured] == [7.5, 60, 7.5]

    settings = dataclasses.replace(
        config.AppSettings.from_environ({"PATH": str(tmp_path)}),
        command_timeout=3.25,
    )
    built = bootstrap.build_runner(settings)
    captured.clear()
    built.run(["sbx", "ls"])
    assert captured[0]["timeout"] == 3.25

    captured.clear()
    assert runner.run_interactive(["sbx", "env", "create"]) == 0
    assert "timeout" not in captured[0]
    assert captured[0]["shell"] is False


def _os_environ_files(source_root: Path) -> list[str]:
    offenders: list[str] = []
    for path in sorted(source_root.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        uses_environ = any(
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id == "os"
            and node.attr == "environ"
            for node in ast.walk(tree)
        )
        if uses_environ:
            offenders.append(path.name)
    return offenders


def test_src_has_no_legacy_time_module_calls_or_direct_environment_reads() -> None:
    source_root = Path(__file__).resolve().parents[2] / "src" / "sandboxspec"
    for path in sorted(source_root.rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        assert "time.strftime" not in text
        assert "time.gmtime" not in text
    assert _os_environ_files(source_root) == ["config.py"]
