"""Focused tests for the native runner adapter and legacy compatibility shim."""

from __future__ import annotations

import ast
import stat
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from sandboxspec import runner as runner_facade
from sandboxspec.adapters import native_runner
from sandboxspec.domain import secrets
from sandboxspec.domain.errors import SecurityBlock
from sandboxspec.domain.operations import CommandOptions


def _import_edges(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    edges: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            edges.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            if node.module == "sandboxspec":
                edges.update(f"sandboxspec.{alias.name}" for alias in node.names)
            else:
                edges.add(node.module)
    return edges


def test_shim_reexports_adapter_implementations_and_domain_redaction() -> None:
    assert runner_facade.Runner is native_runner.Runner
    assert runner_facade.CommandResult is native_runner.CommandResult
    assert runner_facade.display_argv is native_runner.display_argv
    assert runner_facade.redact_text is secrets.redact_text
    assert native_runner.display_argv(["sbx", "ls", "--token", "sk-abcdefghijklmnop"]) == (
        "sbx ls --token <redacted>"
    )
    assert native_runner.CommandResult(("sbx", "ls"), 0, "ok", "", 0.0).stdout == "ok"


def test_adapter_module_imports_only_domain_and_stdlib() -> None:
    root = Path(__file__).resolve().parents[2] / "src" / "sandboxspec"
    edges = _import_edges(root / "adapters" / "native_runner.py")
    assert "subprocess" in edges
    assert "sandboxspec.runner" not in edges
    assert "sandboxspec.config" not in edges
    sandbox_edges = {edge for edge in edges if edge.startswith("sandboxspec.")}
    assert sandbox_edges == {
        "sandboxspec.domain.errors",
        "sandboxspec.domain.operations",
        "sandboxspec.domain.secrets",
    }
    for edge in edges - sandbox_edges:
        assert edge.split(".", 1)[0] in sys.stdlib_module_names, edge


def test_src_has_no_legacy_runner_imports_outside_shim() -> None:
    root = Path(__file__).resolve().parents[2] / "src" / "sandboxspec"
    offenders: list[str] = []
    for path in sorted(root.rglob("*.py")):
        if path == root / "runner.py":
            continue
        if "sandboxspec.runner" in _import_edges(path):
            offenders.append(path.relative_to(root).as_posix())
    assert offenders == []
    assert "sandboxspec.runner" not in (root / "adapters" / "native_runner.py").read_text(
        encoding="utf-8"
    )


def test_domain_and_services_do_not_import_runner_process_or_adapters() -> None:
    root = Path(__file__).resolve().parents[2] / "src" / "sandboxspec"
    violations: list[str] = []
    forbidden = {"sandboxspec.runner", "sandboxspec.adapters", "subprocess"}
    for package in ("domain", "services"):
        for path in sorted((root / package).rglob("*.py")):
            violations.extend(
                f"{path.relative_to(root).as_posix()} imports {edge}"
                for edge in sorted(_import_edges(path))
                if edge in forbidden or edge.startswith("sandboxspec.adapters.")
            )
    assert violations == []


def test_adapter_logger_uses_adapter_module_name() -> None:
    assert native_runner.logger.name == "sandboxspec.adapters.native_runner"


def test_adapter_preserves_cloud_environment_and_argv_guards() -> None:
    for name in native_runner.Runner._CLOUD_ENV_NAMES:
        with pytest.raises(SecurityBlock) as excinfo:
            native_runner.Runner(env={name: "1"})
        assert str(excinfo.value) == f"cloud selection is forbidden (environment {name}=...)"

    runner = native_runner.Runner()
    with pytest.raises(SecurityBlock) as excinfo:
        runner.validate_argv(["sbx", "ls", "--cloud"])
    assert str(excinfo.value) == "cloud execution is forbidden (--cloud)"
    with pytest.raises(SecurityBlock) as excinfo:
        runner.validate_argv(["sbx", "--cloud-region", "us", "ls"])
    assert str(excinfo.value) == "cloud execution is forbidden"


def test_adapter_preserves_timeout_defaults_and_interactive_no_timeout(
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
    assert native_runner.Runner().timeout == 120.0
    runner = native_runner.Runner(path_env=str(tmp_path), env={"PATH": str(tmp_path)}, timeout=7.5)
    runner.run(["sbx", "ls"])
    runner.run(["sbx", "ls"], options=CommandOptions(timeout=60))
    runner.run(["sbx", "ls"], options=CommandOptions(timeout=0))
    assert [call["timeout"] for call in captured] == [7.5, 60, 7.5]

    captured.clear()
    assert runner.run_interactive(["sbx", "env", "create"]) == 0
    assert "timeout" not in captured[0]
    assert captured[0]["shell"] is False
