"""Focused tests for pure CLI presentation and host output formatting."""

from __future__ import annotations

import ast
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from sandboxspec.domain.errors import Cancelled
from sandboxspec.domain.plan import Plan
from sandboxspec.domain.settings import SettingChange
from sandboxspec.entrypoints import cli as cli_entrypoint
from sandboxspec.entrypoints import presentation


def _change(**overrides: Any) -> SettingChange:
    values: dict[str, Any] = {
        "action": "set",
        "key": "k",
        "current": 1,
        "desired": 2,
        "source": "override",
        "native_type": "int",
        "argv": ("sbx", "settings", "set", "k", "2"),
    }
    values.update(overrides)
    return SettingChange(**values)


def test_presentation_format_setting_plan_is_exact_and_redacted() -> None:
    assert presentation.format_setting_plan([]) == "No host settings changes."
    assert presentation.format_setting_plan([]) == "No host settings changes."
    blocked = _change(
        requires_restart=True,
        blocked_reason="blocked by token sk-abcdefghijklmnopqrstuvwxyz",
    )
    rendered = presentation.format_setting_plan([blocked])
    assert rendered == (
        "  ~ k: 1 -> 2 (source: override)\n"
        "      BLOCKED: blocked by token <redacted>\n"
        "      requires daemon restart after apply\n"
        "      sbx settings set k 2"
    )
    unchanged = _change(effective_unchanged=True, requires_restart=True)
    assert presentation.format_setting_plan([unchanged]) == (
        "  = k: already effective (source: override)\n      sbx settings set k 2"
    )


def test_presentation_format_print_plan_exact(capsys: pytest.CaptureFixture[str]) -> None:
    presentation.print_plan("Host baseline plan", "line one  \nline two\n", digest="a" * 64)
    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out == (
        "== Host baseline plan ==\n"
        "line one  \n"
        "line two\n"
        "\n"
        f"plan hash: {'a' * 64}\n"
        f"apply with: --confirm-hash {'a' * 64}\n"
    )
    presentation.print_plan("Title", "body")
    assert capsys.readouterr().out == "== Title ==\nbody\n"


def test_presentation_format_host_plan_check_and_apply_outputs() -> None:
    plan = Plan("Host baseline plan", "body", "b" * 64)
    assert presentation.format_host_plan(plan) == (
        "== Host baseline plan ==\n"
        "body\n"
        "\n"
        f"plan hash: {'b' * 64}\n"
        f"apply with: --confirm-hash {'b' * 64}"
    )
    assert presentation.format_host_check_output([]) == "Host baseline checks passed."
    issues = [SimpleNamespace(code="S03", message="bad"), SimpleNamespace(code="S04", message="no")]
    assert presentation.format_host_check_output(issues) == "[S03] bad\n[S04] no"

    success = SimpleNamespace(
        applied=[object()],
        skipped=[object(), object()],
        restart_required=False,
        post_issues=[],
        evidence_path=Path("/state/evidence/e.json"),
    )
    assert presentation.format_host_apply_output(success) == (
        "\nApplied 1 setting change(s); skipped 2.\n"
        "Evidence: /state/evidence/e.json\n"
        "Host baseline assertions passed."
    )
    with_issues = SimpleNamespace(
        applied=[object(), object()],
        skipped=[],
        restart_required=True,
        post_issues=[SimpleNamespace(code="S04", message="no global deny")],
        evidence_path="/evidence.json",
    )
    assert presentation.format_host_apply_output(with_issues) == (
        "\nApplied 2 setting change(s); skipped 0.\n"
        "Evidence: /evidence.json\n"
        "A daemon restart is required: review the affected projects, then run "
        "`sbx daemon restart`.\n"
        "[S04] no global deny"
    )


def test_presentation_confirmation_paths_and_messages(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    digest = "c" * 64
    assert (
        presentation.require_confirmation(
            digest=digest,
            provided_hash=digest,
            prompt="Apply?",
            typed_value="apply-host-baseline",
        )
        is None
    )
    assert capsys.readouterr().out == ""

    with pytest.raises(Cancelled) as excinfo:
        presentation.require_confirmation(
            digest=digest,
            provided_hash="0" * 64,
            prompt="Apply?",
        )
    assert str(excinfo.value) == "confirmation hash does not match the current reviewed plan"

    monkeypatch.setattr(presentation.sys, "stdin", SimpleNamespace(isatty=lambda: False))
    with pytest.raises(Cancelled) as excinfo:
        presentation.require_confirmation(
            digest=digest,
            provided_hash=None,
            prompt="Apply?",
            typed_value="apply-host-baseline",
        )
    assert str(excinfo.value) == (
        "interactive confirmation is unavailable; rerun with the exact --confirm-hash"
    )

    monkeypatch.setattr(presentation.sys, "stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr("builtins.input", lambda _prompt: "apply-host-baseline")
    presentation.require_confirmation(
        digest=digest,
        provided_hash=None,
        prompt="Apply token sk-abcdefghijklmnopqrstuvwxyz?",
        typed_value="apply-host-baseline",
    )
    assert capsys.readouterr().out == (
        "\nApply token <redacted>?\ntype this exact value to continue: apply-host-baseline\n"
    )

    monkeypatch.setattr("builtins.input", lambda _prompt: "wrong")
    with pytest.raises(Cancelled) as excinfo:
        presentation.require_confirmation(
            digest=digest,
            provided_hash=None,
            prompt="Apply?",
            typed_value="apply-host-baseline",
        )
    assert str(excinfo.value) == "typed confirmation did not match"

    monkeypatch.setattr("builtins.input", lambda _prompt: digest[:12])
    presentation.require_confirmation(digest=digest, provided_hash=None, prompt="Apply?")


def test_presentation_plan_hash_confirmation_mismatch(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(presentation.sys, "stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr("builtins.input", lambda _prompt: "not-the-prefix")
    with pytest.raises(Cancelled) as excinfo:
        presentation.require_confirmation(digest="d" * 64, provided_hash=None, prompt="Apply?")
    assert str(excinfo.value) == "plan hash confirmation did not match"


def test_cli_presentation_wrappers_delegate(capsys: pytest.CaptureFixture[str]) -> None:
    assert not hasattr(cli_entrypoint, "print_plan")
    assert not hasattr(cli_entrypoint, "require_confirmation")
    presentation.print_plan("Title", "body", digest="e" * 64)
    assert (
        capsys.readouterr().out == presentation.format_plan("Title", "body", digest="e" * 64) + "\n"
    )
    presentation.require_confirmation(
        digest="e" * 64,
        provided_hash="e" * 64,
        prompt="Apply?",
    )
    with pytest.raises(Cancelled) as excinfo:
        presentation.require_confirmation(digest="e" * 64, provided_hash="f" * 64, prompt="Apply?")
    assert str(excinfo.value) == "confirmation hash does not match the current reviewed plan"


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            modules.add(node.module)
    return modules


def test_presentation_imports_only_domain_and_stdlib() -> None:
    root = Path(__file__).resolve().parents[2] / "src" / "sandboxspec"
    imports = _imports(root / "entrypoints" / "presentation.py")
    sandbox_imports = {module for module in imports if module.startswith("sandboxspec.")}
    assert sandbox_imports
    assert all(module.startswith("sandboxspec.domain") for module in sandbox_imports)
    forbidden = {
        "sandboxspec.config",
        "sandboxspec.bootstrap",
        "sandboxspec.adapters",
        "sandboxspec.services",
        "yaml",
        "subprocess",
        "socket",
        "http",
        "urllib",
        "tarfile",
        "fcntl",
        "tempfile",
        "shutil",
        "os",
    }
    for module in imports - sandbox_imports:
        assert module not in forbidden
        assert module.split(".", 1)[0] in sys.stdlib_module_names
