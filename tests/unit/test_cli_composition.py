"""Focused tests for CLI facade hooks and invocation scoping."""

from __future__ import annotations

import importlib
from pathlib import Path
from types import ModuleType

import pytest

from sandboxspec import bootstrap
from sandboxspec.entrypoints import cli


def _compat_cli() -> ModuleType:
    return importlib.import_module("sandboxspec.cli")


def test_invocation_scope_uses_bootstrap_runner_when_compat_cli_is_unpatched(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    compat_cli = _compat_cli()
    sentinel = object()
    received: list[object] = []

    def patched_build_runner(settings: object) -> object:
        received.append(settings)
        return sentinel

    monkeypatch.setattr(bootstrap, "build_runner", patched_build_runner)
    settings = bootstrap.load_settings({})
    assert bootstrap.active_app() is None
    with cli.invocation_scope(settings) as app:
        assert app.runner is sentinel
        assert app.runner is sentinel
        assert compat_cli.build_runner is compat_cli._DEFAULT_BUILD_RUNNER
    assert received == [settings]
    assert bootstrap.active_app() is None


def test_invocation_scope_honors_compat_cli_runner_override(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    compat_cli = _compat_cli()
    sentinel = object()
    calls: list[str] = []

    def legacy_build_runner() -> object:
        calls.append("runner")
        return sentinel

    monkeypatch.setattr(compat_cli, "build_runner", legacy_build_runner)
    settings = bootstrap.load_settings({})
    with cli.invocation_scope(settings) as app:
        assert app.runner is sentinel
        assert app.runner is sentinel
    assert calls == ["runner"]
    assert bootstrap.active_app() is None


def test_invocation_scope_honors_compat_cli_catalog_root_override(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    compat_cli = _compat_cli()
    override = (tmp_path / "legacy-catalog").resolve()
    calls: list[Path] = []

    def legacy_catalog_root() -> Path:
        calls.append(override)
        return override

    monkeypatch.setattr(compat_cli, "catalog_root", legacy_catalog_root)
    settings = bootstrap.load_settings({"SANDBOXSPEC_CATALOG": str(tmp_path / "settings-catalog")})
    with cli.invocation_scope(settings) as app:
        assert app.catalog_root() == override
        assert app.catalog_root() == override
    assert calls == [override, override]
    assert bootstrap.active_app() is None


def test_invocation_scope_keeps_default_catalog_root_when_bootstrap_is_patched(
    repo_root: Path,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    compat_cli = _compat_cli()
    mistaken = tmp_path / "mistaken"
    monkeypatch.setattr(bootstrap, "catalog_root", lambda _settings=None: mistaken)
    settings = bootstrap.load_settings({"SANDBOXSPEC_CATALOG": str(repo_root)})
    assert compat_cli.catalog_root is compat_cli._DEFAULT_CATALOG_ROOT
    with cli.invocation_scope(settings) as app:
        assert app.catalog_root() == Path(repo_root).resolve()
        assert app.catalog_root() != mistaken
    assert bootstrap.active_app() is None
