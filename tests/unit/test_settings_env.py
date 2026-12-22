from __future__ import annotations

import shutil
from pathlib import Path
from types import MappingProxyType

import pytest
import yaml

from sandboxspec import bootstrap, config
from sandboxspec.adapters.native_runner import Runner
from sandboxspec.adapters.state_store import StateStore, default_state_root
from sandboxspec.domain.errors import ConfigError, SecurityBlock
from sandboxspec.entrypoints import tui
from sandboxspec.entrypoints.cli import main as app_main
from tests.support import repository


def test_app_settings_from_environ_normalizes_and_preserves_legacy_trimming() -> None:
    environ = {
        "SANDBOXSPEC_CATALOG": "  /opt/catalog  ",
        "SANDBOXSPEC_CONFIG": " /opt/config ",
        "XDG_CONFIG_HOME": " /opt/xdg-config ",
        "SANDBOXSPEC_STATE": " /opt/state ",
        "XDG_STATE_HOME": " /opt/xdg-state ",
        "PROJECT": " demo-api ",
        "BACKUP": " backup-7 ",
        "TERM": "XTerm-256Color",
        "PATH": "/usr/bin:/bin",
        "EXTRA": "value",
    }
    settings = config.AppSettings.from_environ(environ)

    assert settings.catalog_override == "/opt/catalog"
    assert settings.config_override == "/opt/config"
    assert settings.xdg_config_home == "/opt/xdg-config"
    # Legacy SANDBOXSPEC_STATE used raw truthiness and was not stripped.
    assert settings.state_override == " /opt/state "
    assert settings.xdg_state_home == "/opt/xdg-state"
    assert settings.project == "demo-api"
    assert settings.backup == "backup-7"
    assert settings.term == "xterm-256color"
    assert settings.path_env == "/usr/bin:/bin"
    assert isinstance(settings.base_env, MappingProxyType)
    assert settings.base_env["EXTRA"] == "value"

    environ["EXTRA"] = "changed-after-snapshot"
    assert settings.base_env["EXTRA"] == "value"
    with pytest.raises(TypeError):
        settings.base_env["EXTRA"] = "blocked"  # type: ignore[index]


def test_catalog_root_precedence_defaults_and_validation(repo_root: Path, tmp_path: Path) -> None:
    default = config.AppSettings.from_environ({"SANDBOXSPEC_CATALOG": "  "})
    assert default.catalog_override is None
    assert config.catalog_root(default) == repo_root.resolve()

    copied = tmp_path / "catalog"
    shutil.copytree(repo_root / "config", copied / "config")
    explicit = config.AppSettings.from_environ({"SANDBOXSPEC_CATALOG": f" {copied} "})
    assert explicit.catalog_root() == copied.resolve()

    missing = tmp_path / "missing-catalog"
    broken = config.AppSettings.from_environ({"SANDBOXSPEC_CATALOG": str(missing)})
    with pytest.raises(ConfigError, match=r"missing config/platform\.yaml"):
        broken.catalog_root()


def test_user_config_root_precedence_and_explicit_isolation(
    repo_root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    explicit_override = tmp_path / "explicit-config"
    xdg_home = tmp_path / "xdg-config"
    settings = config.AppSettings.from_environ(
        {
            "SANDBOXSPEC_CONFIG": f" {explicit_override} ",
            "XDG_CONFIG_HOME": f" {xdg_home} ",
        }
    )
    assert settings.user_config_root() == explicit_override.resolve()
    assert config.user_config_root(settings) == explicit_override.resolve()

    xdg_only = config.AppSettings.from_environ(
        {"SANDBOXSPEC_CONFIG": "  ", "XDG_CONFIG_HOME": f" {xdg_home} "}
    )
    assert xdg_only.config_override is None
    assert xdg_only.user_config_root() == xdg_home.expanduser() / "sandboxspec"

    default = config.AppSettings.from_environ({})
    assert default.user_config_root() == Path.home() / ".config" / "sandboxspec"

    ambient = tmp_path / "ambient-config"
    monkeypatch.setenv("SANDBOXSPEC_CONFIG", str(ambient))
    assert config.user_config_root() == ambient.resolve()

    explicit_override.mkdir()
    platform = yaml.safe_load((repo_root / "config/platform.yaml").read_text(encoding="utf-8"))
    platform["backup"]["retention_count"] = 7
    (explicit_override / "platform.yaml").write_text(
        yaml.safe_dump(platform, sort_keys=False), encoding="utf-8"
    )
    assert (
        config.platform_config_path(repo_root, settings=settings)
        == (explicit_override / "platform.yaml").resolve()
    )
    assert repository(repo_root, settings=settings).platform().backup.retention_count == 7
    assert config.user_config_root() == ambient.resolve()


def test_state_root_precedence_and_explicit_state_store(tmp_path: Path) -> None:
    explicit_path = tmp_path / "explicit-state"
    explicit = config.AppSettings.from_environ(
        {
            "SANDBOXSPEC_STATE": str(explicit_path),
            "XDG_STATE_HOME": str(tmp_path / "xdg-state"),
        }
    )
    assert default_state_root(explicit) == explicit_path

    xdg = config.AppSettings.from_environ({"XDG_STATE_HOME": f" {tmp_path / 'xdg-state'} "})
    assert default_state_root(xdg) == tmp_path / "xdg-state" / "sandboxspec"

    default = config.AppSettings.from_environ({})
    assert default_state_root(default) == Path.home() / ".local" / "state" / "sandboxspec"

    store = StateStore(settings=explicit, repo_root=tmp_path / "repo-root")
    assert store.root == explicit_path.resolve()
    assert (store.root / "receipts").is_dir()


def test_bootstrap_runner_uses_environment_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    environ = {"PATH": "/opt/tools", "KEEP": "original"}
    settings = config.AppSettings.from_environ(environ)
    environ["PATH"] = "/changed"
    environ["KEEP"] = "changed"
    monkeypatch.setenv("SBX_CLOUD", "1")

    runner = bootstrap.build_runner(settings)
    assert runner.path_env == "/opt/tools"
    assert runner.base_env == {"PATH": "/opt/tools", "KEEP": "original"}

    with pytest.raises(SecurityBlock, match="cloud selection is forbidden"):
        bootstrap.build_runner(bootstrap.load_settings())

    bare = Runner()
    assert bare.path_env == ""
    assert bare.base_env == {}


def test_settings_scope_reuses_snapshot_and_restores_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = tmp_path / "first-config"
    second = tmp_path / "second-config"
    monkeypatch.delenv("PROJECT", raising=False)
    monkeypatch.setenv("SANDBOXSPEC_CONFIG", str(second))
    settings = config.AppSettings.from_environ({"SANDBOXSPEC_CONFIG": str(first)})

    with bootstrap.settings_scope(settings) as active:
        assert active is settings
        assert config.current_settings() is settings
        monkeypatch.setenv("SANDBOXSPEC_CONFIG", str(second))
        assert config.user_config_root() == first.resolve()
        with bootstrap.settings_scope() as nested:
            assert nested is settings
            assert bootstrap.project_from_environment(settings=settings) is None

    assert config.user_config_root() == second.resolve()


def test_cli_project_and_backup_helpers_use_explicit_settings() -> None:
    settings = config.AppSettings.from_environ({"PROJECT": " demo-api ", "BACKUP": " backup-7 "})
    assert bootstrap.project_from_environment(settings) == "demo-api"
    assert bootstrap.backup_from_environment(settings) == "backup-7"

    empty = config.AppSettings.from_environ({"PROJECT": "  ", "BACKUP": ""})
    assert bootstrap.project_from_environment(empty) is None
    assert bootstrap.backup_from_environment(empty) is None


def test_raw_mode_supported_uses_settings_term(monkeypatch: pytest.MonkeyPatch) -> None:
    class Stream:
        def __init__(self, *, tty: bool) -> None:
            self._tty = tty

        def isatty(self) -> bool:
            return self._tty

    monkeypatch.setattr(tui.sys, "stdin", Stream(tty=True))
    monkeypatch.setattr(tui.sys, "stdout", Stream(tty=True))
    assert tui.raw_mode_supported(config.AppSettings.from_environ({"TERM": "Xterm-256Color"}))
    assert not tui.raw_mode_supported(config.AppSettings.from_environ({"TERM": "DUMB"}))
    assert tui.raw_mode_supported(config.AppSettings.from_environ({}))


def test_app_main_snapshots_environment_per_invocation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    first = tmp_path / "first-config"
    second = tmp_path / "second-config"
    monkeypatch.setenv("SANDBOXSPEC_CONFIG", f" {first} ")
    assert app_main(["config", "path"]) == 0
    assert capsys.readouterr().out == f"{first.resolve()}\nexists: no\n"

    monkeypatch.setenv("SANDBOXSPEC_CONFIG", str(second))
    assert app_main(["config", "path"]) == 0
    assert capsys.readouterr().out == f"{second.resolve()}\nexists: no\n"
