from __future__ import annotations

import shutil
from pathlib import Path

import pytest
import yaml

from sandboxspec import config, opencode, policy, scaffold, state, variables
from sandboxspec.commands import config as config_command
from sandboxspec.errors import ConfigError, ConflictError


def test_packaged_catalog_root_and_override(repo_root: Path, tmp_path: Path, monkeypatch) -> None:
    root = config.catalog_root()
    assert root == repo_root.resolve()
    assert (root / "config/platform.yaml").is_file()
    assert (root / "config/profiles/local-only.yaml").is_file()
    assert (root / "config/opencode/local.json").is_file()
    assert (root / "projects/demo-api.yaml").is_file()

    copied = tmp_path / "catalog"
    shutil.copytree(repo_root / "config", copied / "config")
    monkeypatch.setenv("SANDBOXSPEC_CATALOG", str(copied))
    assert config.catalog_root() == copied.resolve()

    missing = tmp_path / "missing-catalog"
    monkeypatch.setenv("SANDBOXSPEC_CATALOG", str(missing))
    with pytest.raises(ConfigError, match=r"missing config/platform.yaml"):
        config.catalog_root()


def test_user_config_overrides_platform_and_catalog_files(repo_root: Path, tmp_path: Path) -> None:
    user_root = config.user_config_root()
    user_root.mkdir(parents=True)
    platform = yaml.safe_load((repo_root / "config/platform.yaml").read_text(encoding="utf-8"))
    platform["backup"]["retention_count"] = 9
    (user_root / "platform.yaml").write_text(
        yaml.safe_dump(platform, sort_keys=False), encoding="utf-8"
    )

    assert config.platform_config_path(repo_root) == (user_root / "platform.yaml").resolve()
    assert config.load_platform(repo_root).backup.retention_count == 9

    (user_root / "environments").mkdir()
    override_env = user_root / "environments/base.sbxenv.yaml"
    shutil.copyfile(repo_root / "config/environments/base.sbxenv.yaml", override_env)
    resolved = config.resolve_config_reference(
        repo_root,
        "catalog:environments/base.sbxenv.yaml",
        project_root=tmp_path / "project",
        allowed_suffixes=(".yaml",),
    )
    assert resolved == override_env.resolve()

    (user_root / "profiles").mkdir()
    (user_root / "profiles/base.yaml").write_text(
        "schema_version: 1\n"
        "sbx:\n"
        "  policy:\n"
        "    allow:\n"
        "      network:\n"
        "        - destination: user.example.com:443\n",
        encoding="utf-8",
    )
    composed = policy.compose_profiles(repo_root, ["base"], [], [])
    assert [rule.destination for rule in composed.allows] == ["user.example.com:443"]


def test_config_init_seeds_platform_only(repo_root: Path, tmp_path: Path) -> None:
    assert config_command.main(["init"]) == 0
    user_root = config.user_config_root()
    assert (user_root / "platform.yaml").is_file()
    assert not (user_root / "opencode/local.json").exists()
    assert not (user_root / "profiles/local-llm.yaml").exists()

    platform = config.load_platform(repo_root)
    assert not hasattr(platform, "inference")
    raw = yaml.safe_load((user_root / "platform.yaml").read_text(encoding="utf-8"))
    assert "inference" not in raw

    project_dir = tmp_path / "demo"
    project_dir.mkdir()
    created = scaffold.scaffold_project(project_dir, catalog_root=repo_root)
    loaded = config.load_project(repo_root, None, project_root=project_dir)
    composed = opencode.compose_config(
        repo_root,
        loaded["opencode"]["files"],
        local_endpoint=loaded["inference"]["local"]["endpoint"],
        inference_mode="local-only",
        project_root=project_dir,
        variables={variables.LOCAL_ENDPOINT_VAR: loaded["inference"]["local"]["endpoint"]},
    )
    assert composed["providers"]["local"]["settings"]["baseURL"] == scaffold.DEFAULT_LOCAL_ENDPOINT
    assert created.manifest.name == "sandbox.yaml"

    with pytest.raises(ConflictError, match="already exists"):
        config_command.main(["init"])
    assert config_command.main(["init", "--force"]) == 0


def test_platform_legacy_inference_block_rejected(repo_root: Path, tmp_path: Path) -> None:
    user_root = config.user_config_root()
    user_root.mkdir(parents=True)
    platform = yaml.safe_load((repo_root / "config/platform.yaml").read_text(encoding="utf-8"))
    platform["inference"] = {"local": {"endpoint": "http://192.0.2.20:1234/v1"}}
    (user_root / "platform.yaml").write_text(
        yaml.safe_dump(platform, sort_keys=False), encoding="utf-8"
    )
    with pytest.raises(ConfigError, match=r"platform.inference was removed"):
        config.load_platform(repo_root)


def test_default_state_root_uses_xdg_and_override(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("SANDBOXSPEC_STATE", raising=False)
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg-state"))
    assert state.default_state_root() == tmp_path / "xdg-state/sandboxspec"
    monkeypatch.setenv("SANDBOXSPEC_STATE", str(tmp_path / "explicit"))
    assert state.default_state_root() == tmp_path / "explicit"
