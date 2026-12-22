from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

from sandboxspec import bootstrap, config
from sandboxspec.domain.errors import ConfigError
from sandboxspec.entrypoints import presentation
from tests.support import compose_profiles, repository, resolve_template


def _write(path: Path, data: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data, encoding="utf-8")
    return path


def _user_root() -> Path:
    root = config.user_config_root()
    root.mkdir(parents=True, exist_ok=True)
    return root


def _write_yaml(path: Path, data: dict[str, Any]) -> Path:
    return _write(path, yaml.safe_dump(data, sort_keys=False))


def test_user_catalog_entries_are_listed_with_origin(repo_root: Path) -> None:
    root = _user_root()
    _write_yaml(
        root / "templates/rust.yaml",
        {
            "schema_version": 1,
            "description": "Rust toolchain",
            "packages": {"apt": ["rustc"]},
            "detect": {"files": ["Cargo.toml"], "priority": 5},
            "recommended_profiles": ["rust"],
        },
    )
    _write_yaml(
        root / "profiles/rust.yaml",
        {
            "schema_version": 1,
            "description": "Rust package hosts",
            "sbx": {"policy": {"allow": {"network": [{"destination": "crates.io:443"}]}}},
        },
    )
    _write_yaml(
        root / "templates/python.yaml",
        {"schema_version": 1, "description": "Custom python", "packages": {"apt": ["python3"]}},
    )
    templates = {entry.name: entry for entry in repository(repo_root).list_named("templates")}
    assert templates["rust"].source == "user"
    assert templates["rust"].replaces is None
    assert templates["python"].source == "user"
    assert templates["python"].replaces == "shipped"
    profiles = {entry.name: entry for entry in repository(repo_root).list_named("profiles")}
    assert profiles["rust"].source == "user"
    assert profiles["base"].source == "shipped"


def test_same_name_user_override_replaces_shipped_entirely(repo_root: Path) -> None:
    root = _user_root()
    _write_yaml(
        root / "profiles/base.yaml",
        {
            "schema_version": 1,
            "description": "Replacement baseline",
            "sbx": {"policy": {"allow": {"network": [{"destination": "user.example.com:443"}]}}},
        },
    )
    composed = compose_profiles(repo_root, ["base"], [], [])
    assert [rule.destination for rule in composed.allows] == ["user.example.com:443"]

    _write_yaml(
        root / "templates/python.yaml",
        {
            "schema_version": 1,
            "description": "Replacement python",
            "packages": {"apt": ["sqlite3"]},
        },
    )
    chain = resolve_template(repo_root, "python")
    assert chain.order == ["python"]
    assert chain.packages == ["sqlite3"]
    assert chain.checks == []
    assert chain.recommended_profiles == []


def test_invalid_user_override_fails_without_fallback(repo_root: Path) -> None:
    root = _user_root()
    _write(root / "templates/python.yaml", "schema_version: 2\n")
    with pytest.raises(ConfigError, match="schema_version must be 1"):
        repository(repo_root).template("python")
    listing = presentation.format_template_list(
        bootstrap.build_scaffold_project_service(repo_root).template_listing_rows(None)
    )
    assert "python" in listing
    assert "[invalid:" in listing
    assert "base" in listing


def test_cross_layer_extends_and_project_local_extension(repo_root: Path, tmp_path: Path) -> None:
    root = _user_root()
    _write_yaml(
        root / "templates/rust.yaml",
        {"schema_version": 1, "extends": ["base"], "packages": {"apt": ["rustc"]}},
    )
    _write_yaml(
        root / "profiles/rust.yaml",
        {
            "schema_version": 1,
            "extends": ["base"],
            "sbx": {"policy": {"allow": {"network": [{"destination": "crates.io:443"}]}}},
        },
    )
    project = tmp_path / "project"
    project.mkdir()
    _write_yaml(
        project / ".sandbox/templates/rust-local.yaml",
        {"schema_version": 1, "extends": ["rust"], "packages": {"apt": ["cargo"]}},
    )
    _write_yaml(
        project / ".sandbox/profiles/rust-local.yaml",
        {
            "schema_version": 1,
            "extends": ["rust"],
            "sbx": {"policy": {"allow": {"network": [{"destination": "static.crates.io:443"}]}}},
        },
    )
    chain = resolve_template(repo_root, "rust-local", project_root=project)
    assert chain.order == ["base", "rust", "rust-local"]
    assert "rustc" in chain.packages
    assert "cargo" in chain.packages
    composed = compose_profiles(repo_root, ["rust-local"], [], [], project_root=project)
    assert {rule.destination for rule in composed.allows} == {
        "crates.io:443",
        "static.crates.io:443",
    }

    _write_yaml(
        project / ".sandbox/templates/rust.yaml",
        {"schema_version": 1},
    )
    with pytest.raises(ConfigError, match="shadows catalog template"):
        resolve_template(repo_root, "rust", project_root=project)


def test_user_catalog_symlink_escape_is_rejected(repo_root: Path, tmp_path: Path) -> None:
    root = _user_root()
    templates = root / "templates"
    templates.mkdir(parents=True, exist_ok=True)
    outside = _write(tmp_path / "outside.yaml", "schema_version: 1\n")
    (templates / "evil.yaml").symlink_to(outside)
    with pytest.raises(ConfigError, match="escapes"):
        repository(repo_root).resolve_named_config("templates", "evil")
    with pytest.raises(ConfigError, match="escapes"):
        repository(repo_root).list_named("templates")


@pytest.mark.parametrize(
    "detect",
    [
        {},
        {"files": []},
        {"files": ["/etc/passwd"]},
        {"files": ["../outside"]},
        {"files": ["**/Cargo.toml"]},
        {"files": ["a//b"]},
        {"files": ["Cargo.toml", "Cargo.toml"]},
        {"files": ["Cargo.toml"], "priority": -1},
        {"files": ["Cargo.toml"], "priority": 1001},
        {"files": ["Cargo.toml"], "priority": "10"},
        {"files": ["Cargo.toml"], "unknown": True},
    ],
)
def test_detect_schema_validation(repo_root: Path, detect: dict[str, Any]) -> None:
    root = _user_root()
    _write_yaml(
        root / "templates/bad.yaml",
        {"schema_version": 1, "detect": detect},
    )
    with pytest.raises(ConfigError):
        repository(repo_root).template("bad")


def test_template_loader_exposes_detection_metadata(repo_root: Path) -> None:
    golang = repository(repo_root).template("golang")
    assert golang.description
    assert golang.detect is not None
    assert golang.detect.files == ("go.mod",)
    assert golang.detect.priority == 20
    python = repository(repo_root).template("python")
    assert python.detect is not None
    assert python.detect.files == ("pyproject.toml", "setup.py", "requirements.txt")
    assert python.detect.priority == 10
    base = repository(repo_root).template("base")
    assert base.detect is None
