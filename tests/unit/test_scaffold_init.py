from __future__ import annotations

import sys
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest
import yaml

from sandboxspec import bootstrap, config
from sandboxspec.domain.errors import Cancelled, ConfigError
from sandboxspec.domain.scaffold import (
    DEFAULT_LLM_ENDPOINT_TEMPLATE,
    DEFAULT_LOCAL_ENDPOINT,
)
from sandboxspec.entrypoints import tui as entrypoint_tui
from sandboxspec.entrypoints.cli import ExitCode
from sandboxspec.entrypoints.cli import main as app_main
from sandboxspec.entrypoints.commands import init as init_command
from tests.support import load_composition, repository, resolve_template, scaffold_project


def _patch_interactive(monkeypatch: pytest.MonkeyPatch, *, available: bool = True) -> None:
    monkeypatch.delitem(sys.modules, "sandboxspec.scaffold", raising=False)
    monkeypatch.setattr(init_command, "_interactive_available", lambda: available)


def _write_yaml(path: Path, data: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


def _user_root() -> Path:
    root = config.user_config_root()
    root.mkdir(parents=True, exist_ok=True)
    return root


def _project(
    tmp_path: Path, marker: str | None = "pyproject.toml", name: str = "demo-project"
) -> Path:
    directory = tmp_path / name
    directory.mkdir(parents=True)
    if marker is not None:
        (directory / marker).write_text("marker\n", encoding="utf-8")
    return directory


def _write_profile(path: Path, destination: str, *, description: str = "") -> Path:
    return _write_yaml(
        path,
        {
            "schema_version": 1,
            "description": description,
            "sbx": {"policy": {"allow": {"network": [{"destination": destination}]}}},
        },
    )


def test_custom_user_template_detected_and_env_layer_included(
    repo_root: Path, tmp_path: Path
) -> None:
    user_root = _user_root()
    _write_yaml(
        user_root / "templates/rust.yaml",
        {
            "schema_version": 1,
            "description": "Rust toolchain",
            "packages": {"apt": ["rustc", "cargo"]},
            "detect": {"files": ["Cargo.toml"], "priority": 0},
            "recommended_profiles": ["rust"],
        },
    )
    _write_profile(
        user_root / "profiles/rust.yaml", "crates.io:443", description="Rust package hosts"
    )
    _write_yaml(
        user_root / "environments/rust.sbxenv.yaml",
        {"schemaVersion": "1", "agent": "opencode", "sandboxOptions": {"cpus": 4}},
    )
    project = _project(tmp_path, marker="Cargo.toml")
    created = scaffold_project(project, catalog_root=repo_root)
    assert created.template == "rust"
    assert created.profiles == ("rust", "local-llm", "local-only")
    loaded = repository(repo_root).project(None, project_root=project)
    assert loaded.environment.files == (
        "catalog:environments/base.sbxenv.yaml",
        "catalog:environments/rust.sbxenv.yaml",
        "demo-project.sbxenv.yaml",
    )
    files = load_composition(repo_root, loaded, project_root=project)
    assert files[1].path == (user_root / "environments/rust.sbxenv.yaml").resolve()
    assert resolve_template(repo_root, "rust", project_root=project).order == ["rust"]


def test_detection_glob_priority_tie_fallback_and_non_inheritance(
    repo_root: Path, tmp_path: Path
) -> None:
    user_root = _user_root()
    project = _project(tmp_path, marker=None, name="glob-project")
    (project / "App.csproj").write_text("<Project />\n", encoding="utf-8")
    _write_yaml(
        user_root / "templates/csharp.yaml",
        {
            "schema_version": 1,
            "detect": {"files": ["*.csproj"], "priority": 0},
        },
    )
    assert bootstrap.build_scaffold_project_service(repo_root).detect_template(project) == "csharp"

    marker_project = tmp_path / "priority"
    marker_project.mkdir()
    (marker_project / "pyproject.toml").write_text("marker\n", encoding="utf-8")
    (marker_project / "Cargo.toml").write_text("marker\n", encoding="utf-8")
    rust_template = user_root / "templates/rust-low.yaml"
    _write_yaml(
        rust_template,
        {"schema_version": 1, "detect": {"files": ["Cargo.toml"], "priority": 5}},
    )
    assert (
        bootstrap.build_scaffold_project_service(repo_root).detect_template(marker_project)
        == "python"
    )
    _write_yaml(
        rust_template,
        {"schema_version": 1, "detect": {"files": ["Cargo.toml"], "priority": 50}},
    )
    assert (
        bootstrap.build_scaffold_project_service(repo_root).detect_template(marker_project)
        == "rust-low"
    )

    tie_project = _project(tmp_path, marker="tie.marker", name="tie-project")
    for name in ("aa-tie", "bb-tie"):
        _write_yaml(
            user_root / f"templates/{name}.yaml",
            {"schema_version": 1, "detect": {"files": ["tie.marker"], "priority": 1}},
        )
    with pytest.raises(ConfigError, match="multiple templates match this project"):
        bootstrap.build_scaffold_project_service(repo_root).detect_template(tie_project)

    _write_yaml(
        user_root / "templates/child.yaml",
        {"schema_version": 1, "extends": ["python"]},
    )
    matches = bootstrap.build_scaffold_project_service(repo_root).match_templates(marker_project)
    assert "python" in [item.name for item in matches]
    assert "child" not in [item.name for item in matches]

    empty_project = _project(tmp_path, marker=None, name="empty-project")
    assert (
        bootstrap.build_scaffold_project_service(repo_root).detect_template(empty_project) == "base"
    )
    missing_catalog = tmp_path / "missing-catalog"
    missing_catalog.mkdir()
    with pytest.raises(ConfigError, match="no usable starter template"):
        bootstrap.build_scaffold_project_service(missing_catalog).detect_template(empty_project)


def test_cli_profile_flags_and_default_profiles(
    repo_root: Path, tmp_path: Path, monkeypatch, capsys
) -> None:
    project_dir = _project(tmp_path, name="flag-project")
    monkeypatch.chdir(project_dir)
    assert (
        app_main(["init", "--profile", "git", "--profile", "git", "--without-profile", "vscode"])
        == 0
    )
    loaded = repository(repo_root).project(None, project_root=project_dir)
    assert loaded.network.profiles == (
        "base",
        "os-packages",
        "opencode",
        "python",
        "git",
        "local-llm",
        "local-only",
    )
    assert loaded.inference.to_dict() == {
        "mode": "local-only",
        "allow_hosted_data_transfer": False,
        "local": {"endpoint": DEFAULT_LLM_ENDPOINT_TEMPLATE, "model_id": None},
    }
    env_layer = yaml.safe_load(
        (project_dir / ".sandbox/flag-project.sbxenv.yaml").read_text(encoding="utf-8")
    )
    assert env_layer["env"] == {"LLM_ENDPOINT": DEFAULT_LOCAL_ENDPOINT}
    capsys.readouterr()

    other = _project(tmp_path, name="default-profile-project")
    with pytest.raises(ConfigError, match="requires the 'local-only' profile"):
        init_command.main(["--dir", str(other), "--without-profile", "local-only"])
    with pytest.raises(ConfigError, match="not recommended"):
        init_command.main(["--dir", str(other), "--without-profile", "git"])
    with pytest.raises(ConfigError, match="not found"):
        init_command.main(["--dir", str(other), "--profile", "does-not-exist"])
    assert not (other / ".sandbox").exists()

    without_local_llm = _project(tmp_path, name="without-local-llm")
    assert scaffold_project(
        without_local_llm,
        catalog_root=repo_root,
        excluded_profiles=("local-llm",),
    ).profiles == ("base", "os-packages", "opencode", "vscode", "python", "local-only")

    hosted = _project(tmp_path, name="hosted-project")
    created = scaffold_project(hosted, catalog_root=repo_root, inference_mode="hosted")
    assert "local-only" not in created.profiles
    assert "local-llm" not in created.profiles
    loaded_hosted = repository(repo_root).project(None, project_root=hosted)
    assert loaded_hosted.inference.to_dict() == {
        "mode": "hosted",
        "allow_hosted_data_transfer": True,
        "local": None,
    }
    assert loaded_hosted.opencode.files == ("catalog:opencode/base.json",)
    hosted_env = yaml.safe_load(
        (hosted / ".sandbox/hosted-project.sbxenv.yaml").read_text(encoding="utf-8")
    )
    assert "env" not in hosted_env


def test_init_endpoint_variable_seeding_and_unseeded_reference(
    repo_root: Path, tmp_path: Path
) -> None:
    templated = _project(tmp_path, name="templated-endpoint")
    templated_created = scaffold_project(
        templated,
        catalog_root=repo_root,
        local_endpoint="${LLM_ENDPOINT}",
    )
    assert templated_created.unseeded_variables == ()
    templated_project = repository(repo_root).project(None, project_root=templated)
    assert templated_project.inference.local is not None
    assert templated_project.inference.local.endpoint == "${LLM_ENDPOINT}"
    templated_env = yaml.safe_load(
        (templated / ".sandbox/templated-endpoint.sbxenv.yaml").read_text(encoding="utf-8")
    )
    assert templated_env["env"] == {"LLM_ENDPOINT": DEFAULT_LOCAL_ENDPOINT}

    custom = _project(tmp_path, name="custom-endpoint")
    custom_created = scaffold_project(
        custom,
        catalog_root=repo_root,
        local_endpoint="${CUSTOM_ENDPOINT}",
    )
    assert custom_created.unseeded_variables == ("CUSTOM_ENDPOINT",)
    custom_project = repository(repo_root).project(None, project_root=custom)
    assert custom_project.inference.local is not None
    assert custom_project.inference.local.endpoint == "${CUSTOM_ENDPOINT}"
    custom_env = yaml.safe_load(
        (custom / ".sandbox/custom-endpoint.sbxenv.yaml").read_text(encoding="utf-8")
    )
    assert "env" not in custom_env


def test_init_custom_endpoint_variable_prints_define_hint(
    repo_root: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _project(tmp_path, name="custom-var-cli")
    assert init_command.main(["--dir", str(project), "--llm-endpoint", "${CUSTOM_ENDPOINT}"]) == 0
    output = capsys.readouterr().out
    assert "  inference: local-only (${CUSTOM_ENDPOINT})" in output
    assert "Before running plan, define these variables in " in output
    assert f"{project.resolve() / '.sandbox/custom-var-cli.sbxenv.yaml'}: CUSTOM_ENDPOINT" in output


def test_list_commands_include_user_entries_and_create_nothing(
    repo_root: Path,
    tmp_path: Path,
    monkeypatch,
    capsys,
) -> None:
    user_root = _user_root()
    _write_yaml(
        user_root / "templates/rust.yaml",
        {
            "schema_version": 1,
            "description": "Rust toolchain",
            "detect": {"files": ["Cargo.toml"], "priority": 7},
        },
    )
    _write_profile(
        user_root / "profiles/rust.yaml", "crates.io:443", description="Rust package hosts"
    )
    project = _project(tmp_path, marker=None, name="list-project")
    monkeypatch.chdir(project)

    assert app_main(["init", "--list-templates"]) == 0
    templates_out = capsys.readouterr().out
    assert "Templates:" in templates_out
    assert "rust" in templates_out
    assert "[user]" in templates_out
    assert "Cargo.toml" in templates_out
    assert "priority 7" in templates_out
    assert not (project / ".sandbox").exists()

    assert app_main(["init", "--list-profiles"]) == 0
    profiles_out = capsys.readouterr().out
    assert "Profiles:" in profiles_out
    assert "rust" in profiles_out
    assert "[user]" in profiles_out
    assert "Rust package hosts" in profiles_out
    assert "(default for local inference)" in profiles_out
    assert not (project / ".sandbox").exists()


def test_project_local_template_is_selectable_by_init(repo_root: Path, tmp_path: Path) -> None:
    project = _project(tmp_path, marker="custom.marker", name="local-template")
    _write_yaml(
        project / ".sandbox/templates/custom.yaml",
        {
            "schema_version": 1,
            "extends": ["base"],
            "packages": {"apt": ["sqlite3"]},
            "detect": {"files": ["custom.marker"], "priority": 0},
        },
    )
    created = scaffold_project(project, catalog_root=repo_root)
    assert created.template == "custom"
    chain = resolve_template(repo_root, "custom", project_root=project)
    assert chain.order == ["base", "custom"]
    assert "sqlite3" in chain.packages


def _interactive_project(tmp_path: Path, name: str) -> Path:
    return _project(tmp_path, marker="pyproject.toml", name=name)


def test_interactive_selects_template_and_toggles_profiles(
    repo_root: Path,
    tmp_path: Path,
    monkeypatch,
    capsys,
) -> None:
    project = _interactive_project(tmp_path, "interactive-project")
    monkeypatch.chdir(project)
    _patch_interactive(monkeypatch)
    answers = iter(["", "", "git", "", "", ""])
    monkeypatch.setattr(init_command, "_read_prompt", lambda _prompt: next(answers))
    assert app_main(["init", "--interactive"]) == 0
    output = capsys.readouterr().out
    assert "Detected template: python" in output
    assert "Selected init configuration:" in output
    loaded = repository(repo_root).project(None, project_root=project)
    assert loaded.template == "python"
    assert "git" in loaded.network.profiles
    assert "local-only" in loaded.network.profiles
    assert loaded.opencode.connection == "desktop-ssh"


def test_interactive_toggles_default_profiles_and_applies_choices(
    repo_root: Path,
    tmp_path: Path,
    monkeypatch,
) -> None:
    project_dir = _interactive_project(tmp_path, "interactive-default")
    answers = iter(["", "", "local-llm", "", "managed-server", "host"])
    _patch_interactive(monkeypatch)
    monkeypatch.setattr(init_command, "_read_prompt", lambda _prompt: next(answers))
    assert init_command.main(["--dir", str(project_dir), "--interactive"]) == 0
    loaded = repository(repo_root).project(None, project_root=project_dir)
    assert "local-only" in loaded.network.profiles
    assert "local-llm" not in loaded.network.profiles
    assert loaded.opencode.connection == "managed-server"
    assert loaded.workspace.mount == "host"


def test_interactive_prefills_from_flags(repo_root: Path, tmp_path: Path, monkeypatch) -> None:
    project = _project(tmp_path, marker=None, name="interactive-prefill")
    answers = iter(["", "", "", "", ""])
    _patch_interactive(monkeypatch)
    monkeypatch.setattr(init_command, "_read_prompt", lambda _prompt: next(answers))
    assert (
        app_main(
            [
                "init",
                "--dir",
                str(project),
                "--interactive",
                "--template",
                "base",
                "--profile",
                "git",
                "--without-profile",
                "vscode",
                "--connection",
                "managed-server",
                "--host-workspace",
            ]
        )
        == 0
    )
    loaded = repository(repo_root).project(None, project_root=project)
    assert loaded.template == "base"
    assert loaded.network.profiles == (
        "base",
        "os-packages",
        "opencode",
        "git",
        "local-llm",
        "local-only",
    )
    assert loaded.opencode.connection == "managed-server"
    assert loaded.workspace.mount == "host"


def _patch_raw_picker(monkeypatch, rounds: list[list[str]]) -> None:
    sessions = iter(rounds)

    @contextmanager
    def session():
        keys = iter(next(sessions))
        yield lambda: next(keys, "cancel")

    _patch_interactive(monkeypatch)
    monkeypatch.setattr(entrypoint_tui, "raw_mode_supported", lambda: True)
    monkeypatch.setattr(entrypoint_tui, "_raw_session", session)


def test_interactive_tui_selects_template_and_toggles_profiles(
    repo_root: Path,
    tmp_path: Path,
    monkeypatch,
    capsys,
) -> None:
    project = _project(tmp_path, marker=None, name="interactive-tui")
    _patch_raw_picker(
        monkeypatch,
        [
            ["enter"],
            ["enter"],
            ["down", "space", "enter"],
            ["enter"],
            ["enter"],
        ],
    )
    assert app_main(["init", "--dir", str(project), "--interactive"]) == 0
    loaded = repository(repo_root).project(None, project_root=project)
    assert loaded.template == "base"
    assert "containers" in loaded.network.profiles
    assert loaded.opencode.connection == "desktop-ssh"
    assert loaded.workspace.mount == "none"
    output = capsys.readouterr().out
    assert "Select a template" in output
    assert "Select network profiles" in output


def test_interactive_tui_cancel_writes_nothing(
    repo_root: Path,
    tmp_path: Path,
    monkeypatch,
) -> None:
    project = _project(tmp_path, marker=None, name="interactive-tui-cancel")
    _patch_raw_picker(monkeypatch, [["enter"], ["enter"], ["q"]])
    assert app_main(["init", "--dir", str(project), "--interactive"]) == int(ExitCode.CANCELLED)
    assert not (project / ".sandbox").exists()


def test_interactive_tui_uses_flag_defaults(
    repo_root: Path,
    tmp_path: Path,
    monkeypatch,
) -> None:
    project = _project(tmp_path, marker=None, name="interactive-tui-prefill")
    _patch_raw_picker(monkeypatch, [["enter"], ["enter"], ["enter"], ["enter"], ["enter"]])
    assert (
        app_main(
            [
                "init",
                "--dir",
                str(project),
                "--interactive",
                "--template",
                "base",
                "--connection",
                "managed-server",
                "--host-workspace",
            ]
        )
        == 0
    )
    loaded = repository(repo_root).project(None, project_root=project)
    assert loaded.template == "base"
    assert loaded.opencode.connection == "managed-server"
    assert loaded.workspace.mount == "host"


def test_interactive_requires_tty(repo_root: Path, tmp_path: Path, monkeypatch, capsys) -> None:
    project = _project(tmp_path, marker=None, name="non-tty-project")
    _patch_interactive(monkeypatch, available=False)
    assert app_main(["init", "--dir", str(project), "--interactive"]) == int(ExitCode.CANCELLED)
    captured = capsys.readouterr()
    assert "requires a TTY" in captured.err
    assert not (project / ".sandbox").exists()


def test_read_prompt_eof_cancels(monkeypatch) -> None:
    def fail(_prompt: str) -> str:
        raise EOFError

    monkeypatch.setattr("builtins.input", fail)
    with pytest.raises(Cancelled, match="interactive input ended"):
        init_command._read_prompt("prompt: ")
