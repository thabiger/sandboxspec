"""Focused tests for scaffold rules, adapters, service, entry points and compatibility shims."""

from __future__ import annotations

import ast
import inspect
import stat
import sys
from collections.abc import Sequence
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

from sandboxspec import bootstrap
from sandboxspec.adapters import workspace_files
from sandboxspec.adapters.catalog_repository import CatalogRepository
from sandboxspec.adapters.workspace_files import WorkspaceFiles
from sandboxspec.domain import scaffold as scaffold_domain
from sandboxspec.domain.catalog import CatalogEntry
from sandboxspec.domain.errors import Cancelled, ConfigError, ConflictError
from sandboxspec.domain.operations import TemplateLayerPresence, WorkspaceMountMode
from sandboxspec.domain.scaffold import (
    ProfileSelectionRequest,
    StarterEnvironmentRequest,
    StarterManifestSpec,
    StarterProfileRequest,
)
from sandboxspec.entrypoints import presentation
from sandboxspec.entrypoints import tui as entrypoint_tui
from sandboxspec.entrypoints.commands import init as init_entrypoint
from sandboxspec.services import ports
from sandboxspec.services.ports import ScaffoldFileWriteRequest
from sandboxspec.services.scaffold_project import (
    ScaffoldProjectPorts,
    ScaffoldProjectRequest,
    ScaffoldProjectService,
    StarterManifestRequest,
    StarterProfilesRequest,
    ValidateStarterProfilesRequest,
)
from tests.support import repository

_ROOT = Path(__file__).resolve().parents[2] / "src" / "sandboxspec"


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            modules.add(node.module)
            if node.module == "sandboxspec" or node.module.startswith("sandboxspec."):
                modules.update(f"{node.module}.{alias.name}" for alias in node.names)
    return modules


def test_scaffold_layer_import_boundaries() -> None:
    domain_imports = _imports(_ROOT / "domain" / "scaffold.py")
    domain_sandbox = {name for name in domain_imports if name.startswith("sandboxspec.")}
    assert domain_sandbox
    assert all(name.startswith("sandboxspec.domain") for name in domain_sandbox)
    assert not domain_imports & {
        "sandboxspec.config",
        "sandboxspec.adapters",
        "sandboxspec.services",
        "sandboxspec.entrypoints",
        "sandboxspec.bootstrap",
        "yaml",
        "os",
        "shutil",
        "urllib",
        "urllib.parse",
    }

    service_imports = _imports(_ROOT / "services" / "scaffold_project.py")
    service_sandbox = {name for name in service_imports if name.startswith("sandboxspec.")}
    assert all(
        name.startswith(("sandboxspec.domain", "sandboxspec.services")) for name in service_sandbox
    )
    assert not service_imports & {
        "sandboxspec.config",
        "sandboxspec.adapters",
        "sandboxspec.entrypoints",
        "sandboxspec.bootstrap",
        "yaml",
        "os",
        "shutil",
        "sys",
    }

    adapter_imports = _imports(_ROOT / "adapters" / "workspace_files.py")
    adapter_sandbox = {name for name in adapter_imports if name.startswith("sandboxspec.")}
    assert adapter_sandbox <= {
        "sandboxspec.domain",
        "sandboxspec.domain.errors",
        "sandboxspec.domain.errors.ConfigError",
        "sandboxspec.domain.values",
        "sandboxspec.services.ports",
        "sandboxspec.services.ports.ScaffoldFileWriteRequest",
    }
    assert not adapter_imports & {
        "sandboxspec.config",
        "sandboxspec.services",
        "sandboxspec.entrypoints",
    }

    command_imports = _imports(_ROOT / "commands" / "init.py")
    assert "sandboxspec.entrypoints.commands.init" in command_imports
    assert "sandboxspec.cli" not in command_imports
    assert "sandboxspec.scaffold" not in command_imports
    assert "sandboxspec.adapters.catalog_repository" not in command_imports
    assert "sandboxspec.config" not in command_imports

    entrypoint_imports = _imports(_ROOT / "entrypoints" / "commands" / "init.py")
    assert "sandboxspec.bootstrap" in entrypoint_imports
    assert "sandboxspec.entrypoints.presentation" in entrypoint_imports
    assert "sandboxspec.entrypoints.tui" in entrypoint_imports
    assert "sandboxspec.adapters.catalog_repository" not in entrypoint_imports
    assert "sandboxspec.config" not in entrypoint_imports
    assert "sandboxspec.services.scaffold_project" in entrypoint_imports

    tui_imports = _imports(_ROOT / "entrypoints" / "tui.py")
    assert "sandboxspec.bootstrap" in tui_imports
    assert "sandboxspec.config" not in tui_imports
    assert "sandboxspec.adapters.catalog_repository" not in tui_imports


def test_domain_scaffold_models_and_template_rules(tmp_path: Path) -> None:
    assert scaffold_domain.LOCAL_DEFAULT_PROFILES == ("local-llm", "local-only")
    assert scaffold_domain.DEFAULT_LOCAL_ENDPOINT == "http://127.0.0.1:11434/v1"
    directory = tmp_path / "My Project!!"
    directory.mkdir()
    assert scaffold_domain.derive_project_name(directory) == "my-project"
    bad = tmp_path / "___"
    bad.mkdir()
    with pytest.raises(ConfigError, match="cannot derive a project name"):
        scaffold_domain.derive_project_name(bad)
    default = tmp_path / "default"
    default.mkdir()
    with pytest.raises(ConfigError, match="cannot derive a valid project name"):
        scaffold_domain.derive_project_name(default)

    matches = [
        scaffold_domain.TemplateMatch("z-low", "user", 1, ("a",)),
        scaffold_domain.TemplateMatch("b-high", "shipped", 5, ("b", "c")),
        scaffold_domain.TemplateMatch("a-high", "shipped", 5, ("d",)),
    ]
    ordered = scaffold_domain.sort_template_matches(matches)
    assert [item.name for item in ordered] == ["a-high", "b-high", "z-low"]
    top = scaffold_domain.top_template_matches(ordered)
    assert [item.name for item in top] == ["a-high", "b-high"]
    assert scaffold_domain.describe_template_matches(top) == "a-high (d), b-high (b, c)"
    with pytest.raises(ConfigError, match="multiple templates match this project"):
        scaffold_domain.select_template_match(ordered)
    assert scaffold_domain.select_template_match(ordered[:1]) == "a-high"


def test_domain_scaffold_starter_profiles_and_validation() -> None:
    assert scaffold_domain.starter_environment(StarterEnvironmentRequest(name="demo")) == {
        "schemaVersion": "1",
        "name": "demo",
        "agent": "opencode",
    }
    assert scaffold_domain.starter_environment(
        StarterEnvironmentRequest(name="demo", workspace_mount=WorkspaceMountMode.HOST)
    ) == {
        "schemaVersion": "1",
        "name": "demo",
        "agent": "opencode",
        "workspace": "..",
    }
    assert scaffold_domain.starter_environment(
        StarterEnvironmentRequest(
            name="demo",
            environment={
                scaffold_domain.DEFAULT_LLM_ENDPOINT_VAR: scaffold_domain.DEFAULT_LOCAL_ENDPOINT
            },
        )
    ) == {
        "schemaVersion": "1",
        "name": "demo",
        "agent": "opencode",
        "env": {"LLM_ENDPOINT": scaffold_domain.DEFAULT_LOCAL_ENDPOINT},
    }
    assert scaffold_domain.starter_environment_variables(None, "local-only") == {
        scaffold_domain.DEFAULT_LLM_ENDPOINT_VAR: scaffold_domain.DEFAULT_LOCAL_ENDPOINT
    }
    assert scaffold_domain.starter_environment_variables(None, "hosted") == {}
    assert scaffold_domain.starter_environment_variables(
        scaffold_domain.DEFAULT_LLM_ENDPOINT_TEMPLATE, "local-only"
    ) == {scaffold_domain.DEFAULT_LLM_ENDPOINT_VAR: scaffold_domain.DEFAULT_LOCAL_ENDPOINT}
    assert (
        scaffold_domain.starter_environment_variables("http://192.0.2.10:8080/v1", "local-only")
        == {}
    )
    assert scaffold_domain.unseeded_endpoint_variables(None, "local-only") == ()
    assert scaffold_domain.unseeded_endpoint_variables("${CUSTOM_ENDPOINT}", "local-only") == (
        "CUSTOM_ENDPOINT",
    )
    assert (
        scaffold_domain.unseeded_endpoint_variables(
            scaffold_domain.DEFAULT_LLM_ENDPOINT_TEMPLATE, "local-only"
        )
        == ()
    )
    assert (
        scaffold_domain.unseeded_endpoint_variables("http://127.0.0.1:11434/v1", "local-only") == ()
    )
    with pytest.raises(ConfigError, match="inference mode must be local-only or hosted"):
        scaffold_domain.validate_inference_mode("cloud")
    with pytest.raises(ConfigError, match="connection must be desktop-ssh or managed-server"):
        scaffold_domain.validate_connection("cloud")

    profiles = scaffold_domain.derive_starter_profiles(
        StarterProfileRequest(
            template_name="python",
            recommended_profiles=["base", "git", "git"],
            extra_profiles=("docker", "base"),
            excluded_profiles=("git",),
        )
    )
    assert profiles == ["base", "docker", "local-llm", "local-only"]
    hosted = scaffold_domain.derive_starter_profiles(
        StarterProfileRequest(
            template_name="python",
            recommended_profiles=["base", "local-llm"],
            inference_mode="hosted",
        )
    )
    assert hosted == ["base", "local-llm"]
    with pytest.raises(ConfigError, match="not recommended"):
        scaffold_domain.derive_starter_profiles(
            StarterProfileRequest(
                template_name="python",
                recommended_profiles=["base"],
                excluded_profiles=("git",),
            )
        )
    with pytest.raises(ConfigError, match="requires the 'local-only' profile"):
        scaffold_domain.derive_starter_profiles(
            StarterProfileRequest(
                template_name="python",
                recommended_profiles=["base"],
                excluded_profiles=("local-only",),
            )
        )
    assert scaffold_domain.validate_profile_selection(
        ProfileSelectionRequest(profiles=["g", "g", "local-only"], inference_mode="local-only")
    ) == ["g", "local-only"]
    with pytest.raises(ConfigError, match="may not be empty"):
        scaffold_domain.validate_profile_selection(ProfileSelectionRequest(profiles=[]))
    with pytest.raises(ConfigError, match="requires the 'local-only' profile"):
        scaffold_domain.validate_profile_selection(ProfileSelectionRequest(profiles=["base"]))


def test_domain_scaffold_manifest_rules_exact_shape() -> None:
    manifest = scaffold_domain.build_starter_manifest(
        StarterManifestSpec(
            name="demo",
            template="python",
            profiles=["base", "local-llm", "local-only"],
            template_layer=TemplateLayerPresence.PRESENT,
        )
    )
    assert list(manifest) == [
        "schema_version",
        "name",
        "environment",
        "template",
        "network",
        "workspace",
        "opencode",
        "inference",
        "secrets",
        "backup",
    ]
    assert manifest["environment"] == {
        "files": [
            "catalog:environments/base.sbxenv.yaml",
            "catalog:environments/python.sbxenv.yaml",
            "demo.sbxenv.yaml",
        ]
    }
    assert manifest["network"] == {
        "profiles": ["base", "local-llm", "local-only"],
        "additional_profiles": [],
        "allow": [],
        "deny": [],
    }
    assert manifest["workspace"] == {
        "directory": "/home/agent/workspace/demo",
        "git": {"mode": "init", "branch": "main"},
    }
    assert manifest["opencode"] == {
        "files": ["catalog:opencode/base.json", "catalog:opencode/local.json"],
        "connection": "desktop-ssh",
    }
    assert manifest["inference"] == {
        "mode": "local-only",
        "allow_hosted_data_transfer": False,
        "local": {
            "endpoint": scaffold_domain.DEFAULT_LLM_ENDPOINT_TEMPLATE,
            "model_id": None,
        },
    }
    assert manifest["secrets"] == {"references": []}
    assert manifest["backup"] == {"sessions": True, "databases": []}

    hosted = scaffold_domain.build_starter_manifest(
        StarterManifestSpec(
            name="demo",
            template="base",
            profiles=["base"],
            connection="managed-server",
            workspace_mount=WorkspaceMountMode.HOST,
            inference_mode="hosted",
        )
    )
    assert hosted["workspace"] == {"mount": "host", "git": {"mode": "existing"}}
    assert hosted["opencode"] == {
        "files": ["catalog:opencode/base.json"],
        "connection": "managed-server",
    }
    assert hosted["inference"] == {"mode": "hosted", "allow_hosted_data_transfer": True}
    assert hosted["environment"] == {
        "files": ["catalog:environments/base.sbxenv.yaml", "demo.sbxenv.yaml"]
    }
    with pytest.raises(ConfigError, match="profile 'local-llm' requires --llm-endpoint"):
        scaffold_domain.build_inference_block(
            ["local-llm"], inference_mode="hosted", local_endpoint=None
        )
    block, files = scaffold_domain.build_inference_block(
        ["local-llm"],
        inference_mode="hosted",
        local_endpoint="http://192.0.2.10:8080/v1",
    )
    assert block["local"] == {
        "endpoint": "http://192.0.2.10:8080/v1",
        "model_id": None,
    }
    assert files == ["catalog:opencode/base.json"]
    with pytest.raises(ConfigError, match="must be an absolute http"):
        scaffold_domain.build_inference_block([], local_endpoint="not-a-url")
    with pytest.raises(ConfigError, match="connection must be"):
        scaffold_domain.build_starter_manifest(
            StarterManifestSpec(
                name="demo",
                template="base",
                profiles=["local-only"],
                connection="cloud",
            )
        )


def test_workspace_files_adapter_paths_and_globs(tmp_path: Path) -> None:
    files = WorkspaceFiles()
    project = tmp_path / "project"
    project.mkdir()
    (project / "pyproject.toml").write_text("x\n", encoding="utf-8")
    (project / "nested").mkdir()
    (project / "nested" / "Cargo.toml").write_text("x\n", encoding="utf-8")

    assert files.resolve_project_root(project) == project.resolve()
    assert files.is_directory(project)
    assert not files.is_directory(project / "missing")
    assert not files.is_unsafe_host_workspace_root(project)
    assert files.is_unsafe_host_workspace_root(Path("/"))
    assert files.is_unsafe_host_workspace_root(Path.home())
    assert files.workspace_config_dir(project) == project / ".sandbox"
    assert files.workspace_manifest_path(project) == project / ".sandbox/sandbox.yaml"
    assert files.match_patterns(project, ("missing.txt", "*.toml", "nested/*.toml")) == (
        "*.toml",
        "nested/*.toml",
    )
    assert files.path_exists(project / "pyproject.toml")
    assert not files.path_exists(project / "missing")


def test_workspace_files_adapter_writes_and_cleanup(tmp_path: Path) -> None:
    files = WorkspaceFiles()
    project = tmp_path / "project"
    project.mkdir()
    config_dir = project / ".sandbox"
    env_path = config_dir / "demo.sbxenv.yaml"
    manifest_path = config_dir / "sandbox.yaml"
    env_data = {"schemaVersion": "1", "name": "demo", "agent": "opencode"}
    manifest_data = {"schema_version": 1, "name": "demo"}
    created = files.write_scaffold_files(
        ScaffoldFileWriteRequest(
            config_dir=config_dir,
            manifest_path=manifest_path,
            environment_path=env_path,
            environment_data=env_data,
            manifest_data=manifest_data,
        )
    )
    assert created == [env_path, manifest_path]
    assert stat.S_IMODE(config_dir.stat().st_mode) & 0o700
    assert env_path.read_text(encoding="utf-8") == yaml.safe_dump(env_data, sort_keys=False)
    assert manifest_path.read_text(encoding="utf-8") == (
        "# Project-owned sandbox composition; reviewed catalog layers are\n"
        "# referenced with catalog: prefixes and local files live beside this manifest.\n"
        + yaml.safe_dump(manifest_data, sort_keys=False)
    )

    other_config = tmp_path / "other" / ".sandbox"
    existing_manifest = other_config / "sandbox.yaml"
    existing_manifest.parent.mkdir(parents=True)
    existing_manifest.write_text("existing\n", encoding="utf-8")
    with pytest.raises(FileExistsError):
        files.write_scaffold_files(
            ScaffoldFileWriteRequest(
                config_dir=other_config,
                manifest_path=existing_manifest,
                environment_path=other_config / "demo.sbxenv.yaml",
                environment_data=env_data,
                manifest_data=manifest_data,
            )
        )
    assert not (other_config / "demo.sbxenv.yaml").exists()
    assert existing_manifest.read_text(encoding="utf-8") == "existing\n"

    files.remove_created([env_path, manifest_path])
    assert not env_path.exists()
    assert not manifest_path.exists()
    files.remove_created([env_path])


class _FakeCatalog:
    def __init__(
        self,
        *,
        templates: dict[str, SimpleNamespace] | None = None,
        profiles: dict[str, SimpleNamespace] | None = None,
        project_errors: Exception | None = None,
        layer_exists: bool = True,
    ) -> None:
        self.templates = templates or {}
        self.profiles = profiles or {}
        self.project_errors = project_errors
        self.layer_exists = layer_exists
        self.calls: list[tuple[object, ...]] = []

    def list_named(self, kind: str, project_root: str | Path | None = None) -> list[CatalogEntry]:
        entries = self.templates if kind == "templates" else self.profiles
        return [
            CatalogEntry(kind, name, Path(f"/catalog/{kind}/{name}.yaml"), "shipped")
            for name in entries
        ]

    def template(self, reference: str, project_root: str | Path | None = None) -> Any:
        return self.templates[reference]

    def profile(self, reference: str, project_root: str | Path | None = None) -> Any:
        return self.profiles[reference]

    def resolve_named_config(
        self,
        kind: str,
        name: str,
        *,
        project_root: str | Path | None = None,
    ) -> Path:
        self.calls.append(("resolve", kind, name))
        source = self.templates if kind == "templates" else self.profiles
        if name not in source:
            raise ConfigError(f"{kind[:-1]} not found: {name}")
        return Path(f"/catalog/{kind}/{name}.yaml")

    def catalog_reference_exists(
        self,
        relative: str,
        *,
        allowed_suffixes: tuple[str, ...] | None = None,
    ) -> bool:
        self.calls.append(("reference", relative, allowed_suffixes))
        return self.layer_exists

    def project(self, name: str | None = None, project_root: str | Path | None = None) -> Any:
        self.calls.append(("project", name, project_root))
        if self.project_errors is not None:
            raise self.project_errors
        return SimpleNamespace(
            name="demo",
            template="python",
            network=SimpleNamespace(profiles=("base", "local-only")),
            workspace=SimpleNamespace(mount="none"),
            inference=SimpleNamespace(
                mode="local-only",
                local=SimpleNamespace(endpoint=scaffold_domain.DEFAULT_LOCAL_ENDPOINT),
            ),
        )


class _FakeFiles:
    def __init__(self, root: Path, *, directory: bool = True, unsafe: bool = False) -> None:
        self.root = root.resolve()
        self.directory = directory
        self.unsafe = unsafe
        self.existing: set[Path] = set()
        self.written: list[tuple[Path, Path, dict[str, object], dict[str, object]]] = []
        self.removed: list[list[Path]] = []

    def resolve_project_root(self, directory: str | Path) -> Path:
        return Path(directory).expanduser().resolve()

    def is_directory(self, path: str | Path) -> bool:
        return self.directory and Path(path) == self.root

    def is_unsafe_host_workspace_root(self, root: str | Path) -> bool:
        return self.unsafe

    def path_exists(self, path: str | Path) -> bool:
        return Path(path) in self.existing

    def workspace_config_dir(self, project_root: str | Path) -> Path:
        return Path(project_root) / ".sandbox"

    def workspace_manifest_path(self, project_root: str | Path) -> Path:
        return Path(project_root) / ".sandbox" / "sandbox.yaml"

    def match_patterns(self, project_root: str | Path, patterns: Sequence[str]) -> tuple[str, ...]:
        return tuple(pattern for pattern in patterns if pattern != "missing")

    def write_scaffold_files(self, request: ScaffoldFileWriteRequest) -> list[Path]:
        env = Path(request.environment_path)
        manifest = Path(request.manifest_path)
        self.written.append(
            (env, manifest, dict(request.environment_data), dict(request.manifest_data))
        )
        return [env, manifest]

    def remove_created(self, paths: Sequence[str | Path]) -> None:
        self.removed.append([Path(path) for path in paths])


def _template(name: str, *, profiles: list[str], priority: int = 0, detect: bool = True) -> Any:
    return SimpleNamespace(
        description=f"{name} template",
        extends=(),
        packages=SimpleNamespace(apt=()),
        checks=(),
        recipes=(),
        recommended_profiles=profiles,
        detect=(SimpleNamespace(files=("pyproject.toml",), priority=priority) if detect else None),
    )


def _profile(description: str) -> Any:
    return SimpleNamespace(description=description)


def _service(
    tmp_path: Path,
    *,
    templates: dict[str, Any] | None = None,
    profiles: dict[str, Any] | None = None,
    files: _FakeFiles | None = None,
    project_errors: Exception | None = None,
) -> tuple[ScaffoldProjectService, _FakeCatalog, _FakeFiles]:
    catalog = _FakeCatalog(
        templates=templates
        if templates is not None
        else {
            "base": _template("base", profiles=["base"], detect=False),
            "python": _template("python", profiles=["base", "git"]),
        },
        profiles=profiles
        if profiles is not None
        else {
            "base": _profile("Base"),
            "git": _profile("Git"),
            "local-llm": _profile("Local LLM"),
            "local-only": _profile("Local only"),
            "python": _profile("Python"),
        },
        project_errors=project_errors,
    )
    fake_files = files or _FakeFiles(tmp_path / "project")
    service = ScaffoldProjectService(
        ScaffoldProjectPorts(catalog=catalog, files=fake_files),
        catalog_root=tmp_path / "catalog",
    )
    return service, catalog, fake_files


def test_scaffold_service_detection_listing_and_profiles(tmp_path: Path) -> None:
    service, catalog, _files = _service(tmp_path)
    matches = service.match_templates(tmp_path / "project")
    assert [(item.name, item.source, item.priority, item.matched) for item in matches] == [
        ("python", "shipped", 0, ("pyproject.toml",))
    ]
    assert service.detect_template(tmp_path / "project") == "python"
    assert service.template_description("python", tmp_path / "project") == (
        "python template",
        " (detects: pyproject.toml; priority 0)",
    )
    rows = service.template_listing_rows(tmp_path / "project")
    assert presentation.format_template_list(rows) == (
        "Templates:\n"
        "  base         [shipped]  base template\n"
        "  python       [shipped]  python template (detects: pyproject.toml; priority 0)"
    )
    profile_rows = service.profile_listing_rows(tmp_path / "project")
    listing = presentation.format_profile_list(profile_rows)
    assert "  base         [shipped]  Base" in listing
    assert "  python       [shipped]  Python" in listing
    assert "  local-only   [shipped] (default for local inference)  Local only" in listing
    assert service.starter_profiles(StarterProfilesRequest(template_name="python")) == [
        "base",
        "git",
        "local-llm",
        "local-only",
    ]
    assert ("resolve", "profiles", "git") in catalog.calls
    assert service.validate_starter_profiles(
        ValidateStarterProfilesRequest(profiles=["git", "git", "local-only"])
    ) == ["git", "local-only"]
    with pytest.raises(ConfigError, match="not recommended"):
        service.starter_profiles(
            StarterProfilesRequest(template_name="python", excluded_profiles=("docker",))
        )
    with pytest.raises(ConfigError, match="not found"):
        service.validate_starter_profiles(
            ValidateStarterProfilesRequest(profiles=["missing", "local-only"])
        )
    with pytest.raises(ConfigError, match="requires the 'local-only' profile"):
        service.validate_starter_profiles(ValidateStarterProfilesRequest(profiles=["base"]))


def test_scaffold_service_detection_errors_and_listing_invalid(tmp_path: Path) -> None:
    catalog = _FakeCatalog(templates={}, profiles={})
    files = _FakeFiles(tmp_path / "project")
    service = ScaffoldProjectService(
        ScaffoldProjectPorts(catalog=catalog, files=files),
        catalog_root=tmp_path / "empty-catalog",
    )
    with pytest.raises(ConfigError) as excinfo:
        service.detect_template(tmp_path / "project")
    assert str(excinfo.value) == (
        "catalog has no usable starter template under "
        f"{tmp_path / 'empty-catalog' / 'config' / 'templates'}"
    )
    assert presentation.format_template_list([]) == "Templates:\n  (none)"
    assert presentation.format_profile_list([]) == "Profiles:\n  (none)"
    assert (
        presentation.format_template_list(
            [
                scaffold_domain.TemplateListingRow(
                    name="bad",
                    source="user",
                    replaces="shipped",
                    error="invalid",
                )
            ]
        )
        == "Templates:\n  bad          [user] (replaces shipped) [invalid: invalid]"
    )


def test_scaffold_service_starter_manifest(tmp_path: Path) -> None:
    service, catalog, _fake_files = _service(tmp_path)
    manifest = service.starter_manifest(
        StarterManifestRequest(name="demo", template="python", profiles=["base", "local-only"])
    )
    assert manifest["environment"] == {
        "files": [
            "catalog:environments/base.sbxenv.yaml",
            "catalog:environments/python.sbxenv.yaml",
            "demo.sbxenv.yaml",
        ]
    }
    assert ("reference", "environments/python.sbxenv.yaml", (".yaml", ".yml")) in catalog.calls
    catalog.calls.clear()
    manifest_base = service.starter_manifest(
        StarterManifestRequest(name="demo", template="base", profiles=["base", "local-only"])
    )
    assert manifest_base["environment"] == {
        "files": ["catalog:environments/base.sbxenv.yaml", "demo.sbxenv.yaml"]
    }
    assert [call for call in catalog.calls if call[0] == "reference"] == []
    with pytest.raises(ConfigError, match="requires --llm-endpoint"):
        service.starter_manifest(
            StarterManifestRequest(
                name="demo",
                template="python",
                profiles=["base", "local-llm", "local-only"],
                inference_mode="hosted",
            )
        )


def test_scaffold_service_scaffold_success(tmp_path: Path) -> None:
    service, _catalog, fake_files = _service(tmp_path)
    result = service.scaffold_project(
        ScaffoldProjectRequest(
            project_root=tmp_path / "project",
            name="demo",
            template="python",
            profiles=["base", "local-only"],
        )
    )
    assert result.project_root == (tmp_path / "project").resolve()
    assert result.project_name == "demo"
    assert result.manifest == (tmp_path / "project").resolve() / ".sandbox/sandbox.yaml"
    assert result.environment_file == (
        (tmp_path / "project").resolve() / ".sandbox/demo.sbxenv.yaml"
    )
    assert fake_files.written[0][2] == {
        "schemaVersion": "1",
        "name": "demo",
        "agent": "opencode",
        "env": {scaffold_domain.DEFAULT_LLM_ENDPOINT_VAR: scaffold_domain.DEFAULT_LOCAL_ENDPOINT},
    }
    assert fake_files.written[0][3]["template"] == "python"


def test_scaffold_service_scaffold_directory_and_conflict_errors(tmp_path: Path) -> None:
    service, _catalog, _fake_files = _service(tmp_path)
    missing_files = _FakeFiles(tmp_path / "missing", directory=False)
    missing_service, _, _ = _service(tmp_path, files=missing_files)
    with pytest.raises(ConfigError, match="project directory does not exist"):
        missing_service.scaffold_project(
            ScaffoldProjectRequest(project_root=tmp_path / "missing", template="base")
        )

    unsafe_files = _FakeFiles(tmp_path / "project", unsafe=True)
    unsafe_service, _, _ = _service(tmp_path, files=unsafe_files)
    with pytest.raises(ConfigError, match="host workspace may not mount"):
        unsafe_service.scaffold_project(
            ScaffoldProjectRequest(
                project_root=tmp_path / "project",
                template="base",
                workspace_mount=WorkspaceMountMode.HOST,
            )
        )

    conflict_files = _FakeFiles(tmp_path / "project")
    conflict_files.existing.add((tmp_path / "project").resolve() / ".sandbox" / "sandbox.yaml")
    conflict_service, _, _ = _service(tmp_path, files=conflict_files)
    with pytest.raises(ConflictError, match="workspace is already initialized"):
        conflict_service.scaffold_project(
            ScaffoldProjectRequest(project_root=tmp_path / "project", template="base")
        )

    env_conflict = _FakeFiles(tmp_path / "project")
    env_conflict.existing.add((tmp_path / "project").resolve() / ".sandbox" / "demo.sbxenv.yaml")
    env_service, _, _ = _service(tmp_path, files=env_conflict)
    with pytest.raises(ConflictError, match="project environment layer already exists"):
        env_service.scaffold_project(
            ScaffoldProjectRequest(project_root=tmp_path / "project", name="demo", template="base")
        )

    with pytest.raises(
        ConfigError, match="profiles may not be combined with extra_profiles or excluded_profiles"
    ):
        service.scaffold_project(
            ScaffoldProjectRequest(
                project_root=tmp_path / "project",
                template="base",
                profiles=["base"],
                extra_profiles=("git",),
            )
        )


def test_scaffold_service_cleanup_on_validation_failure(tmp_path: Path) -> None:
    cleanup_files = _FakeFiles(tmp_path / "project")
    service, _catalog, _ = _service(
        tmp_path,
        files=cleanup_files,
        project_errors=ConfigError("invalid composition"),
    )
    with pytest.raises(ConfigError, match="invalid composition"):
        service.scaffold_project(
            ScaffoldProjectRequest(project_root=tmp_path / "project", name="demo", template="base")
        )
    assert cleanup_files.removed == [
        [
            (tmp_path / "project").resolve() / ".sandbox/demo.sbxenv.yaml",
            (tmp_path / "project").resolve() / ".sandbox/sandbox.yaml",
        ]
    ]


def test_entrypoint_init_help_and_scaffold_output(
    repo_root: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as excinfo:
        init_entrypoint.main(["--help"])
    assert excinfo.value.code == 0
    help_text = capsys.readouterr().out
    assert help_text.startswith("usage: init.py")
    for flag in (
        "--dir",
        "--name",
        "--template",
        "--profile",
        "--without-profile",
        "--inference",
        "--llm-endpoint",
        "--list-templates",
        "--list-profiles",
        "--interactive",
        "--connection",
        "--host-workspace",
    ):
        assert flag in help_text

    project = tmp_path / "entrypoint-demo"
    project.mkdir()
    (project / "pyproject.toml").write_text("x\n", encoding="utf-8")
    assert init_entrypoint.main(["--dir", str(project), "--list-templates"]) == 0
    listing = capsys.readouterr().out
    assert listing.startswith("Templates:")
    assert "[shipped]" in listing

    assert init_entrypoint.main(["--dir", str(project), "--template", "base"]) == 0
    output = capsys.readouterr().out
    assert output.splitlines()[0] == (
        f"Initialized project-owned sandbox config for entrypoint-demo in {project.resolve()}"
    )
    assert "  template: base" in output
    assert (project / ".sandbox/sandbox.yaml").is_file()
    assert repository(repo_root).project(None, project_root=project).name == "entrypoint-demo"


def test_scaffold_domain_entrypoint_exports_and_deleted_shims(tmp_path: Path) -> None:
    project_root = tmp_path / "demo"
    result = scaffold_domain.ScaffoldResult(
        project_root=project_root,
        project_name="demo",
        template="base",
        profiles=("base", "local-only"),
        manifest=project_root / ".sandbox" / "sandbox.yaml",
        environment_file=project_root / ".sandbox" / "demo.sbxenv.yaml",
    )
    assert result.workspace_mount == "none"
    assert result.inference_mode == "local-only"
    assert result.local_endpoint is None
    rendered = presentation.format_scaffold(result)
    assert rendered.startswith(
        f"Initialized project-owned sandbox config for demo in {project_root}"
    )
    assert "  template: base" in rendered
    assert "  profiles: base, local-only" in rendered
    match = scaffold_domain.TemplateMatch("python", "shipped", 10, ("pyproject.toml",))
    assert scaffold_domain.describe_template_matches([match]) == "python (pyproject.toml)"
    selection = scaffold_domain.InitSelection(
        template="python",
        profiles=("base", "local-only"),
        connection="desktop-ssh",
        host_workspace=True,
    )
    assert selection.template == "python"
    assert selection.host_workspace is True
    assert selection.inference_mode == "local-only"
    assert scaffold_domain.DEFAULT_LOCAL_ENDPOINT == "http://127.0.0.1:11434/v1"
    assert scaffold_domain.LOCAL_DEFAULT_PROFILES == ("local-llm", "local-only")
    assert scaffold_domain.derive_project_name(tmp_path / "Demo Project") == "demo-project"
    assert scaffold_domain.starter_environment(StarterEnvironmentRequest(name="demo")) == {
        "schemaVersion": "1",
        "name": "demo",
        "agent": "opencode",
    }
    assert init_entrypoint.main.__module__ == "sandboxspec.entrypoints.commands.init"
    assert callable(init_entrypoint._interactive_available)
    assert callable(init_entrypoint._interactive_selection)
    assert callable(init_entrypoint._template_options)
    assert callable(init_entrypoint._profile_options)
    option = entrypoint_tui.Option("python", "Python")
    assert (option.value, option.label, option.hint, option.locked) == (
        "python",
        "Python",
        "",
        False,
    )
    assert not (_ROOT / "tui.py").exists()


def test_scaffold_service_and_tui_entrypoint_signatures() -> None:
    assert list(inspect.signature(ScaffoldProjectService.scaffold_project).parameters) == [
        "self",
        "request",
    ]
    assert list(inspect.signature(ScaffoldProjectRequest).parameters) == [
        "project_root",
        "name",
        "template",
        "connection",
        "workspace_mount",
        "extra_profiles",
        "excluded_profiles",
        "profiles",
        "inference_mode",
        "local_endpoint",
    ]
    assert list(inspect.signature(ScaffoldProjectService.starter_manifest).parameters) == [
        "self",
        "request",
    ]
    assert list(inspect.signature(StarterManifestRequest).parameters) == [
        "name",
        "template",
        "connection",
        "workspace_mount",
        "project_root",
        "profiles",
        "inference_mode",
        "local_endpoint",
    ]
    assert list(inspect.signature(ScaffoldProjectService.starter_profiles).parameters) == [
        "self",
        "request",
    ]
    assert list(inspect.signature(StarterProfilesRequest).parameters) == [
        "template_name",
        "project_root",
        "extra_profiles",
        "excluded_profiles",
        "inference_mode",
    ]
    assert ScaffoldProjectService.match_templates.__module__ == (
        "sandboxspec.services.scaffold_project"
    )
    assert callable(entrypoint_tui.Option)
    assert callable(entrypoint_tui.select_one)
    assert callable(entrypoint_tui.select_many)
    assert callable(entrypoint_tui._read_key)
    assert callable(entrypoint_tui._raw_session)
    assert callable(entrypoint_tui.raw_mode_supported)
    assert entrypoint_tui._HIDE_CURSOR == "\x1b[?25l"
    assert entrypoint_tui._SHOW_CURSOR == "\x1b[?25h"
    assert entrypoint_tui.sys is sys
    assert entrypoint_tui.termios is not None
    assert entrypoint_tui.tty is not None


def test_scaffold_ports_protocols_and_service_wiring(tmp_path: Path) -> None:
    repo = repository(tmp_path / "catalog")
    files = WorkspaceFiles()
    assert isinstance(files, ports.WorkspaceFilesGateway)
    assert isinstance(repo, ports.ScaffoldCatalog)
    service = bootstrap.build_scaffold_project_service(tmp_path / "catalog")
    assert isinstance(service, ScaffoldProjectService)
    assert isinstance(bootstrap.build_workspace_files(), WorkspaceFiles)
    assert isinstance(CatalogRepository, type)


def test_entrypoint_init_read_prompt_eof_and_tty_detection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail(_prompt: str) -> str:
        raise EOFError

    class FakeTty:
        def isatty(self) -> bool:
            return True

    monkeypatch.delitem(sys.modules, "sandboxspec.scaffold", raising=False)
    monkeypatch.setattr("builtins.input", fail)
    with pytest.raises(Cancelled, match="interactive input ended"):
        init_entrypoint._read_prompt("prompt: ")
    monkeypatch.setattr(init_entrypoint.sys, "stdin", FakeTty())
    assert init_entrypoint._interactive_available() is True
    assert workspace_files._pattern_matches(Path("/"), "none") is False
