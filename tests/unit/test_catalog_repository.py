from __future__ import annotations

import ast
import dataclasses
import inspect
import sys
from pathlib import Path

import pytest
import yaml

from sandboxspec import config
from sandboxspec.adapters.catalog_repository import CatalogRepository
from sandboxspec.domain import security
from sandboxspec.domain.catalog import (
    CatalogEntry,
    CatalogLayer,
    PlatformSpec,
    ProfileSpec,
    SecretCatalog,
    TemplateSpec,
)
from sandboxspec.domain.errors import ConfigError
from sandboxspec.domain.project import ProjectSpec, SecretsSpec
from tests.support import compose_profiles, repository


def _write(path: Path, data: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, str):
        path.write_text(data, encoding="utf-8")
    else:
        path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


def _settings(user_root: Path) -> config.AppSettings:
    return config.AppSettings.from_environ({"SANDBOXSPEC_CONFIG": str(user_root)})


def test_repository_exposes_typed_models_and_legacy_mappings(
    repo_root: Path, tmp_path: Path
) -> None:
    user_root = tmp_path / "user-config"
    repository = CatalogRepository(repo_root, settings=_settings(user_root))

    platform = repository.platform()
    assert isinstance(platform, PlatformSpec)
    assert platform.sbx.policy.preset == "deny-all"
    assert platform.security.assertions.sandbox["mountless"] is True
    assert platform.connection.host_port_range == (49375, 49474)
    assert platform.backup.max_archive_gib == 5
    assert platform == CatalogRepository(repo_root, settings=_settings(user_root)).platform()
    assert platform.to_dict()["sbx"]["settings"]["unset"] == []

    profile = repository.profile("opencode")
    assert isinstance(profile, ProfileSpec)
    assert profile.allow[0].destination == "opencode.ai:443"
    assert profile.allow[0].reason == "OpenCode service and model catalog"
    assert profile.to_dict()["allow"][0]["destination"] == "opencode.ai:443"

    template = repository.template("python")
    assert isinstance(template, TemplateSpec)
    assert template.extends == ("base",)
    assert "python3" in template.packages.apt
    assert template.checks[0].argv == ("python3", "--version")
    assert template.detect is not None
    assert template.detect.priority == 10
    assert template.to_dict()["packages"]["apt"] == list(template.packages.apt)


def test_repository_exposes_typed_secret_catalog(repo_root: Path, tmp_path: Path) -> None:
    repository = CatalogRepository(repo_root, settings=_settings(tmp_path / "user-config"))
    secrets = repository.secrets_catalog()
    assert isinstance(secrets, SecretCatalog)
    entry = secrets.entries["local-gateway-example"]
    assert entry.service == "local-inference"
    assert entry.source.mode == "interactive"
    assert entry.allowed_projects == ("demo-api", "demo-go", "local-only")
    assert secrets.get("provider-example") is not None
    assert secrets.to_dict()["catalog"]["local-gateway-example"]["service"] == ("local-inference")


def test_repository_layers_project_entries_and_reference_paths(
    repo_root: Path, tmp_path: Path
) -> None:
    user_root = tmp_path / "user-config"
    _write(
        user_root / "templates/rust.yaml",
        {
            "schema_version": 1,
            "description": "User Rust",
            "detect": {"files": ["Cargo.toml"], "priority": 5},
        },
    )
    project = tmp_path / "project"
    project.mkdir()
    _write(
        project / ".sandbox/templates/local.yaml",
        {"schema_version": 1, "description": "Local template"},
    )
    repository = CatalogRepository(repo_root, settings=_settings(user_root))

    entries = {entry.name: entry for entry in repository.list_named("templates", project)}
    assert entries["rust"].source == "user"
    assert entries["local"].source == "project"
    assert entries["python"].source == "shipped"
    assert entries["local"].replaces is None
    assert isinstance(entries["rust"], CatalogEntry)

    assert (
        repository.resolve_named_config("templates", "local", project_root=project)
        == (project / ".sandbox/templates/local.yaml").resolve()
    )
    assert (
        repository.resolve_named_config("templates", "rust")
        == (user_root / "templates/rust.yaml").resolve()
    )
    assert (
        repository.resolve_reference("catalog:environments/base.sbxenv.yaml", project_root=project)
        == (repo_root / "config/environments/base.sbxenv.yaml").resolve()
    )
    assert (
        repository.resolve_reference("config/environments/base.sbxenv.yaml")
        == (repo_root / "config/environments/base.sbxenv.yaml").resolve()
    )
    _write(project / ".sandbox/opencode/custom.json", "{}")
    assert (
        repository.resolve_reference("opencode/custom.json", project_root=project)
        == (project / ".sandbox/opencode/custom.json").resolve()
    )
    with pytest.raises(ConfigError, match="may not contain"):
        repository.resolve_reference("catalog:../platform.yaml", project_root=project)
    assert repository.catalog_reference_exists(
        "environments/base.sbxenv.yaml", allowed_suffixes=(".yaml",)
    )
    assert (
        repository.catalog_reference_exists(
            "environments/missing.yaml", allowed_suffixes=(".yaml",)
        )
        is False
    )


def test_repository_rejects_bad_roots_and_missing_secrets(repo_root: Path, tmp_path: Path) -> None:
    file_root = tmp_path / "not-a-directory"
    file_root.write_text("x", encoding="utf-8")
    repository = CatalogRepository(repo_root, settings=_settings(file_root))
    with pytest.raises(ConfigError, match="user configuration root is not a directory"):
        repository.platform_config_path()

    dir_root = tmp_path / "directory-override"
    (dir_root / "platform.yaml").mkdir(parents=True)
    repository = CatalogRepository(repo_root, settings=_settings(dir_root))
    with pytest.raises(ConfigError, match="user configuration path is not a file"):
        repository.platform_config_path()

    empty_catalog = tmp_path / "empty-catalog"
    empty_catalog.mkdir()
    repository = CatalogRepository(empty_catalog, settings=_settings(tmp_path / "unused"))
    with pytest.raises(ConfigError, match=r"config/secrets.example.yaml is missing"):
        repository.secrets_catalog()


def test_repository_preserves_secret_catalog_validation_messages(
    repo_root: Path, tmp_path: Path
) -> None:
    user_root = tmp_path / "user-config"
    path = _write(
        user_root / "secrets.example.yaml",
        {
            "schema_version": 1,
            "catalog": {
                "bad-entry": {
                    "service": "anthropic",
                    "source": {"ref": "https://example.com/secret"},
                    "allowed_projects": [],
                }
            },
        },
    )
    repository = CatalogRepository(repo_root, settings=_settings(user_root))
    with pytest.raises(ConfigError, match="unsupported vault reference in bad-entry"):
        repository.secrets_catalog()

    _write(
        path,
        {
            "schema_version": 1,
            "catalog": {"Bad_Name": {"service": "anthropic", "source": {"mode": "interactive"}}},
        },
    )
    with pytest.raises(ConfigError, match="invalid secret catalog name"):
        repository.secrets_catalog()

    _write(
        path,
        {
            "schema_version": 1,
            "catalog": {
                "good": {
                    "service": "anthropic",
                    "source": {"mode": "prompt"},
                    "allowed_projects": [],
                }
            },
        },
    )
    with pytest.raises(ConfigError, match="supported ref or interactive mode"):
        repository.secrets_catalog()


# Each host was blocked in a live run (2026-12-25/26, sbx 0.57.0) before it was added.
@pytest.mark.parametrize(
    ("profile", "destination"),
    [
        ("vscode", "vscode.download.prss.microsoft.com:443"),
        ("containers", "production.cloudfront.docker.com:443"),
        ("python", "ms-python.gallery.vsassets.io:443"),
        ("python", "ms-python.gallerycdn.vsassets.io:443"),
    ],
)
def test_packaged_profiles_allow_hosts_required_by_live_workflows(
    profile: str,
    destination: str,
    repo_root: Path,
    tmp_path: Path,
) -> None:
    repository = CatalogRepository(repo_root, settings=_settings(tmp_path))

    rules = repository.profile(profile).allow

    assert destination in {rule.destination for rule in rules}


def test_config_public_wrappers_expose_typed_return_annotations() -> None:
    assert inspect.signature(CatalogRepository.platform).return_annotation == "PlatformSpec"
    assert inspect.signature(CatalogRepository.profile).return_annotation == "ProfileSpec"
    assert inspect.signature(CatalogRepository.template).return_annotation == "TemplateSpec"
    assert inspect.signature(CatalogRepository.secrets_catalog).return_annotation == "SecretCatalog"
    assert inspect.signature(CatalogRepository.list_named).return_annotation == "list[CatalogEntry]"
    assert inspect.signature(CatalogRepository.project).return_annotation == "ProjectSpec"
    for removed in (
        "load_platform",
        "load_profile",
        "load_template",
        "load_secrets_catalog",
        "list_named_configs",
        "load_project",
    ):
        assert not hasattr(config, removed)
    assert ProjectSpec is not None
    assert CatalogEntry is not None
    assert CatalogLayer is not None


def _module_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            modules.add(node.module)
            modules.update(
                f"{node.module}.{alias.name}" for alias in node.names if alias.name != "*"
            )
    return modules


def test_domain_catalog_stays_pure_and_repository_does_not_import_config() -> None:
    root = Path(__file__).resolve().parents[2] / "src" / "sandboxspec"
    domain_imports = _module_imports(root / "domain" / "catalog.py")
    assert domain_imports
    for module in domain_imports:
        if module.split(".", 1)[0] == "sandboxspec":
            assert module.startswith("sandboxspec.domain"), module
        else:
            assert module.split(".", 1)[0] in sys.stdlib_module_names, module
            assert module not in {"yaml", "subprocess", "shutil", "os"}

    adapter_imports = _module_imports(root / "adapters" / "catalog_repository.py")
    assert "sandboxspec.adapters.config_files" in adapter_imports
    assert "sandboxspec.config" not in adapter_imports
    assert not any(module.startswith("sandboxspec.entrypoints") for module in adapter_imports)


def test_typed_secret_catalog_drives_local_only_security_checks(
    repo_root: Path, tmp_path: Path
) -> None:
    project = repository(repo_root).project("demo-api")
    project = dataclasses.replace(
        project, secrets=SecretsSpec(references=("local-gateway-example",))
    )
    composed = compose_profiles(repo_root, ["opencode", "local-only"], [], [])
    catalog = repository(repo_root).secrets_catalog()
    assert security.check_local_only(project, composed, secrets_catalog=catalog) == []

    project = dataclasses.replace(project, secrets=SecretsSpec(references=("provider-example",)))
    non_local = security.check_local_only(project, composed, secrets_catalog=catalog)
    assert any("non-local secret service: provider-example" in issue.message for issue in non_local)

    project = dataclasses.replace(project, secrets=SecretsSpec(references=("missing",)))
    unknown = security.check_local_only(project, composed, secrets_catalog=catalog)
    assert any("unknown secret catalog entry: missing" in issue.message for issue in unknown)

    unresolved = security.check_local_only(project, composed)
    assert any("without a resolved catalog" in issue.message for issue in unresolved)
