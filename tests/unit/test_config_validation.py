"""Tests for config and catalog validation helpers."""

from __future__ import annotations

from pathlib import Path
from types import MappingProxyType
from urllib.parse import urlparse

import pytest
import yaml

from sandboxspec import config
from sandboxspec.adapters import config_files
from sandboxspec.adapters.catalog_repository import CatalogRepository
from sandboxspec.domain import values
from sandboxspec.domain.catalog import (
    CatalogEntry,
    ProfileRuleSpec,
    SecretCatalog,
    SecretCatalogEntry,
    SecretSourceSpec,
    TemplateCheckSpec,
    TemplateDetectSpec,
    TemplatePackagesSpec,
    TemplateRecipeSpec,
    TemplateSpec,
)
from sandboxspec.domain.errors import ConfigError
from sandboxspec.domain.operations import ReferenceExistence, RuleTemplateMode
from sandboxspec.domain.project import Receipt, WorkspaceContract, WorkspaceGitSpec


def _write_yaml(path: Path, data: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")


@pytest.mark.parametrize(
    ("factory", "message"),
    [
        pytest.param(
            lambda: TemplateSpec(
                schema_version=2,
                description=3,
                extends=("",),
                packages=object(),
            ),
            "template schema_version must be 1",
            id="schema-first",
        ),
        pytest.param(
            lambda: TemplateSpec(schema_version=1, description=3, extends=("",)),
            "template.description must be a string",
            id="description-before-extends",
        ),
        pytest.param(
            lambda: TemplateSpec(
                schema_version=1,
                description="",
                extends=("",),
                packages=object(),
            ),
            "template.extends[0] may not be empty",
            id="extends-before-packages",
        ),
        pytest.param(
            lambda: TemplateSpec(
                schema_version=1,
                description="",
                packages=object(),
                checks=("bad-check",),
            ),
            "template.packages must be validated package declarations",
            id="packages-before-checks",
        ),
        pytest.param(
            lambda: TemplateSpec(
                schema_version=1,
                description="",
                checks=("bad-check",),
                recipes=("bad-recipe",),
            ),
            "template.checks must contain validated checks",
            id="checks-before-recipes",
        ),
        pytest.param(
            lambda: TemplateSpec(
                schema_version=1,
                description="",
                recipes=("bad-recipe",),
                recommended_profiles=("",),
            ),
            "template.recipes must contain validated recipes",
            id="recipes-before-recommended",
        ),
        pytest.param(
            lambda: TemplateSpec(
                schema_version=1,
                description="",
                recommended_profiles=("",),
                detect=object(),
            ),
            "template.recommended_profiles[0] may not be empty",
            id="recommended-before-detect",
        ),
        pytest.param(
            lambda: TemplateSpec(schema_version=1, description="", detect=object()),
            "template.detect must be a validated detection block",
            id="detect-last",
        ),
    ],
)
def test_template_spec_validation_order(factory, message: str) -> None:
    with pytest.raises(ConfigError) as excinfo:
        factory()
    assert str(excinfo.value) == message


def test_template_spec_normalizes_member_sequences() -> None:
    check = TemplateCheckSpec(argv=("python3", "--version"))
    recipe = TemplateRecipeSpec(argv=("true",), user="root")
    detect = TemplateDetectSpec(files=("pyproject.toml",))
    spec = TemplateSpec(
        schema_version=1,
        description="",
        extends=["base"],
        packages=TemplatePackagesSpec(apt=("python3",)),
        checks=[check],
        recommended_profiles=["python"],
        recipes=[recipe],
        detect=detect,
    )
    assert spec.extends == ("base",)
    assert spec.checks == (check,)
    assert spec.recommended_profiles == ("python",)
    assert spec.recipes == (recipe,)
    assert spec.detect == detect


def test_profile_rule_spec_mapping_fields_are_normalized_and_frozen() -> None:
    source_query = {"page": "1", "limit": "10"}
    rule = ProfileRuleSpec(
        destination="Example.COM:443",
        reason="api access",
        protocol="tcp4",
        method="post",
        path="/v1/items",
        query=MappingProxyType(source_query),
    )
    source_query["page"] = "2"
    assert rule.destination == "Example.COM:443"
    assert rule.method == "POST"
    assert rule.query == {"page": "1", "limit": "10"}
    with pytest.raises(TypeError):
        rule.query["page"] = "3"  # type: ignore[index]

    expected = {
        "destination": "Example.COM:443",
        "reason": "api access",
        "protocol": "tcp4",
        "method": "POST",
        "path": "/v1/items",
        "query": {"page": "1", "limit": "10"},
    }
    assert rule.to_dict() == expected
    assert list(rule.to_dict()) == [
        "destination",
        "reason",
        "protocol",
        "method",
        "path",
        "query",
    ]

    minimal = ProfileRuleSpec(destination="pypi.org:443")
    assert minimal.to_dict() == {"destination": "pypi.org:443"}
    assert list(minimal.to_dict()) == ["destination"]


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        pytest.param(
            {"destination": "bad destination", "decision": "maybe"},
            "network rule decision must be allow or deny",
            id="decision-before-destination",
        ),
        pytest.param(
            {"destination": "pypi.org:443", "query": []},
            "network rule.query must be a mapping",
            id="non-mapping-query",
        ),
        pytest.param(
            {"destination": "pypi.org:443", "query": {"page": 1}},
            "network rule.query value must be a string",
            id="non-string-query-value",
        ),
    ],
)
def test_profile_rule_spec_rejects_invalid_raw_fields(kwargs, message: str) -> None:
    with pytest.raises(ConfigError) as excinfo:
        ProfileRuleSpec(**kwargs)
    assert str(excinfo.value) == message


def test_secret_catalog_entry_validation_order() -> None:
    source = SecretSourceSpec(mode="interactive")
    entry = SecretCatalogEntry(service="anthropic", source=source)
    catalog = SecretCatalog(entries={"valid-name": entry})
    assert catalog.entries["valid-name"] is entry

    with pytest.raises(ConfigError) as excinfo:
        SecretCatalog(entries={"Bad_Name": "not-an-entry"})
    assert str(excinfo.value) == "invalid secret catalog name: 'Bad_Name'"

    with pytest.raises(ConfigError) as excinfo:
        SecretCatalog(entries={"valid-name": "not-an-entry"})
    assert str(excinfo.value) == (
        "secrets.catalog.valid-name must be a validated secret catalog entry"
    )


@pytest.mark.parametrize(
    ("endpoint", "message"),
    [
        (
            "http://user:pass@example.com:notaport/v1",
            "inference endpoint must not embed credentials",
        ),
        (
            "ftp://example.com:notaport/v1",
            "inference endpoint must be an absolute http(s) URL",
        ),
        ("http://example.com:notaport/v1", "inference endpoint has an invalid port: "),
    ],
)
def test_inference_endpoint_validation_precedence(endpoint: str, message: str) -> None:
    with pytest.raises(ConfigError) as excinfo:
        values.normalize_inference_endpoint(endpoint, parse_url=urlparse)
    assert str(excinfo.value).startswith(message)


@pytest.mark.parametrize(
    ("endpoint", "destination"),
    [
        ("https://example.com", "example.com:443"),
        ("http://example.com", "example.com:80"),
        ("http://[::1]:11434/v1", "[::1]:11434"),
        ("https://[2001:db8::1]/v1", "[2001:db8::1]:443"),
    ],
)
def test_inference_endpoint_default_ports_and_ipv6(endpoint: str, destination: str) -> None:
    assert values.normalize_inference_endpoint(endpoint, parse_url=urlparse) == (
        endpoint,
        destination,
    )


@pytest.mark.parametrize(
    ("destination", "message"),
    [
        (
            "bad host:notaport",
            "allow.destination may not contain whitespace",
        ),
        (
            "https://user@example.com:notaport",
            "allow.destination must be a host[:port], not a URL or credential",
        ),
        (
            "user@example.com:notaport",
            "allow.destination must be a host[:port], not a URL or credential",
        ),
        (
            "*:notaport/path",
            "allow.destination must be an exact host or IP with an explicit port",
        ),
        (
            "[::1]/64",
            "allow.destination CIDR rules are not allowed for managed allow rules",
        ),
        (
            "*.example.com:notaport",
            "allow.destination broad wildcard allow rules are forbidden",
        ),
        (
            "${HOST}:443 bad",
            "allow.destination may not contain whitespace",
        ),
        (
            "https://${HOST}",
            "allow.destination must be a host[:port], not a URL or credential",
        ),
        (
            "${HOST}:443/path",
            "allow.destination may not contain a path or CIDR when using variables",
        ),
        (
            "*:${PORT}",
            "allow.destination broad wildcard allow rules are forbidden",
        ),
    ],
)
def test_destination_validation_precedence(destination: str, message: str) -> None:
    with pytest.raises(ConfigError) as excinfo:
        values.validate_rule(
            {"destination": destination},
            "allow",
            decision="allow",
            template_mode=RuleTemplateMode.ALLOWED,
        )
    assert str(excinfo.value) == message


@pytest.mark.parametrize(
    ("destination", "decision"),
    [
        ("[::1]:443", "allow"),
        ("[2001:db8::1]:8443", "allow"),
        ("*.example.com:443", "deny"),
    ],
)
def test_destination_shape_accepts_ipv6_and_deny_wildcards(destination: str, decision: str) -> None:
    assert values.validate_rule({"destination": destination}, "rule", decision=decision) == {
        "destination": destination
    }


def test_resolve_repo_path_error_precedence_and_boundaries(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    target = root / "config" / "file.yaml"
    target.parent.mkdir(parents=True)
    target.write_text("a: 1\n", encoding="utf-8")
    assert config_files.resolve_repo_path(root, "config/file.yaml") == target.resolve()

    cases: list[tuple[object, tuple[str, ...] | None, str]] = [
        (None, None, "configuration path must be a non-empty string"),
        ("", None, "configuration path must be a non-empty string"),
        ("\x01/etc/passwd", None, "control character is not allowed at path"),
        (
            "/etc/passwd.txt",
            (".yaml",),
            "configuration path must be relative to the repository: /etc/passwd.txt",
        ),
        (
            "../outside.yaml",
            None,
            "configuration path may not contain '..': ../outside.yaml",
        ),
        (
            "missing.txt",
            (".yaml",),
            "configuration path has an unsupported suffix: missing.txt",
        ),
        ("missing.yaml", None, "configuration path does not exist: missing.yaml"),
    ]
    for reference, suffixes, message in cases:
        with pytest.raises(ConfigError) as excinfo:
            config_files.resolve_repo_path(
                root,
                reference,  # type: ignore[arg-type]
                allowed_suffixes=suffixes,
            )
        assert str(excinfo.value) == message

    outside = tmp_path / "outside.yaml"
    outside.write_text("a: 1\n", encoding="utf-8")
    (root / "link.yaml").symlink_to(outside)
    with pytest.raises(ConfigError) as excinfo:
        config_files.resolve_repo_path(root, "link.yaml", existence=ReferenceExistence.OPTIONAL)
    assert str(excinfo.value) == "configuration path escapes the reviewed root: link.yaml"


def test_yaml_mapping_key_and_scalar_boundaries(tmp_path: Path) -> None:
    valid = tmp_path / "valid.yaml"
    valid.write_text("a: true\nb: null\nc: 1\nd: 1.5\n", encoding="utf-8")
    assert config_files.load_yaml(valid) == {"a": True, "b": None, "c": 1, "d": 1.5}

    non_string = tmp_path / "non-string.yaml"
    non_string.write_text("1: value\n", encoding="utf-8")
    with pytest.raises(ConfigError) as excinfo:
        config_files.load_yaml(non_string)
    assert str(excinfo.value) == "YAML mapping keys must be strings"

    nested_merge = tmp_path / "nested-merge.yaml"
    nested_merge.write_text("outer:\n  <<: {a: 1}\n", encoding="utf-8")
    with pytest.raises(ConfigError) as excinfo:
        config_files.load_yaml(nested_merge)
    assert str(excinfo.value) == "YAML merge keys (<<) are not allowed"


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        pytest.param(
            {"mount": "other", "directory": "relative", "git": object()},
            "project.workspace.mount must be one of: host, none",
            id="mount-before-git-type",
        ),
        pytest.param(
            {"mount": "host", "directory": "relative", "git": object()},
            "project.workspace.git must be a mapping",
            id="git-type-before-host-directory",
        ),
        pytest.param(
            {"mount": "none", "directory": "relative", "git": object()},
            "project.workspace.git must be a mapping",
            id="git-type-before-guest-directory",
        ),
        pytest.param(
            {"mount": "host", "directory": "/", "git": WorkspaceGitSpec(mode="init")},
            "project.workspace.mount: host may not mount the filesystem root or home directory",
            id="host-root-before-git-mode",
        ),
        pytest.param(
            {"mount": "host", "directory": "relative", "git": WorkspaceGitSpec(mode="init")},
            "project.workspace.directory must be an absolute host path: 'relative'",
            id="host-absolute-before-git-mode",
        ),
        pytest.param(
            {"mount": "none", "directory": "relative", "git": WorkspaceGitSpec(mode="existing")},
            "project.workspace.directory must be a safe absolute guest path: 'relative'",
            id="guest-path-before-git-mode",
        ),
        pytest.param(
            {
                "mount": "none",
                "directory": "/home/agent/ws",
                "git": WorkspaceGitSpec(mode="existing"),
            },
            "project.workspace.git.mode must be one of: clone, empty, init",
            id="guest-git-mode",
        ),
        pytest.param(
            {
                "mount": "host",
                "directory": "/srv/project",
                "git": WorkspaceGitSpec(mode="init"),
            },
            "project.workspace.git.mode must be one of: existing",
            id="host-git-mode",
        ),
    ],
)
def test_workspace_contract_validation_precedence(kwargs, message: str) -> None:
    with pytest.raises(ConfigError) as excinfo:
        WorkspaceContract(**kwargs)
    assert str(excinfo.value) == message


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        pytest.param(
            {"schema_version": True, "project": 3, "status": 3},
            "receipt.schema_version must be 1",
            id="schema-bool-before-fields",
        ),
        pytest.param(
            {"schema_version": 2, "project": 3, "status": 3},
            "receipt.schema_version must be 1",
            id="schema-value-before-fields",
        ),
        pytest.param(
            {"project": 3, "status": 3},
            "receipt.project must be a string",
            id="project-before-status",
        ),
        pytest.param(
            {"project": "Bad_Name", "status": 3},
            "invalid project name for receipt: 'Bad_Name'",
            id="project-format-before-status",
        ),
        pytest.param(
            {"project": "demo-api", "status": 3, "updated_at": 3},
            "receipt.status must be a string",
            id="status-before-updated",
        ),
        pytest.param(
            {"project": "demo-api", "status": "ok", "updated_at": 3, "removed_at": 3},
            "receipt.updated_at must be a string",
            id="updated-before-removed",
        ),
        pytest.param(
            {"project": "demo-api", "status": "ok", "removed_at": 3},
            "receipt.removed_at must be a string",
            id="removed-at",
        ),
    ],
)
def test_receipt_header_validation_order(kwargs, message: str) -> None:
    with pytest.raises(ConfigError) as excinfo:
        Receipt(**kwargs)
    assert str(excinfo.value) == message


def test_receipt_to_dict_present_fields_and_extra_order() -> None:
    explicit_null = Receipt.from_dict(
        {
            "schema_version": 1,
            "updated_at": None,
            "removed_at": "2031-02-03T04:05:06Z",
        }
    )
    result = explicit_null.to_dict()
    assert list(result) == ["schema_version", "updated_at", "removed_at"]
    assert result == {
        "schema_version": 1,
        "updated_at": None,
        "removed_at": "2031-02-03T04:05:06Z",
    }

    with_extra = Receipt.from_dict({"status": "ready", "z_extra": 1, "a_extra": 2})
    assert list(with_extra.to_dict()) == ["status", "z_extra", "a_extra"]

    direct = Receipt(status="ready", extra={"custom": {"nested": [1, 2]}})
    assert direct.to_dict() == {
        "schema_version": 1,
        "project": "",
        "status": "ready",
        "custom": {"nested": [1, 2]},
    }
    assert list(direct.to_dict()) == ["schema_version", "project", "status", "custom"]


def _named_catalog_fixture(repo_root: Path, tmp_path: Path) -> tuple[CatalogRepository, Path, Path]:
    user_root = tmp_path / "user-config"
    _write_yaml(
        user_root / "templates/python.yaml",
        {"schema_version": 1, "description": "User python"},
    )
    _write_yaml(
        user_root / "templates/zeta.yaml",
        {"schema_version": 1, "description": "User zeta"},
    )
    _write_yaml(
        user_root / "templates/alpha.yaml",
        {"schema_version": 1, "description": "User alpha"},
    )
    (user_root / "templates/folder.yaml").mkdir(parents=True)

    project = tmp_path / "project"
    _write_yaml(
        project / ".sandbox/templates/local.yaml",
        {"schema_version": 1, "description": "Local"},
    )
    _write_yaml(
        project / ".sandbox/templates/zeta.yaml",
        {"schema_version": 1, "description": "Shadowed local zeta"},
    )
    templates_dir = project / ".sandbox/templates"
    (templates_dir / "Bad.yaml").write_text("schema_version: 1\n", encoding="utf-8")
    (templates_dir / "ignored.txt").write_text("ignored", encoding="utf-8")
    repository = CatalogRepository(
        repo_root,
        settings=config.AppSettings.from_environ({"SANDBOXSPEC_CONFIG": str(user_root)}),
    )
    return repository, user_root, project


def test_named_catalog_layer_provenance_and_order(repo_root: Path, tmp_path: Path) -> None:
    repository, user_root, project = _named_catalog_fixture(repo_root, tmp_path)
    entries = repository.list_named("templates", project)
    assert all(isinstance(entry, CatalogEntry) for entry in entries)
    assert [entry.name for entry in entries] == [
        "alpha",
        "base",
        "golang",
        "local",
        "python",
        "zeta",
    ]
    expected = {
        "alpha": ("user", None, (user_root / "templates/alpha.yaml").resolve()),
        "base": ("shipped", None, (repo_root / "config/templates/base.yaml").resolve()),
        "golang": ("shipped", None, (repo_root / "config/templates/golang.yaml").resolve()),
        "local": ("project", None, (project / ".sandbox/templates/local.yaml").resolve()),
        "python": ("user", "shipped", (user_root / "templates/python.yaml").resolve()),
        "zeta": ("user", None, (user_root / "templates/zeta.yaml").resolve()),
    }
    assert {entry.name: (entry.source, entry.replaces, entry.path) for entry in entries} == expected
    assert all(entry.kind == "templates" for entry in entries)

    with pytest.raises(ConfigError) as excinfo:
        repository.resolve_named_config("templates", "zeta", project_root=project)
    assert str(excinfo.value) == ("project-local template 'zeta' shadows catalog template 'zeta'")
