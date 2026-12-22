from __future__ import annotations

import json
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from sandboxspec.adapters import config_files
from sandboxspec.adapters.state_store import StateStore
from sandboxspec.domain.catalog import (
    BackupSpec,
    ConnectionSpec,
    PlatformSettingsSpec,
    PlatformSpec,
    ProfileRuleSpec,
    ProfileSpec,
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
from tests.fake_runner import FakeRunner, result
from tests.support import (
    load_project_context,
    project_config_hashes,
    provision_plan,
    repository,
    resolve_template,
)


def _runner() -> FakeRunner:
    def handler(argv: list[str], _kwargs: dict[str, object]):
        if argv[:3] == ["sbx", "env", "plan"]:
            return result(argv, stdout="ENVIRONMENT\n  Name: demo-api\n")
        if argv[:3] == ["sbx", "policy", "ls"]:
            return result(argv, stdout=json.dumps({"rules": []}))
        if argv[:2] == ["sbx", "ls"]:
            return result(argv, stdout="[]")
        return result(argv)

    return FakeRunner(handler)


def test_platform_and_profile_models_are_typed_and_frozen(repo_root: Path) -> None:
    platform = repository(repo_root).platform()
    assert isinstance(platform, PlatformSpec)
    assert platform.sbx.settings.set["feature.ssh"]["enabled"] is True
    assert platform.sbx.policy.preset == "deny-all"
    assert platform.security.assertions.sandbox["mountless"] is True
    assert platform.connection.guest_port == 49374
    assert platform.connection.host_port_range == (49375, 49474)
    assert platform.backup.retention_count == 3
    assert platform.backup.max_archive_gib == 5
    assert platform.to_dict()["backup"] == {"retention_count": 3, "max_archive_gib": 5}

    with pytest.raises(FrozenInstanceError):
        platform.backup.retention_count = 4  # type: ignore[misc]
    with pytest.raises(TypeError):
        platform.sbx.settings.set["new.key"] = 1  # type: ignore[index]

    profile = repository(repo_root).profile("opencode")
    assert isinstance(profile, ProfileSpec)
    assert profile.allow[0].destination == "opencode.ai:443"
    assert profile.allow[0].reason == "OpenCode service and model catalog"
    assert profile.allow[0].query is None
    assert profile.deny == ()
    assert profile.to_dict()["allow"][0]["destination"] == "opencode.ai:443"


def test_template_and_secret_models_are_typed(repo_root: Path) -> None:
    template = repository(repo_root).template("python")
    assert isinstance(template, TemplateSpec)
    assert template.description
    assert template.extends == ("base",)
    assert template.packages.apt == ("python3", "python3-pip", "python3-venv")
    assert template.checks[0].argv == ("python3", "--version")
    assert template.checks[0].echo is True
    assert template.recommended_profiles == ("python",)
    assert template.detect is not None
    assert template.detect.files == ("pyproject.toml", "setup.py", "requirements.txt")
    assert template.detect.priority == 10

    base = repository(repo_root).template("base")
    assert base.recipes[0].user == "root"
    assert base.recipes[0].reason
    assert base.detect is None
    assert base.to_dict()["recipes"][0]["user"] == "root"

    secrets = repository(repo_root).secrets_catalog()
    assert isinstance(secrets, SecretCatalog)
    local = secrets.entries["local-gateway-example"]
    assert isinstance(local, SecretCatalogEntry)
    assert local.service == "local-inference"
    assert local.source.mode == "interactive"
    assert local.allowed_projects == ("demo-api", "demo-go", "local-only")
    provider = secrets.get("provider-example")
    assert provider is not None
    assert provider.source.ref == "op://vault/item/api-key"
    assert secrets.to_dict()["catalog"]["provider-example"]["service"] == "anthropic"


def test_template_chain_uses_typed_checks_and_recipes(repo_root: Path) -> None:
    chain = resolve_template(repo_root, "golang")
    assert chain.order == ["base", "golang"]
    assert all(isinstance(check, TemplateCheckSpec) for check in chain.checks)
    assert all(isinstance(recipe, TemplateRecipeSpec) for recipe in chain.recipes)
    assert chain.checks[0].argv == ("vim", "--version")
    assert any("delve" in " ".join(recipe.argv) for recipe in chain.recipes)


def test_template_fingerprint_and_project_hashes_are_unchanged(
    repo_root: Path, tmp_path: Path
) -> None:
    chain = resolve_template(repo_root, "python")
    fingerprint = json.dumps(
        {
            "packages": chain.packages,
            "checks": [check.to_dict() for check in chain.checks],
            "recipes": [recipe.to_dict() for recipe in chain.recipes],
        },
        sort_keys=True,
    )
    assert config_files.file_sha256_str(fingerprint) == (
        "8d6cf5ccbcbccd1824bdacb513db9045edd31f36d0df51f0ea0365274ff1243c"
    )

    context = load_project_context(
        "demo-api",
        root=repo_root,
        state=StateStore(tmp_path / "state"),
        runner=_runner(),
    )
    hashes = project_config_hashes(context)
    assert hashes["template"] == (
        "8d6cf5ccbcbccd1824bdacb513db9045edd31f36d0df51f0ea0365274ff1243c"
    )
    plan = provision_plan(context)
    assert "Guest checks:" in plan.body
    assert "  - python3 --version" in plan.body


def test_platform_and_backup_model_invariants() -> None:
    with pytest.raises(ConfigError, match="reversed"):
        ConnectionSpec("managed-server", 49374, (50000, 49999))
    with pytest.raises(ConfigError, match="must contain two ports"):
        ConnectionSpec("managed-server", 49374, (49375,))
    with pytest.raises(ConfigError, match="must be one of"):
        ConnectionSpec("cloud", 49374, (49375, 49474))
    with pytest.raises(ConfigError, match="between 1024 and 65535"):
        ConnectionSpec("managed-server", 80, (49375, 49474))
    with pytest.raises(ConfigError, match="both set and unset"):
        PlatformSettingsSpec(set={"ssh.autoCreate": False}, unset=("ssh.autoCreate",))
    with pytest.raises(ConfigError, match="contains duplicates"):
        PlatformSettingsSpec(set={}, unset=("ssh.autoCreate", "ssh.autoCreate"))
    with pytest.raises(ConfigError, match="not a valid native setting name"):
        PlatformSettingsSpec(set={"bad key": False}, unset=())
    with pytest.raises(ConfigError, match="null is not supported"):
        PlatformSettingsSpec(set={"feature.flag": None}, unset=())
    with pytest.raises(ConfigError, match="between 1 and 50"):
        BackupSpec(0, 5)
    with pytest.raises(ConfigError, match="between 1 and 100"):
        BackupSpec(3, 101)


def test_root_specs_reject_invalid_schema_versions(repo_root: Path) -> None:
    platform = repository(repo_root).platform()
    with pytest.raises(ConfigError, match=r"platform\.schema_version must be 1"):
        PlatformSpec(
            schema_version=2,
            sbx=platform.sbx,
            security=platform.security,
            connection=platform.connection,
            backup=platform.backup,
        )
    with pytest.raises(ConfigError, match="profile schema_version must be 1"):
        ProfileSpec(schema_version=2, description="")
    with pytest.raises(ConfigError, match="template schema_version must be 1"):
        TemplateSpec(schema_version=2, description="")
    with pytest.raises(ConfigError, match=r"secrets\.schema_version must be 1"):
        SecretCatalog(schema_version=2)


def test_profile_rule_and_spec_invariants() -> None:
    with pytest.raises(ConfigError, match="broad wildcard"):
        ProfileRuleSpec(destination="*.example.com:443", decision="allow")
    with pytest.raises(ConfigError, match="explicit port"):
        ProfileRuleSpec(destination="example.com", decision="allow")
    deny_rule = ProfileRuleSpec(destination="opencode.ai:443", decision="deny")
    allow_rule = ProfileRuleSpec(destination="pypi.org:443", decision="allow")
    with pytest.raises(ConfigError, match="different decision"):
        ProfileSpec(schema_version=1, description="", allow=(deny_rule,))
    with pytest.raises(ConfigError, match="different decision"):
        ProfileSpec(schema_version=1, description="", deny=(allow_rule,))
    with pytest.raises(ConfigError, match="extends"):
        ProfileSpec(schema_version=1, description="", extends=("",))


def test_template_model_invariants() -> None:
    with pytest.raises(ConfigError, match="may not be empty"):
        TemplateDetectSpec(files=())
    with pytest.raises(ConfigError, match="contains duplicates"):
        TemplateDetectSpec(files=("Cargo.toml", "Cargo.toml"))
    with pytest.raises(ConfigError, match="recursive"):
        TemplateDetectSpec(files=("**/Cargo.toml",))
    with pytest.raises(ConfigError, match="between 0 and 1000"):
        TemplateDetectSpec(files=("go.mod",), priority=1001)
    with pytest.raises(ConfigError, match="may not be empty"):
        TemplateCheckSpec(argv=())
    with pytest.raises(ConfigError, match="invalid apt package"):
        TemplatePackagesSpec(apt=("-bad",))
    with pytest.raises(ConfigError, match="may not be empty"):
        TemplateRecipeSpec(argv=(), user="root")
    with pytest.raises(ConfigError, match="one of: agent, root"):
        TemplateRecipeSpec(argv=("echo",), user="nobody")


def test_secret_model_invariants() -> None:
    with pytest.raises(ConfigError, match="supported ref or interactive mode"):
        SecretSourceSpec()
    with pytest.raises(ConfigError, match="unsupported vault reference"):
        SecretSourceSpec(ref="https://example.com/key")
    source = SecretSourceSpec(mode="interactive")
    with pytest.raises(ConfigError, match="may not be empty"):
        SecretCatalogEntry(service="", source=source)
    with pytest.raises(ConfigError, match="must be a string"):
        SecretCatalogEntry(
            service="anthropic",
            source=source,
            allowed_projects=(3,),  # type: ignore[arg-type]
        )
    entry = SecretCatalogEntry(service="anthropic", source=source, allowed_projects=("demo-api",))
    with pytest.raises(ConfigError, match="invalid secret catalog name"):
        SecretCatalog(entries={"Bad_Name": entry})
    with pytest.raises(ConfigError, match="validated secret catalog entry"):
        SecretCatalog(entries={"valid-name": "not-an-entry"})  # type: ignore[dict-item]
