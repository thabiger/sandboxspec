"""File-backed catalog repository: layers, reference paths and typed spec loading.

The repository reads only the repository's trusted configuration envelope via
``adapters.config_files``; it never falls back to cloud state or shell
execution. Layer precedence and path containment are preserved exactly.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import cast

from sandboxspec.adapters import config_files
from sandboxspec.domain import values
from sandboxspec.domain.catalog import (
    BackupSpec,
    CatalogEntry,
    CatalogLayer,
    CatalogSettings,
    ConnectionSpec,
    PlatformAssertionsSpec,
    PlatformPolicySpec,
    PlatformSbxAssertionsSpec,
    PlatformSbxSpec,
    PlatformSecuritySpec,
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
from sandboxspec.domain.values import workspace_config_dir


def _rule_spec(rule: object, where: str, decision: str) -> ProfileRuleSpec:
    normalized = values.validate_rule(rule, where, decision=decision, allow_template=True)
    query = normalized.get("query")
    return ProfileRuleSpec(
        destination=cast("str", normalized["destination"]),
        decision=decision,
        reason=cast("str | None", normalized.get("reason")),
        protocol=cast("str | None", normalized.get("protocol")),
        method=cast("str | None", normalized.get("method")),
        path=cast("str | None", normalized.get("path")),
        query=None if query is None else cast("Mapping[str, str]", query),
    )


def _parse_string_list(value: object, where: str) -> tuple[str, ...]:
    items = values._list(value, where)
    return tuple(values._str(item, f"{where}[{index}]") for index, item in enumerate(items))


def _parse_profile_rules(
    raw_block: object, reference: str, decision: str
) -> tuple[ProfileRuleSpec, ...]:
    block = values._mapping(
        raw_block,
        f"profile {reference}.sbx.policy.{decision}",
        allowed={"network"},
    )
    rules = values._list(
        block.get("network", []), f"profile {reference}.sbx.policy.{decision}.network"
    )
    return tuple(
        _rule_spec(rule, f"profile {reference}.{decision}[{index}]", decision)
        for index, rule in enumerate(rules)
    )


def _parse_profile(raw: object, reference: str) -> ProfileSpec:
    allowed = {"schema_version", "description", "extends", "sbx"}
    profile = values._mapping(raw, f"profile {reference}", allowed=allowed)
    if profile.get("schema_version") != 1:
        raise ConfigError(f"profile {reference}: schema_version must be 1")
    description = values._str(
        profile.get("description", ""), f"profile {reference}.description", allow_empty=True
    )
    extends = _parse_string_list(profile.get("extends", []), f"profile {reference}.extends")
    sbx = values._mapping(profile.get("sbx", {}), f"profile {reference}.sbx", allowed={"policy"})
    policy = values._mapping(
        sbx.get("policy", {}), f"profile {reference}.sbx.policy", allowed={"allow", "deny"}
    )
    allow = _parse_profile_rules(policy.get("allow", {}), reference, "allow")
    deny = _parse_profile_rules(policy.get("deny", {}), reference, "deny")
    return ProfileSpec(
        schema_version=1,
        description=description,
        extends=extends,
        allow=allow,
        deny=deny,
    )


def _parse_template_argv(value: object, where: str) -> tuple[str, ...]:
    argv = values._list(value, where)
    if not argv:
        raise ConfigError(f"{where} may not be empty")
    return tuple(values._str(arg, f"{where}[{index}]") for index, arg in enumerate(argv))


def _parse_template_detect(
    template: Mapping[str, object], reference: str
) -> TemplateDetectSpec | None:
    if "detect" not in template:
        return None
    block = values._mapping(
        template["detect"], f"template {reference}.detect", allowed={"files", "priority"}
    )
    files = values._list(block.get("files"), f"template {reference}.detect.files")
    if not files:
        raise ConfigError(f"template {reference}.detect.files may not be empty")
    normalized = [
        values.validate_detect_pattern(item, f"template {reference}.detect.files[{index}]")
        for index, item in enumerate(files)
    ]
    if len(set(normalized)) != len(normalized):
        raise ConfigError(f"template {reference}.detect.files contains duplicates")
    priority = values._int(
        block.get("priority", 0),
        f"template {reference}.detect.priority",
        minimum=0,
        maximum=1000,
    )
    return TemplateDetectSpec(files=tuple(normalized), priority=priority)


def _parse_template_packages(
    template: Mapping[str, object], reference: str
) -> TemplatePackagesSpec:
    packages = values._mapping(
        template.get("packages", {}), f"template {reference}.packages", allowed={"apt"}
    )
    apt = values._list(packages.get("apt", []), f"template {reference}.packages.apt")
    apt_names: list[str] = []
    for index, package in enumerate(apt):
        name = values._str(package, f"template {reference}.packages.apt[{index}]")
        if not values.PACKAGE_RE.fullmatch(name) or name.startswith("-"):
            raise ConfigError(f"invalid apt package name in {reference}: {name!r}")
        apt_names.append(name)
    return TemplatePackagesSpec(apt=tuple(apt_names))


def _parse_template_check(raw: object, reference: str, index: int) -> TemplateCheckSpec:
    item = values._mapping(raw, f"template {reference}.checks[{index}]", allowed={"argv", "echo"})
    argv = _parse_template_argv(item.get("argv"), f"template {reference}.checks[{index}].argv")
    return TemplateCheckSpec(argv=argv, echo=bool(item.get("echo", True)))


def _parse_template_checks(
    template: Mapping[str, object], reference: str
) -> tuple[TemplateCheckSpec, ...]:
    checks = values._list(template.get("checks", []), f"template {reference}.checks")
    return tuple(
        _parse_template_check(check, reference, index) for index, check in enumerate(checks)
    )


def _parse_template_recipe(raw: object, reference: str, index: int) -> TemplateRecipeSpec:
    item = values._mapping(
        raw,
        f"template {reference}.recipes[{index}]",
        allowed={"argv", "user", "reason"},
    )
    argv = _parse_template_argv(item.get("argv"), f"template {reference}.recipes[{index}].argv")
    user = values._enum(
        item.get("user", "agent"),
        f"template {reference}.recipes[{index}].user",
        {"agent", "root"},
    )
    reason = values._str(
        item.get("reason", "trusted guest recipe"),
        f"template {reference}.recipes[{index}].reason",
    )
    return TemplateRecipeSpec(argv=argv, user=user, reason=reason)


def _parse_template_recipes(
    template: Mapping[str, object], reference: str
) -> tuple[TemplateRecipeSpec, ...]:
    recipes = values._list(template.get("recipes", []), f"template {reference}.recipes")
    return tuple(
        _parse_template_recipe(recipe, reference, index) for index, recipe in enumerate(recipes)
    )


def _parse_template(raw: object, reference: str) -> TemplateSpec:
    allowed = {
        "schema_version",
        "description",
        "extends",
        "packages",
        "checks",
        "recommended_profiles",
        "recipes",
        "detect",
    }
    template = values._mapping(raw, f"template {reference}", allowed=allowed)
    if template.get("schema_version") != 1:
        raise ConfigError(f"template {reference}: schema_version must be 1")
    description = values._str(
        template.get("description", ""), f"template {reference}.description", allow_empty=True
    )
    detect = _parse_template_detect(template, reference)
    extends = _parse_string_list(template.get("extends", []), f"template {reference}.extends")
    packages = _parse_template_packages(template, reference)
    checks = _parse_template_checks(template, reference)
    recommended = _parse_string_list(
        template.get("recommended_profiles", []),
        f"template {reference}.recommended_profiles",
    )
    recipes = _parse_template_recipes(template, reference)
    return TemplateSpec(
        schema_version=1,
        description=description,
        extends=extends,
        packages=packages,
        checks=checks,
        recommended_profiles=recommended,
        recipes=recipes,
        detect=detect,
    )


def _parse_platform_settings(raw: object) -> PlatformSettingsSpec:
    sbx_settings = values._mapping(raw, "platform.sbx.settings", allowed={"set", "unset"})
    set_values = values._mapping(sbx_settings.get("set", {}), "platform.sbx.settings.set")
    normalized_set: dict[str, object] = {}
    for key, value in set_values.items():
        normalized_key = values.validate_setting_key(key, "platform.sbx.settings.set key")
        values.validate_native_value(value, f"platform.sbx.settings.set.{normalized_key}")
        normalized_set[normalized_key] = value
    unset_values = values._list(sbx_settings.get("unset", []), "platform.sbx.settings.unset")
    normalized_unset = [
        values.validate_setting_key(cast("str", key), f"platform.sbx.settings.unset[{index}]")
        for index, key in enumerate(unset_values)
    ]
    return PlatformSettingsSpec(set=normalized_set, unset=tuple(normalized_unset))


def _parse_platform_sbx(raw: object) -> PlatformSbxSpec:
    sbx = values._mapping(raw, "platform.sbx", allowed={"settings", "policy"})
    settings = _parse_platform_settings(sbx.get("settings"))
    policy = values._mapping(sbx.get("policy", {}), "platform.sbx.policy", allowed={"preset"})
    preset = "deny-all"
    if "preset" in policy:
        preset = values._enum(
            policy["preset"],
            "platform.sbx.policy.preset",
            {"deny-all", "balanced", "allow-all"},
        )
    return PlatformSbxSpec(settings=settings, policy=PlatformPolicySpec(preset=preset))


def _parse_platform_sbx_assertions(raw: object) -> PlatformSbxAssertionsSpec:
    sbx_assertions = values._mapping(raw, "platform.security.assertions.sbx", allowed={"settings"})
    setting_assertions = values._mapping(
        sbx_assertions.get("settings", {}),
        "platform.security.assertions.sbx.settings",
    )
    normalized: dict[str, object] = {}
    for key, value in setting_assertions.items():
        normalized_key = values.validate_setting_key(key, "assertion setting key")
        values.validate_native_value(value, f"assertion.{normalized_key}")
        normalized[normalized_key] = value
    return PlatformSbxAssertionsSpec(settings=normalized)


def _parse_platform_sandbox_assertions(raw: object) -> Mapping[str, bool]:
    sandbox_assertions = values._mapping(raw, "platform.security.assertions.sandbox")
    normalized: dict[str, bool] = {}
    for key, value in sandbox_assertions.items():
        normalized[key] = values._bool(value, f"platform.security.assertions.sandbox.{key}")
    return normalized


def _parse_platform_security(raw: object) -> PlatformSecuritySpec:
    security = values._mapping(raw, "platform.security", allowed={"assertions"})
    assertions = values._mapping(
        security.get("assertions"),
        "platform.security.assertions",
        allowed={"sbx", "sandbox"},
    )
    sbx_assertions = _parse_platform_sbx_assertions(assertions.get("sbx", {}))
    sandbox_assertions = _parse_platform_sandbox_assertions(assertions.get("sandbox", {}))
    return PlatformSecuritySpec(
        assertions=PlatformAssertionsSpec(sbx=sbx_assertions, sandbox=sandbox_assertions)
    )


def _parse_platform_connection(raw: object) -> ConnectionSpec:
    connection = values._mapping(
        raw,
        "platform.connection",
        allowed={"strategy", "guest_port", "host_port_range"},
    )
    strategy = values._enum(
        connection.get("strategy"),
        "platform.connection.strategy",
        {"managed-server", "desktop-ssh"},
    )
    guest_port = values._int(
        connection.get("guest_port"),
        "platform.connection.guest_port",
        minimum=1024,
        maximum=65535,
    )
    port_range = values._list(
        connection.get("host_port_range"), "platform.connection.host_port_range"
    )
    if len(port_range) != values.HOST_PORT_RANGE_SIZE:
        raise ConfigError("platform.connection.host_port_range must contain two ports")
    low = values.validate_host_port(port_range[0], "platform.connection.host_port_range[0]")
    high = values.validate_host_port(port_range[1], "platform.connection.host_port_range[1]")
    if low > high:
        raise ConfigError("platform.connection.host_port_range is reversed")
    return ConnectionSpec(strategy=strategy, guest_port=guest_port, host_port_range=(low, high))


def _parse_platform_backup(raw: object) -> BackupSpec:
    backup = values._mapping(raw, "platform.backup", allowed={"retention_count", "max_archive_gib"})
    retention_count = values._int(
        backup.get("retention_count"),
        "platform.backup.retention_count",
        minimum=1,
        maximum=50,
    )
    max_archive_gib = values._int(
        backup.get("max_archive_gib"),
        "platform.backup.max_archive_gib",
        minimum=1,
        maximum=100,
    )
    return BackupSpec(retention_count=retention_count, max_archive_gib=max_archive_gib)


def _parse_platform(raw: object) -> PlatformSpec:
    if isinstance(raw, dict) and "inference" in raw:
        raise ConfigError(
            "platform.inference was removed; declare inference.local.endpoint in "
            ".sandbox/sandbox.yaml and re-seed the host config with "
            "`sandboxspec config init --force`"
        )
    platform = values._mapping(
        raw,
        "platform",
        allowed={"schema_version", "sbx", "security", "connection", "backup"},
    )
    if platform.get("schema_version") != 1:
        raise ConfigError("platform.schema_version must be 1")
    sbx = _parse_platform_sbx(platform.get("sbx"))
    security = _parse_platform_security(platform.get("security"))
    connection = _parse_platform_connection(platform.get("connection"))
    backup = _parse_platform_backup(platform.get("backup"))
    return PlatformSpec(
        schema_version=1,
        sbx=sbx,
        security=security,
        connection=connection,
        backup=backup,
    )


def _parse_secret_source(raw: object, key: str) -> SecretSourceSpec:
    source = values._mapping(raw, f"secrets.catalog.{key}.source", allowed={"ref", "mode"})
    if "ref" in source:
        ref = values._str(source["ref"], f"secrets.catalog.{key}.source.ref")
        if not ref.startswith(("op://", "awssm://")):
            raise ConfigError(f"unsupported vault reference in {key}: {ref}")
        return SecretSourceSpec(ref=ref, mode=cast("str | None", source.get("mode")))
    if source.get("mode") != "interactive":
        raise ConfigError(
            f"secrets.catalog.{key}.source must use a supported ref or interactive mode"
        )
    return SecretSourceSpec(mode="interactive")


def _parse_secret_projects(raw: object, key: str) -> tuple[str, ...]:
    projects = values._list(raw, f"secrets.catalog.{key}.allowed_projects")
    normalized: list[str] = []
    for index, project in enumerate(projects):
        normalized.append(
            values.validate_project_name(
                project, f"secrets.catalog.{key}.allowed_projects[{index}]"
            )
        )
    return tuple(normalized)


def _parse_secret_entry(name: object, entry: object) -> tuple[str, SecretCatalogEntry]:
    key = values._str(name, "secrets.catalog key")
    if not values.PROFILE_NAME_RE.fullmatch(key):
        raise ConfigError(f"invalid secret catalog name: {key!r}")
    item = values._mapping(
        entry,
        f"secrets.catalog.{key}",
        allowed={"service", "source", "allowed_projects"},
    )
    service = values._str(item.get("service"), f"secrets.catalog.{key}.service")
    source = _parse_secret_source(item.get("source"), key)
    projects = _parse_secret_projects(item.get("allowed_projects", []), key)
    return key, SecretCatalogEntry(service=service, source=source, allowed_projects=projects)


def _parse_secrets_catalog(raw: object) -> SecretCatalog:
    catalog = values._mapping(raw, "secrets", allowed={"schema_version", "catalog"})
    if catalog.get("schema_version") != 1:
        raise ConfigError("secrets.schema_version must be 1")
    entries_raw = values._mapping(catalog.get("catalog", {}), "secrets.catalog")
    entries: dict[str, SecretCatalogEntry] = {}
    for name, entry in entries_raw.items():
        key, parsed = _parse_secret_entry(name, entry)
        entries[key] = parsed
    return SecretCatalog(schema_version=1, entries=entries)


class CatalogRepository:
    """File-backed catalog adapter preserving layer precedence and path rules."""

    def __init__(self, repo_root: str | Path, *, settings: CatalogSettings) -> None:
        """Create a repository bound to a catalog root and settings snapshot."""
        self._repo_root = Path(repo_root)
        self._settings = settings

    def _catalog_layers(
        self,
        *,
        project_root: str | Path | None = None,
        include_project: bool = True,
    ) -> list[CatalogLayer]:
        layers = [
            CatalogLayer("shipped", self._repo_root / "config"),
            CatalogLayer("user", self._settings.user_config_root()),
        ]
        if include_project and project_root is not None:
            layers.append(CatalogLayer("project", workspace_config_dir(project_root)))
        return layers

    def _layer_file(
        self,
        layer: CatalogLayer,
        relative: str,
        *,
        allowed_suffixes: tuple[str, ...] | None = None,
    ) -> Path | None:
        root = layer.root
        if not root.exists() and not root.is_symlink():
            return None
        if not root.is_dir():
            raise ConfigError(f"{layer.source} configuration root is not a directory: {root}")
        candidate = config_files.resolve_repo_path(
            root,
            relative,
            must_exist=False,
            allowed_suffixes=allowed_suffixes,
        )
        if candidate.is_file():
            return candidate
        raw = root / relative
        if raw.exists() or raw.is_symlink():
            raise ConfigError(f"{layer.source} configuration path is not a file: {relative}")
        return None

    def _effective_catalog_file(
        self,
        relative: str,
        *,
        allowed_suffixes: tuple[str, ...] | None = None,
    ) -> Path | None:
        for layer in reversed(self._catalog_layers(include_project=False)):
            found = self._layer_file(layer, relative, allowed_suffixes=allowed_suffixes)
            if found is not None:
                return found
        return None

    def _catalog_reference_path(
        self,
        relative: str,
        *,
        must_exist: bool,
        allowed_suffixes: tuple[str, ...] | None = None,
    ) -> Path:
        found = self._effective_catalog_file(relative, allowed_suffixes=allowed_suffixes)
        if found is not None:
            return found
        return config_files.resolve_repo_path(
            self._repo_root / "config",
            relative,
            must_exist=must_exist,
            allowed_suffixes=allowed_suffixes,
        )

    def platform_config_path(self) -> Path:
        """Return the effective platform configuration path."""
        override = self._effective_catalog_file("platform.yaml", allowed_suffixes=(".yaml", ".yml"))
        if override is not None:
            return override
        return config_files.resolve_repo_path(
            self._repo_root / "config",
            "platform.yaml",
            allowed_suffixes=(".yaml", ".yml"),
        )

    def catalog_reference_exists(
        self,
        relative: str,
        *,
        allowed_suffixes: tuple[str, ...] | None = None,
    ) -> bool:
        """Return whether a catalog-relative file exists in shipped or user layers."""
        return self._effective_catalog_file(relative, allowed_suffixes=allowed_suffixes) is not None

    def resolve_reference(
        self,
        reference: str,
        *,
        project_root: str | Path | None = None,
        must_exist: bool = True,
        allowed_suffixes: tuple[str, ...] | None = None,
    ) -> Path:
        """Resolve a catalog or project-local reference without escaping its root."""
        if project_root is not None:
            if isinstance(reference, str) and reference.startswith(values.CATALOG_PREFIX):
                relative = reference[len(values.CATALOG_PREFIX) :]
                return self._catalog_reference_path(
                    relative,
                    must_exist=must_exist,
                    allowed_suffixes=allowed_suffixes,
                )
            return config_files.resolve_repo_path(
                workspace_config_dir(project_root),
                reference,
                must_exist=must_exist,
                allowed_suffixes=allowed_suffixes,
            )
        if isinstance(reference, str) and reference.startswith("config/"):
            return self._catalog_reference_path(
                reference[len("config/") :],
                must_exist=must_exist,
                allowed_suffixes=allowed_suffixes,
            )
        return config_files.resolve_repo_path(
            self._repo_root,
            reference,
            must_exist=must_exist,
            allowed_suffixes=allowed_suffixes,
        )

    def _named_catalog_paths(self, relative: str) -> tuple[Path | None, Path | None, Path | None]:
        layers = self._catalog_layers(include_project=False)
        shipped_path = self._layer_file(layers[0], relative, allowed_suffixes=(".yaml",))
        user_path = self._layer_file(layers[1], relative, allowed_suffixes=(".yaml",))
        effective = user_path if user_path is not None else shipped_path
        return shipped_path, user_path, effective

    def _require_named_entry(self, singular: str, name: str, effective: Path | None) -> Path:
        if effective is None:
            raise ConfigError(f"{singular} not found: {name}")
        return effective

    def _project_named_path(self, project_root: str | Path, relative: str) -> Path | None:
        local_root = workspace_config_dir(project_root)
        local_candidate = local_root / relative
        if not local_candidate.exists() and not local_candidate.is_symlink():
            return None
        return config_files.resolve_repo_path(local_root, relative, allowed_suffixes=(".yaml",))

    def resolve_named_config(
        self,
        kind: str,
        name: str,
        *,
        project_root: str | Path | None = None,
    ) -> Path:
        """Resolve a named profile or template from catalog or project-local config."""
        if kind not in values.NAMED_CONFIG_KINDS:
            raise ConfigError(f"unsupported named configuration kind: {kind!r}")
        singular = kind[:-1]
        if not isinstance(name, str) or not values.PROFILE_NAME_RE.fullmatch(name):
            raise ConfigError(f"invalid {singular} name: {name!r}")
        relative = f"{kind}/{name}.yaml"
        _shipped, _user, effective = self._named_catalog_paths(relative)
        if project_root is None:
            return self._require_named_entry(singular, name, effective)
        local_path = self._project_named_path(project_root, relative)
        if local_path is not None:
            if effective is not None:
                raise ConfigError(
                    f"project-local {singular} {name!r} shadows catalog {singular} {name!r}"
                )
            return local_path
        return self._require_named_entry(singular, name, effective)

    def _named_directory(self, layer: CatalogLayer, kind: str) -> Path | None:
        root = layer.root
        if not root.exists() and not root.is_symlink():
            return None
        if not root.is_dir():
            raise ConfigError(f"{layer.source} configuration root is not a directory: {root}")
        directory = root / kind
        if not directory.exists() and not directory.is_symlink():
            return None
        resolved_directory = directory.resolve()
        if not resolved_directory.is_relative_to(root.resolve()):
            raise ConfigError(f"{layer.source} {kind} directory escapes the reviewed root: {kind}")
        if not resolved_directory.is_dir():
            raise ConfigError(f"{layer.source} {kind} path is not a directory: {kind}")
        return directory

    def _named_candidate(
        self, layer: CatalogLayer, kind: str, candidate: Path
    ) -> tuple[str, Path] | None:
        if candidate.suffix != ".yaml" or not values.PROFILE_NAME_RE.fullmatch(candidate.stem):
            return None
        if not candidate.is_file() and not candidate.is_symlink():
            return None
        resolved = config_files.resolve_repo_path(
            layer.root, f"{kind}/{candidate.name}", allowed_suffixes=(".yaml",)
        )
        if not resolved.is_file():
            raise ConfigError(
                f"{layer.source} configuration path is not a file: {kind}/{candidate.name}"
            )
        return candidate.stem, resolved

    def _collect_named_layer(
        self,
        layer: CatalogLayer,
        kind: str,
        effective: dict[str, CatalogEntry],
    ) -> None:
        directory = self._named_directory(layer, kind)
        if directory is None:
            return
        for candidate in sorted(directory.iterdir(), key=lambda item: item.name):
            found = self._named_candidate(layer, kind, candidate)
            if found is None:
                continue
            name, resolved = found
            previous = effective.get(name)
            if layer.source == "project" and previous is not None:
                continue
            replaces = None if layer.source == "project" or previous is None else previous.source
            effective[name] = CatalogEntry(kind, name, resolved, layer.source, replaces)

    def list_named(self, kind: str, project_root: str | Path | None = None) -> list[CatalogEntry]:
        """List effective named profiles or templates with layer provenance."""
        if kind not in values.NAMED_CONFIG_KINDS:
            raise ConfigError(f"unsupported named configuration kind: {kind!r}")
        effective: dict[str, CatalogEntry] = {}
        for layer in self._catalog_layers(project_root=project_root, include_project=True):
            self._collect_named_layer(layer, kind, effective)
        return [effective[name] for name in sorted(effective)]

    def platform(self) -> PlatformSpec:
        """Load and validate the typed platform baseline specification."""
        raw = config_files.load_yaml(self.platform_config_path())
        return _parse_platform(raw)

    def _profile_path(self, reference: str, project_root: str | Path | None) -> Path:
        if reference.endswith((".yaml", ".yml")) or "/" in reference:
            return self.resolve_reference(
                reference,
                project_root=project_root,
                allowed_suffixes=(".yaml", ".yml"),
            )
        return self.resolve_named_config("profiles", reference, project_root=project_root)

    def profile(self, reference: str, project_root: str | Path | None = None) -> ProfileSpec:
        """Load and validate a typed network profile by name or reference."""
        raw = config_files.load_yaml(self._profile_path(reference, project_root))
        return _parse_profile(raw, reference)

    def _template_path(self, reference: str, project_root: str | Path | None) -> Path:
        if reference.endswith((".yaml", ".yml")) or "/" in reference:
            return self.resolve_reference(
                reference,
                project_root=project_root,
                allowed_suffixes=(".yaml", ".yml"),
            )
        return self.resolve_named_config("templates", reference, project_root=project_root)

    def template(self, reference: str, project_root: str | Path | None = None) -> TemplateSpec:
        """Load and validate a typed guest template by name or reference."""
        raw = config_files.load_yaml(self._template_path(reference, project_root))
        return _parse_template(raw, reference)

    def secrets_catalog(self) -> SecretCatalog:
        """Load and validate typed secret catalog metadata without values."""
        override = self._effective_catalog_file(
            "secrets.example.yaml", allowed_suffixes=(".yaml", ".yml")
        )
        if override is not None:
            path = override
        else:
            path = self._repo_root / "config/secrets.example.yaml"
            if not path.is_file():
                raise ConfigError("config/secrets.example.yaml is missing")
        raw = config_files.load_yaml(path)
        return _parse_secrets_catalog(raw)
