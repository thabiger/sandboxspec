"""Typed catalog models and constructor invariants for trusted configuration.

These frozen records represent validated platform, profile, template and secret
catalog data. Parsing untrusted YAML happens in the catalog repository adapter;
constructors re-validate structural invariants and preserve the existing
configuration error messages.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Protocol, cast

from sandboxspec.domain import values
from sandboxspec.domain.errors import ConfigError
from sandboxspec.domain.operations import RuleTemplateMode


class CatalogSettings(Protocol):
    """Minimal settings surface required to locate the user catalog overlay."""

    def user_config_root(self) -> Path:
        """Return the user configuration overlay directory."""


@dataclass(frozen=True)
class CatalogLayer:
    """One ordered catalog source root."""

    source: str
    root: Path


@dataclass(frozen=True)
class CatalogEntry:
    """An effective named catalog entry and its provenance."""

    kind: str
    name: str
    path: Path
    source: str
    replaces: str | None = None


def _frozen_mapping(mapping: Mapping[str, object]) -> Mapping[str, object]:
    return MappingProxyType(dict(mapping))


def _frozen_bool_mapping(mapping: Mapping[str, bool]) -> Mapping[str, bool]:
    return MappingProxyType(dict(mapping))


def _frozen_str_mapping(mapping: Mapping[str, str]) -> Mapping[str, str]:
    return MappingProxyType(dict(mapping))


@dataclass(frozen=True)
class PlatformSettingsSpec:
    """Validated platform setting declarations to set and unset."""

    set: Mapping[str, object]
    unset: tuple[str, ...]

    def __post_init__(self) -> None:
        normalized_set: dict[str, object] = {}
        for key, value in self.set.items():
            normalized_key = values.validate_setting_key(key, "platform.sbx.settings.set key")
            values.validate_native_value(value, f"platform.sbx.settings.set.{normalized_key}")
            normalized_set[normalized_key] = value
        normalized_unset: list[str] = []
        for index, key in enumerate(self.unset):
            normalized_unset.append(
                values.validate_setting_key(key, f"platform.sbx.settings.unset[{index}]")
            )
        if len(set(normalized_unset)) != len(normalized_unset):
            raise ConfigError("platform.sbx.settings.unset contains duplicates")
        both = sorted(set(normalized_set) & set(normalized_unset))
        if both:
            raise ConfigError(f"settings may not be both set and unset: {', '.join(both)}")
        object.__setattr__(self, "set", _frozen_mapping(normalized_set))
        object.__setattr__(self, "unset", tuple(normalized_unset))

    def to_dict(self) -> dict[str, object]:
        """Return the legacy platform settings mapping."""
        return {"set": dict(self.set), "unset": list(self.unset)}


@dataclass(frozen=True)
class PlatformPolicySpec:
    """Validated platform native policy preset declaration."""

    preset: str = "deny-all"

    def __post_init__(self) -> None:
        preset = values._enum(
            self.preset, "platform.sbx.policy.preset", {"deny-all", "balanced", "allow-all"}
        )
        object.__setattr__(self, "preset", preset)

    def to_dict(self) -> dict[str, object]:
        """Return the legacy platform policy mapping."""
        return {"preset": self.preset}


@dataclass(frozen=True)
class PlatformSbxSpec:
    """Validated platform sbx settings and policy declarations."""

    settings: PlatformSettingsSpec
    policy: PlatformPolicySpec

    def to_dict(self) -> dict[str, object]:
        """Return the legacy platform sbx mapping."""
        return {"settings": self.settings.to_dict(), "policy": self.policy.to_dict()}


@dataclass(frozen=True)
class PlatformSbxAssertionsSpec:
    """Validated expected native setting values asserted by the platform."""

    settings: Mapping[str, object]

    def __post_init__(self) -> None:
        normalized: dict[str, object] = {}
        for key, value in self.settings.items():
            normalized_key = values.validate_setting_key(key, "assertion setting key")
            values.validate_native_value(value, f"assertion.{normalized_key}")
            normalized[normalized_key] = value
        object.__setattr__(self, "settings", _frozen_mapping(normalized))

    def to_dict(self) -> dict[str, object]:
        """Return the legacy assertion settings mapping."""
        return {"settings": dict(self.settings)}


@dataclass(frozen=True)
class PlatformAssertionsSpec:
    """Validated platform setting and sandbox assertion declarations."""

    sbx: PlatformSbxAssertionsSpec
    sandbox: Mapping[str, bool]

    def __post_init__(self) -> None:
        normalized_sandbox: dict[str, bool] = {}
        for key, value in self.sandbox.items():
            normalized_key = values._str(
                key, "platform.security.assertions.sandbox key", allow_empty=True
            )
            normalized_value = values._bool(
                value, f"platform.security.assertions.sandbox.{normalized_key}"
            )
            normalized_sandbox[normalized_key] = normalized_value
        object.__setattr__(self, "sandbox", _frozen_bool_mapping(normalized_sandbox))

    def to_dict(self) -> dict[str, object]:
        """Return the legacy platform assertions mapping."""
        return {"sbx": self.sbx.to_dict(), "sandbox": dict(self.sandbox)}


@dataclass(frozen=True)
class PlatformSecuritySpec:
    """Validated platform security assertion declarations."""

    assertions: PlatformAssertionsSpec

    def to_dict(self) -> dict[str, object]:
        """Return the legacy platform security mapping."""
        return {"assertions": self.assertions.to_dict()}


@dataclass(frozen=True)
class ConnectionSpec:
    """Validated platform connection strategy and loopback port range."""

    strategy: str
    guest_port: int
    host_port_range: tuple[int, int]

    def __post_init__(self) -> None:
        strategy = values._enum(
            self.strategy,
            "platform.connection.strategy",
            {"managed-server", "desktop-ssh"},
        )
        guest_port = values._int(
            self.guest_port,
            "platform.connection.guest_port",
            minimum=1024,
            maximum=65535,
        )
        port_range = self.host_port_range
        if not isinstance(port_range, (list, tuple)):
            raise ConfigError("platform.connection.host_port_range must be a list")
        if len(port_range) != values.HOST_PORT_RANGE_SIZE:
            raise ConfigError("platform.connection.host_port_range must contain two ports")
        low = values.validate_host_port(port_range[0], "platform.connection.host_port_range[0]")
        high = values.validate_host_port(port_range[1], "platform.connection.host_port_range[1]")
        if low > high:
            raise ConfigError("platform.connection.host_port_range is reversed")
        object.__setattr__(self, "strategy", strategy)
        object.__setattr__(self, "guest_port", guest_port)
        object.__setattr__(self, "host_port_range", (low, high))

    def to_dict(self) -> dict[str, object]:
        """Return the legacy platform connection mapping."""
        low, high = self.host_port_range
        return {
            "strategy": self.strategy,
            "guest_port": self.guest_port,
            "host_port_range": [low, high],
        }


@dataclass(frozen=True)
class BackupSpec:
    """Validated platform backup retention and archive limits."""

    retention_count: int
    max_archive_gib: int

    def __post_init__(self) -> None:
        retention_count = values._int(
            self.retention_count,
            "platform.backup.retention_count",
            minimum=1,
            maximum=50,
        )
        max_archive_gib = values._int(
            self.max_archive_gib,
            "platform.backup.max_archive_gib",
            minimum=1,
            maximum=100,
        )
        object.__setattr__(self, "retention_count", retention_count)
        object.__setattr__(self, "max_archive_gib", max_archive_gib)

    def to_dict(self) -> dict[str, object]:
        """Return the legacy platform backup mapping."""
        return {
            "retention_count": self.retention_count,
            "max_archive_gib": self.max_archive_gib,
        }


@dataclass(frozen=True)
class PlatformSpec:
    """Validated trusted platform configuration."""

    schema_version: int
    sbx: PlatformSbxSpec
    security: PlatformSecuritySpec
    connection: ConnectionSpec
    backup: BackupSpec

    def __post_init__(self) -> None:
        if self.schema_version != 1:
            raise ConfigError("platform.schema_version must be 1")

    def to_dict(self) -> dict[str, object]:
        """Return the legacy platform mapping representation."""
        return {
            "schema_version": 1,
            "sbx": self.sbx.to_dict(),
            "security": self.security.to_dict(),
            "connection": self.connection.to_dict(),
            "backup": self.backup.to_dict(),
        }


_PROFILE_RULE_OPTIONAL_FIELDS = ("reason", "protocol", "method", "path")


def _rule_query_value(query: object, *, raw: bool) -> object:
    if raw and not isinstance(query, Mapping):
        return query
    return dict(cast("Mapping[str, str]", query))


def _profile_rule_mapping(rule: ProfileRuleSpec, *, raw_query: bool) -> dict[str, object]:
    result: dict[str, object] = {"destination": rule.destination}
    for name in _PROFILE_RULE_OPTIONAL_FIELDS:
        value = getattr(rule, name)
        if value is not None:
            result[name] = value
    if rule.query is not None:
        result["query"] = _rule_query_value(rule.query, raw=raw_query)
    return result


@dataclass(frozen=True)
class ProfileRuleSpec:
    """One validated network rule declared by a profile."""

    destination: str
    decision: str = "allow"
    reason: str | None = None
    protocol: str | None = None
    method: str | None = None
    path: str | None = None
    query: Mapping[str, str] | None = None

    def _raw_mapping(self) -> dict[str, object]:
        return _profile_rule_mapping(self, raw_query=True)

    def __post_init__(self) -> None:
        if self.decision not in {"allow", "deny"}:
            raise ConfigError("network rule decision must be allow or deny")
        validated = values.validate_rule(
            self._raw_mapping(),
            "network rule",
            decision=self.decision,
            template_mode=RuleTemplateMode.ALLOWED,
        )
        object.__setattr__(self, "destination", cast("str", validated["destination"]))
        object.__setattr__(self, "reason", _optional_str(validated.get("reason")))
        object.__setattr__(self, "protocol", _optional_str(validated.get("protocol")))
        object.__setattr__(self, "method", _optional_str(validated.get("method")))
        object.__setattr__(self, "path", _optional_str(validated.get("path")))
        query = validated.get("query")
        object.__setattr__(
            self,
            "query",
            None if query is None else _frozen_str_mapping(cast("Mapping[str, str]", query)),
        )

    def to_dict(self) -> dict[str, object]:
        """Return the legacy normalized rule mapping without the decision."""
        return _profile_rule_mapping(self, raw_query=False)


def _optional_str(value: object) -> str | None:
    return None if value is None else cast("str", value)


def _validate_profile_extends(extends: Sequence[str]) -> tuple[str, ...]:
    return tuple(
        values._str(item, f"profile.extends[{index}]") for index, item in enumerate(extends)
    )


def _validate_profile_rules(
    rules: Sequence[ProfileRuleSpec], decision: str
) -> tuple[ProfileRuleSpec, ...]:
    for rule in rules:
        if not isinstance(rule, ProfileRuleSpec):
            raise ConfigError(f"profile.{decision} must contain validated network rules")
        if rule.decision != decision:
            raise ConfigError(f"profile.{decision} contains a rule with a different decision")
    return tuple(rules)


@dataclass(frozen=True)
class ProfileSpec:
    """Validated network profile and its extends rules."""

    schema_version: int
    description: str
    extends: tuple[str, ...] = ()
    allow: tuple[ProfileRuleSpec, ...] = ()
    deny: tuple[ProfileRuleSpec, ...] = ()

    def __post_init__(self) -> None:
        if self.schema_version != 1:
            raise ConfigError("profile schema_version must be 1")
        description = values._str(self.description, "profile.description", allow_empty=True)
        object.__setattr__(self, "description", description)
        object.__setattr__(self, "extends", _validate_profile_extends(self.extends))
        object.__setattr__(self, "allow", _validate_profile_rules(self.allow, "allow"))
        object.__setattr__(self, "deny", _validate_profile_rules(self.deny, "deny"))

    def to_dict(self) -> dict[str, object]:
        """Return the legacy profile mapping representation."""
        return {
            "schema_version": 1,
            "description": self.description,
            "extends": list(self.extends),
            "allow": [rule.to_dict() for rule in self.allow],
            "deny": [rule.to_dict() for rule in self.deny],
        }


@dataclass(frozen=True)
class TemplateDetectSpec:
    """Validated template detection patterns and priority."""

    files: tuple[str, ...]
    priority: int = 0

    def __post_init__(self) -> None:
        normalized: list[str] = []
        for index, item in enumerate(self.files):
            normalized.append(
                values.validate_detect_pattern(item, f"template.detect.files[{index}]")
            )
        if not normalized:
            raise ConfigError("template.detect.files may not be empty")
        if len(set(normalized)) != len(normalized):
            raise ConfigError("template.detect.files contains duplicates")
        priority = values._int(
            self.priority,
            "template.detect.priority",
            minimum=0,
            maximum=1000,
        )
        object.__setattr__(self, "files", tuple(normalized))
        object.__setattr__(self, "priority", priority)

    def to_dict(self) -> dict[str, object]:
        """Return the legacy template detection mapping."""
        return {"files": list(self.files), "priority": self.priority}


@dataclass(frozen=True)
class TemplatePackagesSpec:
    """Validated guest template package declarations."""

    apt: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        normalized: list[str] = []
        for index, package in enumerate(self.apt):
            name = values._str(package, f"template.packages.apt[{index}]")
            if not values.PACKAGE_RE.fullmatch(name) or name.startswith("-"):
                raise ConfigError(f"invalid apt package name: {name!r}")
            normalized.append(name)
        object.__setattr__(self, "apt", tuple(normalized))

    def to_dict(self) -> dict[str, object]:
        """Return the legacy template packages mapping."""
        return {"apt": list(self.apt)}


@dataclass(frozen=True)
class TemplateCheckSpec:
    """Validated guest template bootstrap check."""

    argv: tuple[str, ...]
    echo: bool = True

    def __post_init__(self) -> None:
        if not self.argv:
            raise ConfigError("template check argv may not be empty")
        argv = tuple(
            values._str(arg, f"template check argv[{index}]") for index, arg in enumerate(self.argv)
        )
        echo = values._bool(self.echo, "template check echo")
        object.__setattr__(self, "argv", argv)
        object.__setattr__(self, "echo", echo)

    def to_dict(self) -> dict[str, object]:
        """Return the legacy template check mapping."""
        return {"argv": list(self.argv), "echo": self.echo}


@dataclass(frozen=True)
class TemplateRecipeSpec:
    """Validated privileged guest setup recipe."""

    argv: tuple[str, ...]
    user: str = "agent"
    reason: str = "trusted guest recipe"

    def __post_init__(self) -> None:
        if not self.argv:
            raise ConfigError("template recipe argv may not be empty")
        argv = tuple(
            values._str(arg, f"template recipe argv[{index}]")
            for index, arg in enumerate(self.argv)
        )
        user = values._enum(self.user, "template recipe user", {"agent", "root"})
        reason = values._str(self.reason, "template recipe reason")
        object.__setattr__(self, "argv", argv)
        object.__setattr__(self, "user", user)
        object.__setattr__(self, "reason", reason)

    def to_dict(self) -> dict[str, object]:
        """Return the legacy template recipe mapping."""
        return {"argv": list(self.argv), "user": self.user, "reason": self.reason}


def _validate_template_extends(extends: Sequence[str]) -> tuple[str, ...]:
    return tuple(
        values._str(item, f"template.extends[{index}]") for index, item in enumerate(extends)
    )


def _validate_template_recommended(profiles: Sequence[str]) -> tuple[str, ...]:
    return tuple(
        values._str(item, f"template.recommended_profiles[{index}]")
        for index, item in enumerate(profiles)
    )


def _require_template_items(items: Sequence[object], expected: type[object], message: str) -> None:
    for item in items:
        if not isinstance(item, expected):
            raise ConfigError(message)


@dataclass(frozen=True)
class TemplateSpec:
    """Validated guest template manifest."""

    schema_version: int
    description: str
    extends: tuple[str, ...] = ()
    packages: TemplatePackagesSpec = field(default_factory=TemplatePackagesSpec)
    checks: tuple[TemplateCheckSpec, ...] = ()
    recommended_profiles: tuple[str, ...] = ()
    recipes: tuple[TemplateRecipeSpec, ...] = ()
    detect: TemplateDetectSpec | None = None

    def __post_init__(self) -> None:
        if self.schema_version != 1:
            raise ConfigError("template schema_version must be 1")
        description = values._str(self.description, "template.description", allow_empty=True)
        extends = _validate_template_extends(self.extends)
        if not isinstance(self.packages, TemplatePackagesSpec):
            raise ConfigError("template.packages must be validated package declarations")
        _require_template_items(
            self.checks, TemplateCheckSpec, "template.checks must contain validated checks"
        )
        _require_template_items(
            self.recipes, TemplateRecipeSpec, "template.recipes must contain validated recipes"
        )
        recommended = _validate_template_recommended(self.recommended_profiles)
        if self.detect is not None and not isinstance(self.detect, TemplateDetectSpec):
            raise ConfigError("template.detect must be a validated detection block")
        object.__setattr__(self, "description", description)
        object.__setattr__(self, "extends", extends)
        object.__setattr__(self, "checks", tuple(self.checks))
        object.__setattr__(self, "recommended_profiles", recommended)
        object.__setattr__(self, "recipes", tuple(self.recipes))

    def to_dict(self) -> dict[str, object]:
        """Return the legacy template mapping representation."""
        return {
            "schema_version": 1,
            "description": self.description,
            "extends": list(self.extends),
            "packages": self.packages.to_dict(),
            "checks": [check.to_dict() for check in self.checks],
            "recommended_profiles": list(self.recommended_profiles),
            "recipes": [recipe.to_dict() for recipe in self.recipes],
            "detect": None if self.detect is None else self.detect.to_dict(),
        }


@dataclass(frozen=True)
class SecretSourceSpec:
    """Validated secret catalog source declaration."""

    ref: str | None = None
    mode: str | None = None

    def __post_init__(self) -> None:
        if self.ref is not None:
            ref = values._str(self.ref, "secrets.catalog.source.ref")
            if not ref.startswith(("op://", "awssm://")):
                raise ConfigError(f"unsupported vault reference: {ref}")
            object.__setattr__(self, "ref", ref)
            return
        if self.mode != "interactive":
            raise ConfigError("secret source must use a supported ref or interactive mode")

    def to_dict(self) -> dict[str, object]:
        """Return the legacy secret source mapping."""
        result: dict[str, object] = {}
        if self.ref is not None:
            result["ref"] = self.ref
        if self.mode is not None:
            result["mode"] = self.mode
        return result


@dataclass(frozen=True)
class SecretCatalogEntry:
    """Validated secret metadata entry without any secret values."""

    service: str
    source: SecretSourceSpec
    allowed_projects: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        service = values._str(self.service, "secrets.catalog.service")
        if not isinstance(self.source, SecretSourceSpec):
            raise ConfigError("secrets.catalog.source must be a validated secret source")
        projects: list[str] = []
        for index, project in enumerate(self.allowed_projects):
            projects.append(
                values.validate_project_name(project, f"secrets.catalog.allowed_projects[{index}]")
            )
        object.__setattr__(self, "service", service)
        object.__setattr__(self, "allowed_projects", tuple(projects))

    def to_dict(self) -> dict[str, object]:
        """Return the legacy secret catalog entry mapping."""
        return {
            "service": self.service,
            "source": self.source.to_dict(),
            "allowed_projects": list(self.allowed_projects),
        }


def _validate_secret_catalog_entry(name: object, entry: object) -> tuple[str, SecretCatalogEntry]:
    key = values._str(name, "secrets.catalog key")
    if not values.PROFILE_NAME_RE.fullmatch(key):
        raise ConfigError(f"invalid secret catalog name: {key!r}")
    if not isinstance(entry, SecretCatalogEntry):
        raise ConfigError(f"secrets.catalog.{key} must be a validated secret catalog entry")
    return key, entry


@dataclass(frozen=True)
class SecretCatalog:
    """Validated secret catalog metadata indexed by secret name."""

    schema_version: int = 1
    entries: Mapping[str, SecretCatalogEntry] = field(default_factory=lambda: MappingProxyType({}))

    def __post_init__(self) -> None:
        if self.schema_version != 1:
            raise ConfigError("secrets.schema_version must be 1")
        if not isinstance(self.entries, Mapping):
            raise ConfigError("secrets.catalog must be a mapping")
        normalized = dict(
            _validate_secret_catalog_entry(name, entry) for name, entry in self.entries.items()
        )
        object.__setattr__(self, "entries", MappingProxyType(normalized))

    @property
    def catalog(self) -> Mapping[str, SecretCatalogEntry]:
        """Return the catalog entries mapping for legacy shape access."""
        return self.entries

    def get(self, name: str) -> SecretCatalogEntry | None:
        """Return the catalog entry for a secret name, if declared."""
        return self.entries.get(name)

    def to_dict(self) -> dict[str, object]:
        """Return the legacy secret catalog mapping representation."""
        return {
            "schema_version": 1,
            "catalog": {name: entry.to_dict() for name, entry in self.entries.items()},
        }
