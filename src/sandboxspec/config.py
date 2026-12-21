"""Safe loading and validation for the trusted management configuration.

Only this repository's small orchestration envelope is parsed strictly. Native
Docker Sandboxes and OpenCode files are passed through to their vendors; their
security-relevant fields are inspected explicitly in other modules.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
from collections.abc import Callable, Generator, Iterable, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from types import MappingProxyType
from typing import Any
from urllib.parse import urlparse

import yaml
import yaml.resolver

from sandboxspec.domain import variables
from sandboxspec.domain.errors import ConfigError
from sandboxspec.domain.guardrails import validate_mode

MAX_CONFIG_BYTES = 1_000_000
MAX_DEPTH = 32
MAX_ITEMS = 10_000
MAX_NATIVE_VALUE_DEPTH = 10
CONTROL_CHAR_LIMIT = 0x20
HOST_PORT_RANGE_SIZE = 2

PACKAGE_ROOT = Path(__file__).resolve().parent
DEFAULT_CATALOG_ROOT = PACKAGE_ROOT / "data"
WORKSPACE_DIR = ".sandbox"
WORKSPACE_MANIFEST = "sandbox.yaml"
CATALOG_PREFIX = "catalog:"
NAMED_CONFIG_KINDS = ("profiles", "templates")
PROJECT_NAME_RE = re.compile(r"^[a-z](?:[a-z0-9-]{0,46}[a-z0-9])?$")
PROFILE_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,46}$")
SETTING_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,200}$")
PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]+$")
GUEST_PATH_RE = re.compile(r"^/")
RESERVED_PROJECT_NAMES = {
    "default",
    "sbx",
    "sandbox",
    "opencode",
    "agent",
    "host",
    "cloud",
}

Clock = Callable[[], datetime]


def utc_clock() -> datetime:
    """Return the current timezone-aware UTC datetime."""
    return datetime.now(UTC)


def _require_aware_utc(moment: datetime) -> datetime:
    if moment.tzinfo is None or moment.utcoffset() is None:
        raise ConfigError("clock must return a timezone-aware UTC datetime")
    return moment.astimezone(UTC)


def format_utc_timestamp(moment: datetime) -> str:
    """Format an aware datetime as the legacy UTC ``YYYY-MM-DDTHH:MM:SSZ`` string."""
    return _require_aware_utc(moment).strftime("%Y-%m-%dT%H:%M:%SZ")


def format_backup_timestamp(moment: datetime) -> str:
    """Format an aware datetime as the legacy lowercase compact backup stamp."""
    return _require_aware_utc(moment).strftime("%Y%m%dT%H%M%SZ").lower()


class _StrictSafeLoader(yaml.SafeLoader):
    """SafeLoader that rejects duplicate keys and YAML merge keys."""

    def flatten_mapping(self, node: yaml.Node) -> None:
        for key_node, _value_node in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                raise ConfigError("YAML merge keys (<<) are not allowed")
        super().flatten_mapping(node)


def _construct_unique_mapping(loader: _StrictSafeLoader, node: yaml.Node) -> dict[str, Any]:
    if not isinstance(node, yaml.MappingNode):
        raise ConfigError("expected a YAML mapping")
    mapping: dict[str, Any] = {}
    for key_node, value_node in node.value:
        if key_node.tag == "tag:yaml.org,2002:merge":
            raise ConfigError("YAML merge keys (<<) are not allowed")
        key = loader.construct_object(key_node, deep=True)
        if not isinstance(key, str):
            raise ConfigError("YAML mapping keys must be strings")
        if key in mapping:
            raise ConfigError(f"duplicate YAML key: {key!r}")
        mapping[key] = loader.construct_object(value_node, deep=True)
    return mapping


_StrictSafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping
)


def _reject_json_constant(value: str) -> None:
    raise ConfigError(f"non-finite JSON value is not allowed: {value}")


def _unique_json_pairs(pairs: Iterable[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ConfigError(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def _read_text(path: Path, *, max_bytes: int) -> str:
    if not path.is_file():
        raise ConfigError(f"configuration file not found: {path}")
    size = path.stat().st_size
    if size > max_bytes:
        raise ConfigError(f"configuration file is too large ({size} bytes): {path}")
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigError(f"configuration file is not valid UTF-8: {path}") from exc


def _validate_tree(value: Any, *, where: str, depth: int = 0) -> None:
    if depth > MAX_DEPTH:
        raise ConfigError(f"configuration nesting is too deep at {where}")
    if isinstance(value, dict):
        if len(value) > MAX_ITEMS:
            raise ConfigError(f"too many mapping entries at {where}")
        for key, child in value.items():
            if not isinstance(key, str):
                raise ConfigError(f"mapping key is not a string at {where}")
            _reject_control(key, f"{where}.{key}")
            _validate_tree(child, where=f"{where}.{key}", depth=depth + 1)
    elif isinstance(value, list):
        if len(value) > MAX_ITEMS:
            raise ConfigError(f"too many list entries at {where}")
        for index, child in enumerate(value):
            _validate_tree(child, where=f"{where}[{index}]", depth=depth + 1)
    elif isinstance(value, float):
        if not math.isfinite(value):
            raise ConfigError(f"non-finite number at {where}")
    elif isinstance(value, (str, int, bool)) or value is None:
        if isinstance(value, str):
            _reject_control(value, where)
    else:
        raise ConfigError(
            f"unsupported configuration value type at {where}: {type(value).__name__}"
        )


def _reject_control(value: str, where: str) -> None:
    if any(ord(char) < CONTROL_CHAR_LIMIT and char not in "\n\t" for char in value):
        raise ConfigError(f"control character is not allowed at {where}")
    if "\x00" in value:
        raise ConfigError(f"NUL byte is not allowed at {where}")


def load_yaml(path: str | Path, *, max_bytes: int = MAX_CONFIG_BYTES) -> Any:
    """Load one safe YAML document, rejecting duplicate keys and merge keys."""
    file_path = Path(path)
    text = _read_text(file_path, max_bytes=max_bytes)
    try:
        documents = list(yaml.load_all(text, Loader=_StrictSafeLoader))
    except ConfigError:
        raise
    except yaml.YAMLError as exc:
        raise ConfigError(f"invalid YAML in {file_path}: {exc}") from exc
    if len(documents) != 1:
        raise ConfigError(f"expected exactly one YAML document in {file_path}")
    document = documents[0] if documents[0] is not None else {}
    _validate_tree(document, where=str(file_path))
    if not isinstance(document, dict):
        raise ConfigError(f"top-level YAML value must be a mapping: {file_path}")
    return document


def load_json(path: str | Path, *, max_bytes: int = MAX_CONFIG_BYTES) -> Any:
    """Load a JSON document, rejecting duplicate keys and non-finite values."""
    file_path = Path(path)
    text = _read_text(file_path, max_bytes=max_bytes)
    try:
        document = json.loads(
            text,
            object_pairs_hook=_unique_json_pairs,
            parse_constant=_reject_json_constant,
        )
    except ConfigError:
        raise
    except json.JSONDecodeError as exc:
        raise ConfigError(f"invalid JSON in {file_path}: {exc}") from exc
    _validate_tree(document, where=str(file_path))
    return document


def resolve_repo_path(
    repo_root: str | Path,
    reference: str,
    *,
    must_exist: bool = True,
    allowed_suffixes: tuple[str, ...] | None = None,
) -> Path:
    """Resolve a trusted repository-relative path without escapes."""
    if not isinstance(reference, str) or not reference:
        raise ConfigError("configuration path must be a non-empty string")
    _reject_control(reference, "path")
    candidate = Path(reference)
    if candidate.is_absolute():
        raise ConfigError(f"configuration path must be relative to the repository: {reference}")
    if any(part in {"..", ""} for part in candidate.parts):
        raise ConfigError(f"configuration path may not contain '..': {reference}")
    if allowed_suffixes and candidate.suffix not in allowed_suffixes:
        raise ConfigError(f"configuration path has an unsupported suffix: {reference}")
    root = Path(repo_root).resolve()
    resolved = (root / candidate).resolve(strict=False)
    if not resolved.is_relative_to(root):
        raise ConfigError(f"configuration path escapes the reviewed root: {reference}")
    if must_exist and not resolved.is_file():
        raise ConfigError(f"configuration path does not exist: {reference}")
    return resolved


@dataclass(frozen=True)
class AppSettings:
    """Immutable snapshot of environment-derived application settings.

    Fields preserve the legacy trim, default and precedence rules for catalog,
    user-config, state, project, backup, terminal and process environment
    values. The injected UTC clock and default native command timeout live in
    the same frozen snapshot so tests can control time and timeout policy
    without new environment variables. Build one snapshot at a CLI entry point
    and bind it for the whole invocation instead of re-reading ``os.environ``
    in lower layers.
    """

    catalog_override: str | None = None
    config_override: str | None = None
    xdg_config_home: str | None = None
    state_override: str | None = None
    xdg_state_home: str | None = None
    project: str | None = None
    backup: str | None = None
    term: str = ""
    path_env: str = ""
    base_env: Mapping[str, str] = field(default_factory=dict)
    # Default timeout in seconds for non-interactive native commands.
    command_timeout: float = 120.0
    # Returns a timezone-aware UTC datetime; injectable for deterministic tests.
    clock: Clock = utc_clock

    def __post_init__(self) -> None:
        object.__setattr__(self, "base_env", MappingProxyType(dict(self.base_env)))

    @classmethod
    def from_environ(cls, environ: Mapping[str, str]) -> AppSettings:
        """Build a settings snapshot from an environment mapping.

        Args:
            environ: Injected environment mapping such as ``os.environ`` or a
                test fixture. It is copied into a read-only base snapshot.

        Returns:
            Frozen settings preserving legacy trim and precedence behaviour.
        """
        return cls(
            catalog_override=environ.get("SANDBOXSPEC_CATALOG", "").strip() or None,
            config_override=environ.get("SANDBOXSPEC_CONFIG", "").strip() or None,
            xdg_config_home=environ.get("XDG_CONFIG_HOME", "").strip() or None,
            # Legacy state override tested raw truthiness; whitespace stays an override.
            state_override=environ.get("SANDBOXSPEC_STATE") or None,
            xdg_state_home=environ.get("XDG_STATE_HOME", "").strip() or None,
            project=environ.get("PROJECT", "").strip() or None,
            backup=environ.get("BACKUP", "").strip() or None,
            term=environ.get("TERM", "").lower(),
            path_env=environ.get("PATH", ""),
            base_env=environ,
        )

    def catalog_root(self) -> Path:
        """Return the validated catalog root for this snapshot."""
        override = self.catalog_override
        root = Path(override).expanduser().resolve() if override else DEFAULT_CATALOG_ROOT
        if not (root / "config/platform.yaml").is_file():
            raise ConfigError(f"catalog root is missing config/platform.yaml: {root}")
        return root

    def user_config_root(self) -> Path:
        """Return the user configuration directory for this snapshot."""
        if self.config_override:
            return Path(self.config_override).expanduser().resolve()
        base = (
            Path(self.xdg_config_home).expanduser()
            if self.xdg_config_home
            else Path.home() / ".config"
        )
        return base / "sandboxspec"

    def state_root(self) -> Path:
        """Return the default runtime state root for this snapshot."""
        if self.state_override:
            return Path(self.state_override).expanduser()
        base = (
            Path(self.xdg_state_home).expanduser()
            if self.xdg_state_home
            else Path.home() / ".local" / "state"
        )
        return base / "sandboxspec"


_ACTIVE_SETTINGS: ContextVar[AppSettings | None] = ContextVar("sandboxspec_settings", default=None)


def active_settings() -> AppSettings | None:
    """Return the settings snapshot bound to the current execution context."""
    return _ACTIVE_SETTINGS.get()


@contextmanager
def use_settings(settings: AppSettings) -> Generator[AppSettings, None, None]:
    """Bind an explicit settings snapshot for the current execution context."""
    token = _ACTIVE_SETTINGS.set(settings)
    try:
        yield settings
    finally:
        _ACTIVE_SETTINGS.reset(token)


@contextmanager
def _settings_override(settings: AppSettings | None) -> Generator[None, None, None]:
    """Temporarily bind explicit settings when a compatibility helper passes them."""
    if settings is None:
        yield
        return
    with use_settings(settings):
        yield


def load_settings(environ: Mapping[str, str] | None = None) -> AppSettings:
    """Read one immutable settings snapshot from an injected environment mapping.

    Args:
        environ: Environment mapping to snapshot; defaults to ``os.environ``.

    Returns:
        Frozen settings preserving legacy trim, defaults and precedence.
    """
    source = os.environ if environ is None else environ
    return AppSettings.from_environ(source)


@contextmanager
def settings_scope(settings: AppSettings | None = None) -> Generator[AppSettings, None, None]:
    """Bind one settings snapshot for a CLI invocation, reusing an active one.

    Args:
        settings: Optional explicit snapshot; otherwise reuse the active
            snapshot or read the process environment once.

    Yields:
        The settings snapshot bound to the current execution context.
    """
    active = _ACTIVE_SETTINGS.get()
    if settings is None:
        if active is not None:
            yield active
            return
        settings = load_settings()
    with use_settings(settings):
        yield settings


def current_settings() -> AppSettings:
    """Return the active snapshot, or snapshot the process environment directly.

    CLI entry points bind one snapshot through ``settings_scope``. Direct helper
    and test calls outside that boundary keep observing the current process
    environment for compatibility.
    """
    active = _ACTIVE_SETTINGS.get()
    if active is not None:
        return active
    return load_settings()


def catalog_root(settings: AppSettings | None = None) -> Path:
    """Return the active catalog root from package data or environment override."""
    resolved = settings if settings is not None else current_settings()
    return resolved.catalog_root()


def user_config_root(settings: AppSettings | None = None) -> Path:
    """Return the user configuration directory for host overrides."""
    resolved = settings if settings is not None else current_settings()
    return resolved.user_config_root()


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


def _catalog_layers(
    repo_root: str | Path,
    *,
    project_root: str | Path | None = None,
    include_project: bool = True,
    settings: AppSettings | None = None,
) -> list[CatalogLayer]:
    layers = [
        CatalogLayer("shipped", Path(repo_root) / "config"),
        CatalogLayer("user", user_config_root(settings)),
    ]
    if include_project and project_root is not None:
        layers.append(CatalogLayer("project", workspace_config_dir(project_root)))
    return layers


def _layer_file(
    layer: CatalogLayer,
    relative: str,
    *,
    allowed_suffixes: tuple[str, ...] | None = None,
) -> Path | None:
    root = layer.root
    if not root.exists() and not root.is_symlink():
        return None
    if not root.is_dir():
        if layer.source == "user":
            raise ConfigError(f"user configuration root is not a directory: {root}")
        raise ConfigError(f"{layer.source} configuration root is not a directory: {root}")
    candidate = resolve_repo_path(
        root,
        relative,
        must_exist=False,
        allowed_suffixes=allowed_suffixes,
    )
    if candidate.is_file():
        return candidate
    raw = root / relative
    if raw.exists() or raw.is_symlink():
        if layer.source == "user":
            raise ConfigError(f"user configuration path is not a file: {relative}")
        raise ConfigError(f"{layer.source} configuration path is not a file: {relative}")
    return None


def _effective_catalog_file(
    repo_root: str | Path,
    relative: str,
    *,
    allowed_suffixes: tuple[str, ...] | None = None,
    settings: AppSettings | None = None,
) -> Path | None:
    for layer in reversed(_catalog_layers(repo_root, include_project=False, settings=settings)):
        found = _layer_file(layer, relative, allowed_suffixes=allowed_suffixes)
        if found is not None:
            return found
    return None


def _catalog_reference_path(
    repo_root: str | Path,
    relative: str,
    *,
    must_exist: bool,
    allowed_suffixes: tuple[str, ...] | None = None,
    settings: AppSettings | None = None,
) -> Path:
    found = _effective_catalog_file(
        repo_root,
        relative,
        allowed_suffixes=allowed_suffixes,
        settings=settings,
    )
    if found is not None:
        return found
    return resolve_repo_path(
        Path(repo_root) / "config",
        relative,
        must_exist=must_exist,
        allowed_suffixes=allowed_suffixes,
    )


def catalog_reference_exists(
    repo_root: str | Path,
    relative: str,
    *,
    allowed_suffixes: tuple[str, ...] | None = None,
    settings: AppSettings | None = None,
) -> bool:
    """Return whether a catalog-relative file exists in shipped or user layers."""
    return (
        _effective_catalog_file(
            repo_root,
            relative,
            allowed_suffixes=allowed_suffixes,
            settings=settings,
        )
        is not None
    )


def list_named_configs(
    repo_root: str | Path,
    kind: str,
    *,
    project_root: str | Path | None = None,
    settings: AppSettings | None = None,
) -> list[CatalogEntry]:
    """List effective named profiles or templates with layer provenance."""
    if kind not in NAMED_CONFIG_KINDS:
        raise ConfigError(f"unsupported named configuration kind: {kind!r}")
    effective: dict[str, CatalogEntry] = {}
    for layer in _catalog_layers(
        repo_root, project_root=project_root, include_project=True, settings=settings
    ):
        root = layer.root
        if not root.exists() and not root.is_symlink():
            continue
        if not root.is_dir():
            if layer.source == "user":
                raise ConfigError(f"user configuration root is not a directory: {root}")
            raise ConfigError(f"{layer.source} configuration root is not a directory: {root}")
        directory = root / kind
        if not directory.exists() and not directory.is_symlink():
            continue
        resolved_directory = directory.resolve()
        if not resolved_directory.is_relative_to(root.resolve()):
            raise ConfigError(f"{layer.source} {kind} directory escapes the reviewed root: {kind}")
        if not resolved_directory.is_dir():
            raise ConfigError(f"{layer.source} {kind} path is not a directory: {kind}")
        for candidate in sorted(directory.iterdir(), key=lambda item: item.name):
            if candidate.suffix != ".yaml" or not PROFILE_NAME_RE.fullmatch(candidate.stem):
                continue
            if not candidate.is_file() and not candidate.is_symlink():
                continue
            resolved = resolve_repo_path(
                root, f"{kind}/{candidate.name}", allowed_suffixes=(".yaml",)
            )
            if not resolved.is_file():
                raise ConfigError(
                    f"{layer.source} configuration path is not a file: {kind}/{candidate.name}"
                )
            name = candidate.stem
            previous = effective.get(name)
            if layer.source == "project":
                if previous is not None:
                    continue
                effective[name] = CatalogEntry(kind, name, resolved, "project", None)
                continue
            replaces = previous.source if previous is not None else None
            effective[name] = CatalogEntry(kind, name, resolved, layer.source, replaces)
    return [effective[name] for name in sorted(effective)]


def platform_config_path(repo_root: str | Path, *, settings: AppSettings | None = None) -> Path:
    """Return the effective platform configuration path."""
    override = _effective_catalog_file(
        repo_root,
        "platform.yaml",
        allowed_suffixes=(".yaml", ".yml"),
        settings=settings,
    )
    if override is not None:
        return override
    return resolve_repo_path(
        Path(repo_root) / "config",
        "platform.yaml",
        allowed_suffixes=(".yaml", ".yml"),
    )


@dataclass(frozen=True)
class WorkspaceLocation:
    """Discovered project-owned sandbox configuration location."""

    project_root: Path
    manifest: Path


def workspace_config_dir(project_root: str | Path) -> Path:
    """Return the project-owned sandbox configuration directory."""
    return Path(project_root) / WORKSPACE_DIR


def workspace_manifest_path(project_root: str | Path) -> Path:
    """Return the project-owned workspace manifest path."""
    return workspace_config_dir(project_root) / WORKSPACE_MANIFEST


def discover_workspace_project(start: str | Path) -> WorkspaceLocation | None:
    """Walk up from a directory and return the nearest workspace project."""
    current = Path(start).expanduser().resolve()
    candidates = (
        (current, *current.parents)
        if current.is_dir()
        else (current.parent, *current.parent.parents)
    )
    for directory in candidates:
        manifest = workspace_manifest_path(directory)
        if manifest.is_file():
            return WorkspaceLocation(project_root=directory, manifest=manifest)
    return None


def resolve_config_reference(
    repo_root: str | Path,
    reference: str,
    *,
    project_root: str | Path | None = None,
    must_exist: bool = True,
    allowed_suffixes: tuple[str, ...] | None = None,
) -> Path:
    """Resolve a catalog or project-local reference without escaping its root.

    Legacy projects resolve references relative to the tool repository root.
    Project-owned configurations resolve ``catalog:`` references under
    ``<catalog_root>/config`` and all other references under the project's
    ``.sandbox`` directory.
    """
    if project_root is not None:
        if isinstance(reference, str) and reference.startswith(CATALOG_PREFIX):
            relative = reference[len(CATALOG_PREFIX) :]
            return _catalog_reference_path(
                repo_root,
                relative,
                must_exist=must_exist,
                allowed_suffixes=allowed_suffixes,
            )
        return resolve_repo_path(
            workspace_config_dir(project_root),
            reference,
            must_exist=must_exist,
            allowed_suffixes=allowed_suffixes,
        )
    if isinstance(reference, str) and reference.startswith("config/"):
        return _catalog_reference_path(
            repo_root,
            reference[len("config/") :],
            must_exist=must_exist,
            allowed_suffixes=allowed_suffixes,
        )
    return resolve_repo_path(
        repo_root,
        reference,
        must_exist=must_exist,
        allowed_suffixes=allowed_suffixes,
    )


def resolve_named_config(
    repo_root: str | Path,
    kind: str,
    name: str,
    *,
    project_root: str | Path | None = None,
    settings: AppSettings | None = None,
) -> Path:
    """Resolve a named profile or template from catalog or project-local config.

    Project-local entries extend the catalog but may not silently shadow a
    catalog name with the same value.
    """
    if kind not in NAMED_CONFIG_KINDS:
        raise ConfigError(f"unsupported named configuration kind: {kind!r}")
    singular = kind[:-1]
    if not isinstance(name, str) or not PROFILE_NAME_RE.fullmatch(name):
        raise ConfigError(f"invalid {singular} name: {name!r}")
    root = Path(repo_root)
    relative = f"{kind}/{name}.yaml"
    layers = _catalog_layers(root, include_project=False, settings=settings)
    shipped_path = _layer_file(layers[0], relative, allowed_suffixes=(".yaml",))
    user_path = _layer_file(layers[1], relative, allowed_suffixes=(".yaml",))
    effective_catalog = user_path if user_path is not None else shipped_path
    if project_root is None:
        if effective_catalog is None:
            raise ConfigError(f"{singular} not found: {name}")
        return effective_catalog
    local_root = workspace_config_dir(project_root)
    local_ref = f"{kind}/{name}.yaml"
    local_candidate = local_root / local_ref
    if local_candidate.exists() or local_candidate.is_symlink():
        local_path = resolve_repo_path(local_root, local_ref, allowed_suffixes=(".yaml",))
        if effective_catalog is not None:
            raise ConfigError(
                f"project-local {singular} {name!r} shadows catalog {singular} {name!r}"
            )
        return local_path
    if effective_catalog is None:
        raise ConfigError(f"{singular} not found: {name}")
    return effective_catalog


def file_sha256(path: str | Path) -> str:
    """Return the SHA-256 digest of a file."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def file_sha256_str(text: str) -> str:
    """Return the SHA-256 digest of a text value."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _mapping(value: Any, where: str, *, allowed: set[str] | None = None) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ConfigError(f"{where} must be a mapping")
    if allowed is not None:
        unknown = sorted(set(value) - allowed)
        if unknown:
            raise ConfigError(f"unsupported keys in {where}: {', '.join(unknown)}")
    return value


def _list(value: Any, where: str) -> list[Any]:
    if not isinstance(value, list):
        raise ConfigError(f"{where} must be a list")
    return value


def _str(value: Any, where: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"{where} must be a string")
    _reject_control(value, where)
    if not allow_empty and not value:
        raise ConfigError(f"{where} may not be empty")
    return value


def _bool(value: Any, where: str) -> bool:
    if not isinstance(value, bool):
        raise ConfigError(f"{where} must be a boolean")
    return value


def _int(value: Any, where: str, *, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{where} must be an integer")
    if not minimum <= value <= maximum:
        raise ConfigError(f"{where} must be between {minimum} and {maximum}")
    return value


def _enum(value: Any, where: str, choices: set[str]) -> str:
    text = _str(value, where)
    if text not in choices:
        raise ConfigError(f"{where} must be one of: {', '.join(sorted(choices))}")
    return text


def validate_setting_key(key: str, where: str = "setting") -> str:
    """Validate a native setting name used in trusted configuration."""
    _str(key, where)
    if not SETTING_KEY_RE.fullmatch(key):
        raise ConfigError(f"{where} is not a valid native setting name: {key!r}")
    return key


def validate_native_value(value: Any, where: str, *, depth: int = 0) -> None:
    """Validate a JSON-compatible native setting value."""
    if depth > MAX_NATIVE_VALUE_DEPTH:
        raise ConfigError(f"native setting value is nested too deeply at {where}")
    if value is None:
        raise ConfigError(f"null is not supported as a native setting value at {where}")
    if isinstance(value, bool):
        return
    if isinstance(value, int):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ConfigError(f"non-finite number at {where}")
        return
    if isinstance(value, str):
        _reject_control(value, where)
        return
    if isinstance(value, list):
        for index, child in enumerate(value):
            validate_native_value(child, f"{where}[{index}]", depth=depth + 1)
        return
    if isinstance(value, dict):
        for key, child in value.items():
            if not isinstance(key, str):
                raise ConfigError(f"native mapping key must be a string at {where}")
            validate_setting_key(key, f"{where} key")
            validate_native_value(child, f"{where}.{key}", depth=depth + 1)
        return
    raise ConfigError(f"unsupported native value at {where}: {type(value).__name__}")


def validate_project_name(name: Any, where: str = "project.name") -> str:
    """Validate a project name against the reserved-name policy."""
    text = _str(name, where)
    if not PROJECT_NAME_RE.fullmatch(text):
        raise ConfigError(f"{where} does not match ^[a-z][a-z0-9-]{{0,46}}[a-z0-9]$: {text!r}")
    if text in RESERVED_PROJECT_NAMES:
        raise ConfigError(f"{where} uses a reserved name: {text}")
    return text


def validate_guest_path(value: Any, where: str) -> str:
    """Validate a safe absolute path inside the guest."""
    text = _str(value, where)
    if not text.startswith("/") or text == "/" or ".." in Path(text).parts:
        raise ConfigError(f"{where} must be a safe absolute guest path: {text!r}")
    return text


def validate_host_port(value: Any, where: str) -> int:
    """Validate a TCP or UDP host port."""
    return _int(value, where, minimum=1, maximum=65535)


def _validate_destination(
    value: Any, where: str, *, allow_wildcards: bool
) -> tuple[str, int | None]:
    text = _str(value, where)
    if any(char.isspace() for char in text):
        raise ConfigError(f"{where} may not contain whitespace")
    if "://" in text or "@" in text:
        raise ConfigError(f"{where} must be a host[:port], not a URL or credential")
    if "/" in text and not re.fullmatch(r"\[[0-9a-fA-F:]+\](?::\d+)?", text):
        if re.fullmatch(r"\[[0-9a-fA-F:]+\](?:/\d{1,3})?", text):
            raise ConfigError(f"{where} CIDR rules are not allowed for managed allow rules")
        raise ConfigError(f"{where} must be an exact host or IP with an explicit port")
    if "*" in text and not allow_wildcards:
        raise ConfigError(f"{where} broad wildcard allow rules are forbidden")
    host_part = text
    port: int | None = None
    if text.startswith("["):
        match = re.fullmatch(r"\[([0-9a-fA-F:]+)\](?::(\d+))?", text)
        if not match:
            raise ConfigError(f"{where} has an invalid IPv6 destination")
        host_part = match.group(1)
        port = int(match.group(2)) if match.group(2) else None
    elif ":" in text:
        host_part, port_text = text.rsplit(":", 1)
        if not port_text.isdigit():
            raise ConfigError(f"{where} has an invalid port")
        port = int(port_text)
    if not host_part:
        raise ConfigError(f"{where} has an empty host")
    if port is not None:
        validate_host_port(port, f"{where} port")
    if not allow_wildcards and port is None:
        raise ConfigError(f"{where} must include an explicit port")
    return host_part.lower().rstrip("."), port


def normalize_inference_endpoint(value: str, where: str = "inference endpoint") -> tuple[str, str]:
    """Validate an absolute HTTP(S) inference endpoint and return endpoint and destination."""
    endpoint = _str(value, where)
    try:
        parsed = urlparse(endpoint)
    except ValueError as exc:
        raise ConfigError(f"{where} is not a valid URL: {exc}") from exc
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ConfigError(f"{where} must be an absolute http(s) URL")
    if parsed.username or parsed.password:
        raise ConfigError(f"{where} must not embed credentials")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ConfigError(f"{where} has an invalid port: {exc}") from exc
    if port is None:
        port = 443 if parsed.scheme == "https" else 80
    host = parsed.hostname
    if ":" in host:
        host = f"[{host}]"
    return endpoint, f"{host}:{port}"


def inference_endpoint_destination(value: str, where: str = "inference endpoint") -> str:
    """Return the exact ``host:port`` network destination for an inference endpoint."""
    return normalize_inference_endpoint(value, where)[1]


def _validate_destination_template(value: Any, where: str, *, allow_wildcards: bool) -> None:
    text = _str(value, where)
    names = variables.validate_template(text, where)
    if not names:
        _validate_destination(text, where, allow_wildcards=allow_wildcards)
        return
    if any(char.isspace() for char in text):
        raise ConfigError(f"{where} may not contain whitespace")
    if "://" in text or "@" in text:
        raise ConfigError(f"{where} must be a host[:port], not a URL or credential")
    if "/" in text:
        raise ConfigError(f"{where} may not contain a path or CIDR when using variables")
    if "*" in text and not allow_wildcards:
        raise ConfigError(f"{where} broad wildcard allow rules are forbidden")


def validate_rule(
    entry: Any,
    where: str,
    *,
    decision: str,
    allow_template: bool = False,
) -> dict[str, Any]:
    """Validate and normalize one network rule entry."""
    allowed = {"destination", "reason", "protocol", "method", "path", "query"}
    rule = _mapping(entry, where, allowed=allowed)
    if "destination" not in rule:
        raise ConfigError(f"{where}.destination is required")
    allow_wildcards = decision == "deny"
    destination = rule["destination"]
    if allow_template:
        _validate_destination_template(
            destination, f"{where}.destination", allow_wildcards=allow_wildcards
        )
    else:
        _validate_destination(destination, f"{where}.destination", allow_wildcards=allow_wildcards)
    result: dict[str, Any] = {"destination": destination}
    if "reason" in rule:
        result["reason"] = _str(rule["reason"], f"{where}.reason")
    if "protocol" in rule:
        result["protocol"] = _enum(
            rule["protocol"], f"{where}.protocol", {"tcp", "udp", "tcp4", "tcp6", "udp4", "udp6"}
        )
    if "method" in rule:
        method = _str(rule["method"], f"{where}.method").upper()
        if not method == "ANY" and not re.fullmatch(r"[A-Z]+", method):
            raise ConfigError(f"{where}.method is not a valid HTTP method")
        result["method"] = method
    if "path" in rule:
        path = _str(rule["path"], f"{where}.path")
        if not path.startswith("/"):
            raise ConfigError(f"{where}.path must start with /")
        result["path"] = path
    if "query" in rule:
        query = _mapping(rule["query"], f"{where}.query")
        result["query"] = {
            _str(key, f"{where}.query key"): _str(value, f"{where}.query value")
            for key, value in query.items()
        }
    return result


def load_platform(repo_root: str | Path, *, settings: AppSettings | None = None) -> dict[str, Any]:
    """Load and validate the platform baseline envelope."""
    raw = load_yaml(platform_config_path(repo_root, settings=settings))
    if isinstance(raw, dict) and "inference" in raw:
        raise ConfigError(
            "platform.inference was removed; declare inference.local.endpoint in "
            ".sandbox/sandbox.yaml and re-seed the host config with "
            "`sandboxspec config init --force`"
        )
    allowed = {
        "schema_version",
        "sbx",
        "security",
        "connection",
        "backup",
    }
    platform = _mapping(raw, "platform", allowed=allowed)
    if platform.get("schema_version") != 1:
        raise ConfigError("platform.schema_version must be 1")
    sbx = _mapping(platform.get("sbx"), "platform.sbx", allowed={"settings", "policy"})
    sbx_settings = _mapping(sbx.get("settings"), "platform.sbx.settings", allowed={"set", "unset"})
    set_values = _mapping(sbx_settings.get("set", {}), "platform.sbx.settings.set")
    normalized_set: dict[str, Any] = {}
    for key, value in set_values.items():
        normalized_set[validate_setting_key(key, "platform.sbx.settings.set key")] = value
        validate_native_value(value, f"platform.sbx.settings.set.{key}")
    unset_values = _list(sbx_settings.get("unset", []), "platform.sbx.settings.unset")
    normalized_unset: list[str] = []
    for index, key in enumerate(unset_values):
        normalized_unset.append(validate_setting_key(key, f"platform.sbx.settings.unset[{index}]"))
    if len(set(normalized_unset)) != len(normalized_unset):
        raise ConfigError("platform.sbx.settings.unset contains duplicates")
    both = sorted(set(normalized_set) & set(normalized_unset))
    if both:
        raise ConfigError(f"settings may not be both set and unset: {', '.join(both)}")
    policy = _mapping(sbx.get("policy", {}), "platform.sbx.policy", allowed={"preset"})
    if "preset" in policy:
        _enum(policy["preset"], "platform.sbx.policy.preset", {"deny-all", "balanced", "allow-all"})

    security = _mapping(platform.get("security"), "platform.security", allowed={"assertions"})
    assertions = _mapping(
        security.get("assertions"), "platform.security.assertions", allowed={"sbx", "sandbox"}
    )
    sbx_assertions = _mapping(
        assertions.get("sbx", {}), "platform.security.assertions.sbx", allowed={"settings"}
    )
    setting_assertions = _mapping(
        sbx_assertions.get("settings", {}),
        "platform.security.assertions.sbx.settings",
    )
    for key, value in setting_assertions.items():
        validate_setting_key(key, "assertion setting key")
        validate_native_value(value, f"assertion.{key}")
    sandbox_assertions = _mapping(
        assertions.get("sandbox", {}),
        "platform.security.assertions.sandbox",
    )
    for key, value in sandbox_assertions.items():
        _bool(value, f"platform.security.assertions.sandbox.{key}")

    connection = _mapping(
        platform.get("connection"),
        "platform.connection",
        allowed={"strategy", "guest_port", "host_port_range"},
    )
    _enum(
        connection.get("strategy"),
        "platform.connection.strategy",
        {"managed-server", "desktop-ssh"},
    )
    _int(
        connection.get("guest_port"), "platform.connection.guest_port", minimum=1024, maximum=65535
    )
    port_range = _list(connection.get("host_port_range"), "platform.connection.host_port_range")
    if len(port_range) != HOST_PORT_RANGE_SIZE:
        raise ConfigError("platform.connection.host_port_range must contain two ports")
    low = validate_host_port(port_range[0], "platform.connection.host_port_range[0]")
    high = validate_host_port(port_range[1], "platform.connection.host_port_range[1]")
    if low > high:
        raise ConfigError("platform.connection.host_port_range is reversed")

    backup = _mapping(
        platform.get("backup"),
        "platform.backup",
        allowed={"retention_count", "max_archive_gib"},
    )
    _int(backup.get("retention_count"), "platform.backup.retention_count", minimum=1, maximum=50)
    _int(backup.get("max_archive_gib"), "platform.backup.max_archive_gib", minimum=1, maximum=100)

    return {
        "schema_version": 1,
        "sbx": {
            "settings": {"set": normalized_set, "unset": normalized_unset},
            "policy": {"preset": policy.get("preset", "deny-all")},
        },
        "security": {
            "assertions": {
                "sbx": {"settings": setting_assertions},
                "sandbox": sandbox_assertions,
            }
        },
        "connection": {
            "strategy": connection["strategy"],
            "guest_port": connection["guest_port"],
            "host_port_range": [low, high],
        },
        "backup": {
            "retention_count": backup["retention_count"],
            "max_archive_gib": backup["max_archive_gib"],
        },
    }


def load_profile(
    repo_root: str | Path,
    reference: str,
    *,
    project_root: str | Path | None = None,
    settings: AppSettings | None = None,
) -> dict[str, Any]:
    """Load and validate a network profile by name or configuration reference."""
    root = Path(repo_root)
    if reference.endswith((".yaml", ".yml")) or "/" in reference:
        with _settings_override(settings):
            path = resolve_config_reference(
                root,
                reference,
                project_root=project_root,
                allowed_suffixes=(".yaml", ".yml"),
            )
    else:
        path = resolve_named_config(
            root, "profiles", reference, project_root=project_root, settings=settings
        )
    raw = load_yaml(path)
    allowed = {"schema_version", "description", "extends", "sbx"}
    profile = _mapping(raw, f"profile {reference}", allowed=allowed)
    if profile.get("schema_version") != 1:
        raise ConfigError(f"profile {reference}: schema_version must be 1")
    description = _str(
        profile.get("description", ""), f"profile {reference}.description", allow_empty=True
    )
    extends = _list(profile.get("extends", []), f"profile {reference}.extends")
    for index, item in enumerate(extends):
        _str(item, f"profile {reference}.extends[{index}]")
    sbx = _mapping(profile.get("sbx", {}), f"profile {reference}.sbx", allowed={"policy"})
    policy = _mapping(
        sbx.get("policy", {}), f"profile {reference}.sbx.policy", allowed={"allow", "deny"}
    )
    result: dict[str, Any] = {
        "schema_version": 1,
        "description": description,
        "extends": extends,
        "allow": [],
        "deny": [],
    }
    for decision in ("allow", "deny"):
        block = _mapping(
            policy.get(decision, {}),
            f"profile {reference}.sbx.policy.{decision}",
            allowed={"network"},
        )
        rules = _list(
            block.get("network", []), f"profile {reference}.sbx.policy.{decision}.network"
        )
        result[decision] = [
            validate_rule(
                rule,
                f"profile {reference}.{decision}[{index}]",
                decision=decision,
                allow_template=True,
            )
            for index, rule in enumerate(rules)
        ]
    return result


def _validate_detect_pattern(value: Any, where: str) -> str:
    pattern = _str(value, where)
    if pattern.startswith("/") or "\\" in pattern:
        raise ConfigError(f"{where} must be a relative POSIX path pattern")
    if "**" in pattern:
        raise ConfigError(f"{where} may not use recursive '**' patterns")
    parts = pattern.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise ConfigError(f"{where} may not contain empty, '.', or '..' path segments")
    return pattern


def load_template(
    repo_root: str | Path,
    reference: str,
    *,
    project_root: str | Path | None = None,
    settings: AppSettings | None = None,
) -> dict[str, Any]:
    """Load and validate a guest template manifest by name or configuration reference."""
    root = Path(repo_root)
    if reference.endswith((".yaml", ".yml")) or "/" in reference:
        with _settings_override(settings):
            path = resolve_config_reference(
                root,
                reference,
                project_root=project_root,
                allowed_suffixes=(".yaml", ".yml"),
            )
    else:
        path = resolve_named_config(
            root, "templates", reference, project_root=project_root, settings=settings
        )
    raw = load_yaml(path)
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
    template = _mapping(raw, f"template {reference}", allowed=allowed)
    if template.get("schema_version") != 1:
        raise ConfigError(f"template {reference}: schema_version must be 1")
    description = _str(
        template.get("description", ""), f"template {reference}.description", allow_empty=True
    )
    detect = None
    if "detect" in template:
        block = _mapping(
            template["detect"], f"template {reference}.detect", allowed={"files", "priority"}
        )
        files = _list(block.get("files"), f"template {reference}.detect.files")
        if not files:
            raise ConfigError(f"template {reference}.detect.files may not be empty")
        normalized_files = [
            _validate_detect_pattern(item, f"template {reference}.detect.files[{index}]")
            for index, item in enumerate(files)
        ]
        if len(set(normalized_files)) != len(normalized_files):
            raise ConfigError(f"template {reference}.detect.files contains duplicates")
        priority = _int(
            block.get("priority", 0),
            f"template {reference}.detect.priority",
            minimum=0,
            maximum=1000,
        )
        detect = {"files": normalized_files, "priority": priority}
    extends = _list(template.get("extends", []), f"template {reference}.extends")
    for index, item in enumerate(extends):
        _str(item, f"template {reference}.extends[{index}]")
    packages = _mapping(
        template.get("packages", {}), f"template {reference}.packages", allowed={"apt"}
    )
    apt = _list(packages.get("apt", []), f"template {reference}.packages.apt")
    apt_names: list[str] = []
    for index, package in enumerate(apt):
        name = _str(package, f"template {reference}.packages.apt[{index}]")
        if not PACKAGE_RE.fullmatch(name) or name.startswith("-"):
            raise ConfigError(f"invalid apt package name in {reference}: {name!r}")
        apt_names.append(name)
    checks = _list(template.get("checks", []), f"template {reference}.checks")
    normalized_checks: list[dict[str, Any]] = []
    for index, check in enumerate(checks):
        item = _mapping(check, f"template {reference}.checks[{index}]", allowed={"argv", "echo"})
        argv = _list(item.get("argv"), f"template {reference}.checks[{index}].argv")
        if not argv:
            raise ConfigError(f"template {reference}.checks[{index}].argv may not be empty")
        normalized = [
            _str(arg, f"template {reference}.checks[{index}].argv[{j}]")
            for j, arg in enumerate(argv)
        ]
        normalized_checks.append({"argv": normalized, "echo": bool(item.get("echo", True))})
    recommended = _list(
        template.get("recommended_profiles", []),
        f"template {reference}.recommended_profiles",
    )
    for index, item in enumerate(recommended):
        _str(item, f"template {reference}.recommended_profiles[{index}]")
    recipes = _list(template.get("recipes", []), f"template {reference}.recipes")
    normalized_recipes: list[dict[str, Any]] = []
    for index, recipe in enumerate(recipes):
        item = _mapping(
            recipe, f"template {reference}.recipes[{index}]", allowed={"argv", "user", "reason"}
        )
        argv = _list(item.get("argv"), f"template {reference}.recipes[{index}].argv")
        if not argv:
            raise ConfigError(f"template {reference}.recipes[{index}].argv may not be empty")
        normalized = [
            _str(arg, f"template {reference}.recipes[{index}].argv[{j}]")
            for j, arg in enumerate(argv)
        ]
        user = _enum(
            item.get("user", "agent"),
            f"template {reference}.recipes[{index}].user",
            {"agent", "root"},
        )
        normalized_recipes.append(
            {
                "argv": normalized,
                "user": user,
                "reason": _str(
                    item.get("reason", "trusted guest recipe"),
                    f"template {reference}.recipes[{index}].reason",
                ),
            }
        )
    return {
        "schema_version": 1,
        "description": description,
        "extends": extends,
        "packages": {"apt": apt_names},
        "checks": normalized_checks,
        "recommended_profiles": recommended,
        "recipes": normalized_recipes,
        "detect": detect,
    }


def load_project(
    repo_root: str | Path,
    name: str | None = None,
    *,
    project_root: str | Path | None = None,
    settings: AppSettings | None = None,
) -> dict[str, Any]:
    """Load and validate a legacy or project-owned project composition."""
    root = Path(repo_root)
    if project_root is not None:
        path = resolve_repo_path(
            workspace_config_dir(project_root),
            WORKSPACE_MANIFEST,
            allowed_suffixes=(".yaml",),
        )
        raw = load_yaml(path)
        manifest_name = validate_project_name(_mapping(raw, "project").get("name"), "project.name")
        if name is not None and validate_project_name(name) != manifest_name:
            raise ConfigError(
                f"project.name {manifest_name!r} does not match requested project {name!r}"
            )
        project_name = manifest_name
    else:
        if not name:
            raise ConfigError("project name is required")
        project_name = validate_project_name(name)
        path = resolve_repo_path(root, f"projects/{project_name}.yaml", allowed_suffixes=(".yaml",))
        raw = load_yaml(path)
    allowed = {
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
        "security",
    }
    project = _mapping(raw, f"project {project_name}", allowed=allowed)
    security = _mapping(project.get("security", {}), "project.security", allowed={"mode"})
    guardrail_mode = validate_mode(security.get("mode"), "project.security.mode")
    if project.get("schema_version") != 1:
        raise ConfigError("project.schema_version must be 1")
    if validate_project_name(project.get("name"), "project.name") != project_name:
        raise ConfigError("project.name must match the project file name")

    environment = _mapping(project.get("environment"), "project.environment", allowed={"files"})
    files = _list(environment.get("files"), "project.environment.files")
    if not files:
        raise ConfigError("project.environment.files may not be empty")
    env_files: list[str] = []
    for index, reference in enumerate(files):
        ref = _str(reference, f"project.environment.files[{index}]")
        with _settings_override(settings):
            resolve_config_reference(
                root,
                ref,
                project_root=project_root,
                allowed_suffixes=(".yaml", ".yml"),
            )
        if not ref.endswith(".sbxenv.yaml"):
            raise ConfigError(f"native environment files must end with .sbxenv.yaml: {ref}")
        env_files.append(ref)
    if len(set(env_files)) != len(env_files):
        raise ConfigError("project.environment.files contains duplicates")

    template = _str(project.get("template"), "project.template")
    if not PROFILE_NAME_RE.fullmatch(template):
        raise ConfigError("project.template is not a valid template name")

    network = _mapping(
        project.get("network"),
        "project.network",
        allowed={"profiles", "additional_profiles", "allow", "deny"},
    )
    profiles = _list(network.get("profiles", []), "project.network.profiles")
    additional = _list(
        network.get("additional_profiles", []), "project.network.additional_profiles"
    )
    profile_names: list[str] = []
    for index, item in enumerate([*profiles, *additional]):
        value = _str(item, f"project.network.profiles[{index}]")
        if not PROFILE_NAME_RE.fullmatch(value):
            raise ConfigError(f"invalid profile name: {value!r}")
        profile_names.append(value)
    if len(set(profile_names)) != len(profile_names):
        raise ConfigError("project network profiles contain duplicates")
    allow = [
        validate_rule(
            rule, f"project.network.allow[{index}]", decision="allow", allow_template=True
        )
        for index, rule in enumerate(_list(network.get("allow", []), "project.network.allow"))
    ]
    deny = [
        validate_rule(rule, f"project.network.deny[{index}]", decision="deny", allow_template=True)
        for index, rule in enumerate(_list(network.get("deny", []), "project.network.deny"))
    ]

    workspace = _mapping(
        project.get("workspace"),
        "project.workspace",
        allowed={"directory", "mount", "git"},
    )
    workspace_mount = _enum(
        workspace.get("mount", "none"), "project.workspace.mount", {"none", "host"}
    )
    git = _mapping(
        workspace.get("git", {}), "project.workspace.git", allowed={"mode", "branch", "remote"}
    )
    if workspace_mount == "host":
        if project_root is None:
            raise ConfigError(
                "project.workspace.mount: host requires project-owned .sandbox configuration"
            )
        if "directory" in workspace:
            raise ConfigError(
                "project.workspace.directory must be omitted when project.workspace.mount is host; "
                "the workspace path is the resolved project root"
            )
        resolved_root = Path(project_root).resolve()
        if resolved_root == Path("/") or resolved_root == Path.home().resolve():
            raise ConfigError(
                "project.workspace.mount: host may not mount the filesystem root or home directory"
            )
        directory = str(resolved_root)
        git_mode = _enum(git.get("mode", "existing"), "project.workspace.git.mode", {"existing"})
    else:
        directory = validate_guest_path(workspace.get("directory"), "project.workspace.directory")
        if not directory.startswith("/home/agent/"):
            raise ConfigError("project.workspace.directory must be beneath /home/agent")
        git_mode = _enum(
            git.get("mode", "empty"), "project.workspace.git.mode", {"init", "clone", "empty"}
        )
    branch = _str(git.get("branch", "main"), "project.workspace.git.branch")
    if not re.fullmatch(r"[A-Za-z0-9._/-]+", branch) or ".." in branch:
        raise ConfigError("project.workspace.git.branch is not a safe branch name")
    remote = git.get("remote")
    if remote is not None:
        remote = _str(remote, "project.workspace.git.remote")
        parsed = urlparse(remote)
        if parsed.scheme != "https" or not parsed.hostname:
            raise ConfigError("project.workspace.git.remote must be an HTTPS URL")
        if parsed.username or parsed.password:
            raise ConfigError("project.workspace.git.remote must not embed credentials")

    opencode = _mapping(
        project.get("opencode"),
        "project.opencode",
        allowed={"files", "connection", "host_port"},
    )
    opencode_files = _list(opencode.get("files"), "project.opencode.files")
    if not opencode_files:
        raise ConfigError("project.opencode.files may not be empty")
    normalized_opencode_files: list[str] = []
    for index, reference in enumerate(opencode_files):
        ref = _str(reference, f"project.opencode.files[{index}]")
        if project_root is None:
            if not ref.startswith("config/opencode/"):
                raise ConfigError("opencode files must live under config/opencode/")
        elif ref.startswith(CATALOG_PREFIX):
            if not ref[len(CATALOG_PREFIX) :].startswith("opencode/"):
                raise ConfigError("catalog opencode files must live under config/opencode/")
        elif not ref.startswith("opencode/"):
            raise ConfigError("project-local opencode files must live under .sandbox/opencode/")
        with _settings_override(settings):
            resolve_config_reference(
                root,
                ref,
                project_root=project_root,
                allowed_suffixes=(".json", ".jsonc"),
            )
        normalized_opencode_files.append(ref)
    connection = _enum(
        opencode.get("connection"), "project.opencode.connection", {"managed-server", "desktop-ssh"}
    )
    host_port = opencode.get("host_port")
    if host_port is not None:
        validate_host_port(host_port, "project.opencode.host_port")

    inference = _mapping(
        project.get("inference"),
        "project.inference",
        allowed={"mode", "allow_hosted_data_transfer", "local"},
    )
    mode = _enum(
        inference.get("mode"), "project.inference.mode", {"local-only", "hosted", "hosted-go"}
    )
    allow_hosted = _bool(
        inference.get("allow_hosted_data_transfer", False),
        "project.inference.allow_hosted_data_transfer",
    )
    if mode == "local-only" and allow_hosted:
        raise ConfigError("local-only inference may not allow hosted data transfer")
    if mode in {"hosted", "hosted-go"} and not allow_hosted:
        raise ConfigError(f"{mode} inference requires allow_hosted_data_transfer: true")
    local_block: dict[str, Any] | None = None
    if inference.get("local") is not None:
        local = _mapping(
            inference.get("local"),
            "project.inference.local",
            allowed={"endpoint", "model_id"},
        )
        if "endpoint" not in local:
            raise ConfigError("project.inference.local.endpoint is required")
        endpoint = _str(local["endpoint"], "project.inference.local.endpoint")
        variables.validate_template(endpoint, "project.inference.local.endpoint")
        if "${" not in endpoint:
            normalize_inference_endpoint(endpoint, "project.inference.local.endpoint")
        model_id = local.get("model_id")
        if model_id is not None:
            model_id = _str(model_id, "project.inference.local.model_id")
        local_block = {"endpoint": endpoint, "model_id": model_id}
    if mode == "local-only" and local_block is None:
        raise ConfigError("project.inference.local.endpoint is required for local-only inference")

    secrets = _mapping(project.get("secrets", {}), "project.secrets", allowed={"references"})
    references = _list(secrets.get("references", []), "project.secrets.references")
    for index, reference in enumerate(references):
        _str(reference, f"project.secrets.references[{index}]")

    backup = _mapping(
        project.get("backup", {}), "project.backup", allowed={"sessions", "databases"}
    )
    sessions = _bool(backup.get("sessions", True), "project.backup.sessions")
    databases = _list(backup.get("databases", []), "project.backup.databases")
    for index, item in enumerate(databases):
        _str(item, f"project.backup.databases[{index}]")

    return {
        "schema_version": 1,
        "name": project_name,
        "environment": {"files": env_files},
        "template": template,
        "network": {
            "profiles": profile_names,
            "allow": allow,
            "deny": deny,
        },
        "workspace": {
            "mount": workspace_mount,
            "directory": directory,
            "git": {"mode": git_mode, "branch": branch, "remote": remote},
        },
        "opencode": {
            "files": normalized_opencode_files,
            "connection": connection,
            "host_port": host_port,
        },
        "inference": {
            "mode": mode,
            "allow_hosted_data_transfer": allow_hosted,
            "local": local_block,
        },
        "secrets": {"references": references},
        "backup": {"sessions": sessions, "databases": databases},
        "security": {"mode": guardrail_mode},
    }


def load_secrets_catalog(
    repo_root: str | Path, *, settings: AppSettings | None = None
) -> dict[str, Any]:
    """Load and validate secret catalog metadata without values."""
    root = Path(repo_root)
    override = _effective_catalog_file(
        root,
        "secrets.example.yaml",
        allowed_suffixes=(".yaml", ".yml"),
        settings=settings,
    )
    if override is not None:
        path = override
    else:
        path = root / "config/secrets.example.yaml"
        if not path.is_file():
            raise ConfigError("config/secrets.example.yaml is missing")
    raw = load_yaml(path)
    catalog = _mapping(raw, "secrets", allowed={"schema_version", "catalog"})
    if catalog.get("schema_version") != 1:
        raise ConfigError("secrets.schema_version must be 1")
    entries = _mapping(catalog.get("catalog", {}), "secrets.catalog")
    normalized: dict[str, Any] = {}
    for name, entry in entries.items():
        key = _str(name, "secrets.catalog key")
        if not PROFILE_NAME_RE.fullmatch(key):
            raise ConfigError(f"invalid secret catalog name: {key!r}")
        item = _mapping(
            entry, f"secrets.catalog.{key}", allowed={"service", "source", "allowed_projects"}
        )
        service = _str(item.get("service"), f"secrets.catalog.{key}.service")
        source = _mapping(
            item.get("source"), f"secrets.catalog.{key}.source", allowed={"ref", "mode"}
        )
        if "ref" in source:
            ref = _str(source["ref"], f"secrets.catalog.{key}.source.ref")
            if not ref.startswith(("op://", "awssm://")):
                raise ConfigError(f"unsupported vault reference in {key}: {ref}")
        elif source.get("mode") != "interactive":
            raise ConfigError(
                f"secrets.catalog.{key}.source must use a supported ref or interactive mode"
            )
        projects = _list(
            item.get("allowed_projects", []), f"secrets.catalog.{key}.allowed_projects"
        )
        for index, project in enumerate(projects):
            validate_project_name(project, f"secrets.catalog.{key}.allowed_projects[{index}]")
        normalized[key] = {
            "service": service,
            "source": dict(source),
            "allowed_projects": list(projects),
        }
    return {"schema_version": 1, "catalog": normalized}
