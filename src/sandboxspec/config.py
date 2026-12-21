"""Application settings and compatibility wrappers for trusted configuration.

Catalog loading and validation live in ``adapters.catalog_repository`` and
``domain.catalog``; safe file I/O lives in ``adapters.config_files``. This
module keeps the immutable settings snapshot, settings context binding, legacy
loader/resolution wrappers and project manifest loading until the next migration
step. Only this repository's small orchestration envelope is parsed strictly;
native Docker Sandboxes and OpenCode files are passed through to their vendors
and inspected explicitly by other modules.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Generator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from types import MappingProxyType
from typing import Any, cast
from urllib.parse import urlparse

from sandboxspec.adapters import catalog_repository
from sandboxspec.adapters.catalog_repository import CatalogRepository
from sandboxspec.domain import catalog as catalog_domain
from sandboxspec.domain import values, variables
from sandboxspec.domain.catalog import (
    CatalogEntry,
    PlatformSpec,
    ProfileSpec,
    SecretCatalog,
    TemplateSpec,
)
from sandboxspec.domain.errors import ConfigError
from sandboxspec.domain.guardrails import validate_mode
from sandboxspec.domain.values import (
    _bool,
    _enum,
    _list,
    _mapping,
    _str,
)

PACKAGE_ROOT = Path(__file__).resolve().parent
DEFAULT_CATALOG_ROOT = PACKAGE_ROOT / "data"
WORKSPACE_DIR = values.WORKSPACE_DIR
WORKSPACE_MANIFEST = values.WORKSPACE_MANIFEST
CATALOG_PREFIX = values.CATALOG_PREFIX
NAMED_CONFIG_KINDS = values.NAMED_CONFIG_KINDS
CatalogLayer = catalog_domain.CatalogLayer

MAX_CONFIG_BYTES = values.MAX_CONFIG_BYTES
MAX_DEPTH = values.MAX_DEPTH
MAX_ITEMS = values.MAX_ITEMS
MAX_NATIVE_VALUE_DEPTH = values.MAX_NATIVE_VALUE_DEPTH
CONTROL_CHAR_LIMIT = values.CONTROL_CHAR_LIMIT
HOST_PORT_RANGE_SIZE = values.HOST_PORT_RANGE_SIZE

PROJECT_NAME_RE = values.PROJECT_NAME_RE
PROFILE_NAME_RE = values.PROFILE_NAME_RE
SETTING_KEY_RE = values.SETTING_KEY_RE
PACKAGE_RE = values.PACKAGE_RE
GUEST_PATH_RE = values.GUEST_PATH_RE
RESERVED_PROJECT_NAMES = values.RESERVED_PROJECT_NAMES

# Compatibility wrappers reach the file adapter through the catalog adapter so
# config keeps one ignored adapter edge while the layers migrate.
config_files = catalog_repository.config_files

file_sha256 = config_files.file_sha256
file_sha256_str = config_files.file_sha256_str
resolve_repo_path = config_files.resolve_repo_path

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


def load_yaml(path: str | Path, *, max_bytes: int = MAX_CONFIG_BYTES) -> Any:
    """Load one safe YAML document, rejecting duplicate keys and merge keys."""
    return config_files.load_yaml(path, max_bytes=max_bytes)


def load_json(path: str | Path, *, max_bytes: int = MAX_CONFIG_BYTES) -> Any:
    """Load a JSON document, rejecting duplicate keys and non-finite values."""
    return config_files.load_json(path, max_bytes=max_bytes)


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


def _catalog_repository(
    repo_root: str | Path, settings: AppSettings | None = None
) -> CatalogRepository:
    resolved = settings if settings is not None else current_settings()
    return CatalogRepository(repo_root, settings=resolved)


def catalog_reference_exists(
    repo_root: str | Path,
    relative: str,
    *,
    allowed_suffixes: tuple[str, ...] | None = None,
    settings: AppSettings | None = None,
) -> bool:
    """Return whether a catalog-relative file exists in shipped or user layers."""
    return _catalog_repository(repo_root, settings).catalog_reference_exists(
        relative, allowed_suffixes=allowed_suffixes
    )


def list_named_configs(
    repo_root: str | Path,
    kind: str,
    *,
    project_root: str | Path | None = None,
    settings: AppSettings | None = None,
) -> list[CatalogEntry]:
    """List effective named profiles or templates with layer provenance."""
    return _catalog_repository(repo_root, settings).list_named(kind, project_root)


def platform_config_path(repo_root: str | Path, *, settings: AppSettings | None = None) -> Path:
    """Return the effective platform configuration path."""
    return _catalog_repository(repo_root, settings).platform_config_path()


@dataclass(frozen=True)
class WorkspaceLocation:
    """Discovered project-owned sandbox configuration location."""

    project_root: Path
    manifest: Path


def workspace_config_dir(project_root: str | Path) -> Path:
    """Return the project-owned sandbox configuration directory."""
    return values.workspace_config_dir(project_root)


def workspace_manifest_path(project_root: str | Path) -> Path:
    """Return the project-owned workspace manifest path."""
    return values.workspace_manifest_path(project_root)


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
    return _catalog_repository(repo_root).resolve_reference(
        reference,
        project_root=project_root,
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
    return _catalog_repository(repo_root, settings).resolve_named_config(
        kind, name, project_root=project_root
    )


def validate_setting_key(key: str, where: str = "setting") -> str:
    """Validate a native setting name used in trusted configuration."""
    return values.validate_setting_key(key, where)


def validate_native_value(value: Any, where: str, *, depth: int = 0) -> None:
    """Validate a JSON-compatible native setting value."""
    values.validate_native_value(value, where, depth=depth)


def validate_project_name(name: Any, where: str = "project.name") -> str:
    """Validate a project name against the reserved-name policy."""
    return values.validate_project_name(name, where)


def validate_guest_path(value: Any, where: str) -> str:
    """Validate a safe absolute path inside the guest."""
    return values.validate_guest_path(value, where)


def validate_host_port(value: Any, where: str) -> int:
    """Validate a TCP or UDP host port."""
    return values.validate_host_port(value, where)


def normalize_inference_endpoint(value: str, where: str = "inference endpoint") -> tuple[str, str]:
    """Validate an absolute HTTP(S) inference endpoint and return endpoint and destination."""
    # import-linter 2.18 cannot allow urllib.parse selectively in domain code;
    # inject the stdlib parser at this boundary so endpoint rules stay pure.
    return values.normalize_inference_endpoint(value, where, parse_url=urlparse)


def inference_endpoint_destination(value: str, where: str = "inference endpoint") -> str:
    """Return the exact ``host:port`` network destination for an inference endpoint."""
    return normalize_inference_endpoint(value, where)[1]


def validate_rule(
    entry: Any,
    where: str,
    *,
    decision: str,
    allow_template: bool = False,
) -> dict[str, Any]:
    """Validate and normalize one network rule entry."""
    rule = values.validate_rule(entry, where, decision=decision, allow_template=allow_template)
    return cast("dict[str, Any]", rule)


def load_platform(repo_root: str | Path, *, settings: AppSettings | None = None) -> PlatformSpec:
    """Load and validate the platform baseline envelope."""
    return _catalog_repository(repo_root, settings).platform()


def load_profile(
    repo_root: str | Path,
    reference: str,
    *,
    project_root: str | Path | None = None,
    settings: AppSettings | None = None,
) -> ProfileSpec:
    """Load and validate a network profile by name or configuration reference."""
    return _catalog_repository(repo_root, settings).profile(reference, project_root=project_root)


def load_template(
    repo_root: str | Path,
    reference: str,
    *,
    project_root: str | Path | None = None,
    settings: AppSettings | None = None,
) -> TemplateSpec:
    """Load and validate a guest template manifest by name or configuration reference."""
    return _catalog_repository(repo_root, settings).template(reference, project_root=project_root)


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
) -> SecretCatalog:
    """Load and validate secret catalog metadata without values."""
    return _catalog_repository(repo_root, settings).secrets_catalog()
