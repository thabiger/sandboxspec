"""Immutable application settings snapshot, settings scope and clock helpers.

Catalog loading, manifest validation and safe file I/O live in
``adapters.catalog_repository``, ``domain.project`` and
``adapters.config_files``. This module keeps only the environment-derived
``AppSettings`` snapshot, its context binding, UTC timestamp formatting and the
four minimal compatibility wrappers consumed by CLI contract tests.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Generator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from types import MappingProxyType

from sandboxspec.adapters import catalog_repository
from sandboxspec.domain.errors import ConfigError

_DEFAULT_CATALOG_ROOT = Path(__file__).resolve().parent / "data"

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
        root = Path(override).expanduser().resolve() if override else _DEFAULT_CATALOG_ROOT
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


def platform_config_path(repo_root: str | Path, *, settings: AppSettings | None = None) -> Path:
    """Return the effective platform configuration path."""
    resolved = settings if settings is not None else current_settings()
    repository = catalog_repository.CatalogRepository(repo_root, settings=resolved)
    return repository.platform_config_path()


file_sha256 = catalog_repository.config_files.file_sha256
