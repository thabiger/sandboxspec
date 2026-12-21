"""Compatibility shim for the file-backed state store adapter.

The implementation lives in :mod:`sandboxspec.adapters.state_store`. Legacy
imports keep working with active configuration snapshot defaults for settings,
clock and the default state root; new callers inject settings/clock explicitly.
"""

from __future__ import annotations

from pathlib import Path

from sandboxspec import config
from sandboxspec.adapters import state_store as _adapter
from sandboxspec.adapters.state_store import (
    BACKUP_ID_RE,
    RECEIPT_SCHEMA,
    BackupIndex,
    BackupIndexEntry,
    Receipt,
    _ensure_private_dir,
    atomic_write_bytes,
    atomic_write_json,
    atomic_write_text,
    hash_files,
    read_json,
    secure_umask,
    validate_backup_id,
)

Clock = config.Clock


def default_state_root(settings: config.AppSettings | None = None) -> Path:
    """Return the default runtime state root outside the repository."""
    resolved = settings if settings is not None else config.current_settings()
    return _adapter.default_state_root(resolved)


def utc_now(clock: config.Clock | None = None) -> str:
    """Return the current UTC timestamp in ISO-8601 form from an injected clock.

    Args:
        clock: Optional callable returning a timezone-aware datetime; defaults
            to the active settings snapshot clock.
    """
    resolved = clock if clock is not None else config.current_settings().clock
    return _adapter.utc_now(resolved)


class StateStore(_adapter.StateStore):
    """Compatibility state store defaulting settings from the active config snapshot."""

    def __init__(
        self,
        root: str | Path | None = None,
        *,
        repo_root: str | Path | None = None,
        settings: config.AppSettings | None = None,
        clock: config.Clock | None = None,
    ) -> None:
        """Create private state directories using explicit or active settings."""
        resolved = settings if settings is not None else config.current_settings()
        super().__init__(root, repo_root=repo_root, settings=resolved, clock=clock)


__all__ = [
    "BACKUP_ID_RE",
    "RECEIPT_SCHEMA",
    "BackupIndex",
    "BackupIndexEntry",
    "Clock",
    "Receipt",
    "StateStore",
    "_ensure_private_dir",
    "atomic_write_bytes",
    "atomic_write_json",
    "atomic_write_text",
    "default_state_root",
    "hash_files",
    "read_json",
    "secure_umask",
    "utc_now",
    "validate_backup_id",
]
