"""Ports (Protocols) and clock alias used by state and service adapters.

The protocols are expressed in domain language and stay free of I/O libraries,
configuration imports and adapter implementations. Adapters satisfy them
structurally.
"""

from __future__ import annotations

import builtins
from collections.abc import Callable, Mapping, Sequence
from contextlib import AbstractContextManager
from datetime import datetime
from pathlib import Path
from typing import Protocol, runtime_checkable

from sandboxspec.domain.project import BackupIndexEntry, Receipt
from sandboxspec.domain.settings import SettingChange, SettingMeta

Clock = Callable[[], datetime]


@runtime_checkable
class StateSettings(Protocol):
    """Minimal settings view needed to construct a state repository."""

    @property
    def clock(self) -> Clock:
        """Return the injected timezone-aware UTC clock."""

    def state_root(self) -> Path:
        """Return the default runtime state root."""


Settings = StateSettings


@runtime_checkable
class NativeSettingsGateway(Protocol):
    """Native setting metadata and set/unset command execution gateway."""

    def load_metadata(self, extra_keys: Sequence[str] = ()) -> dict[str, SettingMeta]:
        """Load installed metadata, querying declared hidden keys per key."""

    def get_metadata(self, key: str) -> SettingMeta:
        """Load metadata for one native setting key."""

    def execute(self, change: SettingChange) -> None:
        """Execute one reviewed native setting set or unset command."""


@runtime_checkable
class ReceiptRepository(Protocol):
    """Receipt path, read and write operations for one project."""

    def receipt_path(self, project: str) -> Path:
        """Return the validated receipt path for a project."""

    def write_receipt(self, project: str, receipt: Receipt | Mapping[str, object]) -> Path:
        """Atomically persist a project receipt."""

    def read_receipt(self, project: str) -> Receipt | None:
        """Read and parse a project receipt, or return None."""


@runtime_checkable
class EvidenceStore(Protocol):
    """Private read-only evidence writes."""

    def evidence_path(self, name: str) -> Path:
        """Return the validated evidence path for a name."""

    def write_evidence(self, name: str, value: object) -> Path:
        """Atomically write JSON evidence and return its path."""


@runtime_checkable
class Journal(Protocol):
    """Append-only operation audit journal."""

    def journal(self, event: str, details: Mapping[str, object]) -> None:
        """Append one operation event with structured details."""


@runtime_checkable
class Lock(Protocol):
    """Exclusive advisory lock acquisition for state operations."""

    def lock(self, name: str, *, blocking: bool = True) -> AbstractContextManager[None]:
        """Hold a named exclusive lock for the context duration."""


@runtime_checkable
class StateRepository(ReceiptRepository, EvidenceStore, Journal, Lock, Protocol):
    """Cohesive private state repository: receipts, evidence, journal and locks."""

    @property
    def root(self) -> Path:
        """Return the resolved private state root."""

    @property
    def clock(self) -> Clock:
        """Return the injected UTC clock."""

    def now(self) -> str:
        """Return the current UTC timestamp in legacy ISO-8601 form."""

    def path(self, *parts: str) -> Path:
        """Build a validated path beneath the private state root."""


@runtime_checkable
class BackupIndexRepository(Protocol):
    """Persistent backup index operations over typed index entries."""

    @property
    def path(self) -> Path:
        """Return the backup index JSON path."""

    def list(self) -> builtins.list[BackupIndexEntry]:
        """Return all backup index entries in stored order."""

    def load(self) -> builtins.list[BackupIndexEntry]:
        """Load all backup index entries (legacy alias for ``list``)."""

    def add(self, entry: BackupIndexEntry | Mapping[str, object]) -> None:
        """Add or replace one backup index entry."""

    def prune(self, *, retention_count: int) -> builtins.list[str]:
        """Remove older complete entries while keeping the newest count."""

    def find(self, backup_id: str) -> BackupIndexEntry | None:
        """Return the first entry matching a backup ID, or None."""

    def latest(self, project: str) -> BackupIndexEntry | None:
        """Return the newest complete entry for a project, or None."""
