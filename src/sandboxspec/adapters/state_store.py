"""File-backed private state store: receipts, evidence, journal, locks, index.

Native Docker Sandboxes state remains authoritative. This adapter persists
intent, receipts, evidence, journal events, advisory locks and the backup index
under a private state root; callers provide settings/clock views through ports
instead of importing application configuration.
"""

from __future__ import annotations

import builtins
import contextlib
import fcntl
import hashlib
import json
import os
import re
import tempfile
from collections.abc import Generator, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import cast

from sandboxspec.domain.errors import ConfigError, RuntimeFailure
from sandboxspec.domain.operations import LockWaitMode
from sandboxspec.domain.project import (
    BACKUP_ID_RE,
    RECEIPT_SCHEMA,
    BackupIndexEntry,
    Receipt,
    validate_backup_id,
    validate_receipt_project,
)
from sandboxspec.services.ports import Clock, StateRepository, StateSettings

_EVIDENCE_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,100}")
_LOCK_NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,100}")

__all__ = [
    "BACKUP_ID_RE",
    "RECEIPT_SCHEMA",
    "BackupIndex",
    "BackupIndexEntry",
    "Clock",
    "Receipt",
    "StateStore",
    "atomic_write_bytes",
    "atomic_write_json",
    "atomic_write_text",
    "default_state_root",
    "format_backup_timestamp",
    "format_utc_timestamp",
    "hash_files",
    "read_json",
    "secure_umask",
    "utc_clock",
    "utc_now",
    "validate_backup_id",
]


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


def default_state_root(settings: StateSettings) -> Path:
    """Return the default runtime state root from injected settings."""
    return settings.state_root()


def utc_now(clock: Clock | None = None) -> str:
    """Return the current UTC timestamp in ISO-8601 ``Z`` form."""
    resolved = clock if clock is not None else utc_clock
    return format_utc_timestamp(resolved())


@contextlib.contextmanager
def secure_umask() -> Generator[None, None, None]:
    """Temporarily set a private process umask."""
    previous = os.umask(0o077)
    try:
        yield
    finally:
        os.umask(previous)


def _ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    stat = path.stat()
    if stat.st_mode & 0o077:
        path.chmod(0o700)


def atomic_write_bytes(path: str | Path, data: bytes, *, mode: int = 0o600) -> None:
    """Atomically write private bytes with fsync and replace."""
    target = Path(path)
    _ensure_private_dir(target.parent)
    fd, temporary = tempfile.mkstemp(prefix=f".{target.name}.", dir=str(target.parent))
    temporary_path = Path(temporary)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        temporary_path.chmod(mode)
        temporary_path.replace(target)
    finally:
        with contextlib.suppress(FileNotFoundError):
            temporary_path.unlink()


def atomic_write_text(path: str | Path, text: str, *, mode: int = 0o600) -> None:
    """Atomically write private UTF-8 text."""
    atomic_write_bytes(path, text.encode("utf-8"), mode=mode)


def atomic_write_json(path: str | Path, value: object, *, mode: int = 0o600) -> None:
    """Atomically write sorted private JSON with a trailing newline."""
    atomic_write_text(path, json.dumps(value, indent=2, sort_keys=True) + "\n", mode=mode)


def read_json(path: str | Path) -> object:
    """Read a JSON file."""
    with Path(path).open("r", encoding="utf-8") as handle:
        return json.load(handle)


def hash_files(paths: Mapping[str, str | Path]) -> dict[str, str]:
    """Return SHA-256 hashes for a mapping of labels to paths."""
    result: dict[str, str] = {}
    for label, path in sorted(paths.items()):
        digest = hashlib.sha256()
        with Path(path).open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        result[label] = digest.hexdigest()
    return result


def _plain_json(value: object) -> object:
    if isinstance(value, Mapping):
        return {str(key): _plain_json(child) for key, child in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain_json(child) for child in value]
    return value


def _receipt_payload(receipt: Receipt | Mapping[str, object]) -> dict[str, object]:
    if isinstance(receipt, Receipt):
        return receipt.to_dict()
    if isinstance(receipt, Mapping):
        return cast("dict[str, object]", _plain_json(receipt))
    raise ConfigError("receipt must be a mapping")


def _resolve_root(root: str | Path | None, settings: StateSettings | None) -> Path:
    if root is not None:
        return Path(root).expanduser().resolve()
    if settings is not None:
        return Path(settings.state_root()).resolve()
    raise ConfigError("state root or settings are required")


def _resolve_clock(settings: StateSettings | None, clock: Clock | None) -> Clock:
    if clock is not None:
        return clock
    if settings is not None:
        return settings.clock
    return utc_clock


class StateStore:
    """Private runtime state directories, receipts, evidence, journal and locks."""

    root: Path
    clock: Clock

    def __init__(
        self,
        root: str | Path | None = None,
        *,
        repo_root: str | Path | None = None,
        settings: StateSettings | None = None,
        clock: Clock | None = None,
    ) -> None:
        """Create private state directories, refusing state inside the repository."""
        self.root = _resolve_root(root, settings)
        self.clock = _resolve_clock(settings, clock)
        if repo_root is not None:
            repo = Path(repo_root).resolve()
            if self.root.is_relative_to(repo):
                raise ConfigError(
                    f"runtime state must live outside the management repository; "
                    f"refusing {self.root}"
                )
        with secure_umask():
            _ensure_private_dir(self.root)
            for name in ("receipts", "locks", "plans", "backups", "evidence", "journal"):
                _ensure_private_dir(self.root / name)

    def now(self) -> str:
        """Return the current UTC timestamp string from this store's clock."""
        return format_utc_timestamp(self.clock())

    def path(self, *parts: str) -> Path:
        """Build a validated path under the state root."""
        path = self.root
        for part in parts:
            if not part or "/" in part or part in {".", ".."}:
                raise ConfigError(f"invalid state path component: {part!r}")
            path = path / part
        return path

    def receipt_path(self, project: str) -> Path:
        """Return the validated receipt path for a project."""
        validate_receipt_project(project)
        return self.path("receipts", f"{project}.json")

    def write_receipt(self, project: str, receipt: Receipt | Mapping[str, object]) -> Path:
        """Atomically write a project receipt, preserving legacy JSON defaults."""
        payload = _receipt_payload(receipt)
        payload.setdefault("schema_version", RECEIPT_SCHEMA)
        payload.setdefault("project", project)
        payload.setdefault("updated_at", self.now())
        path = self.receipt_path(project)
        atomic_write_json(path, payload)
        return path

    def read_receipt(self, project: str) -> Receipt | None:
        """Read and parse a project receipt, or return None when absent."""
        path = self.receipt_path(project)
        if not path.exists():
            return None
        value = read_json(path)
        if not isinstance(value, Mapping):
            raise RuntimeFailure(f"receipt is not a mapping: {path}")
        return Receipt.from_dict(cast("Mapping[str, object]", value))

    def evidence_path(self, name: str) -> Path:
        """Return a validated evidence path."""
        if not _EVIDENCE_NAME_RE.fullmatch(name):
            raise ConfigError(f"invalid evidence name: {name!r}")
        return self.path("evidence", name)

    def write_evidence(self, name: str, value: object) -> Path:
        """Atomically write JSON evidence."""
        path = self.evidence_path(name)
        atomic_write_json(path, value)
        return path

    def journal(self, event: str, details: Mapping[str, object]) -> None:
        """Append one event to the operation journal."""
        line = {"at": self.now(), "event": str(event), "details": dict(details)}
        path = self.path("journal", "operations.jsonl")
        with path.open("a", encoding="utf-8") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                handle.write(json.dumps(line, sort_keys=True) + "\n")
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            handle.flush()
            os.fsync(handle.fileno())

    @contextlib.contextmanager
    def lock(
        self,
        name: str,
        *,
        wait_mode: LockWaitMode = LockWaitMode.BLOCKING,
    ) -> Generator[None, None, None]:
        """Hold an exclusive advisory lock for a named operation.

        Args:
            name: Validated lowercase lock name.
            wait_mode: Block until available or fail immediately when held.

        Yields:
            ``None`` while the exclusive lock is held.

        Raises:
            ConfigError: The lock name is invalid.
            RuntimeFailure: A nonblocking lock is already held.
        """
        if not _LOCK_NAME_RE.fullmatch(name):
            raise ConfigError(f"invalid lock name: {name!r}")
        path = self.path("locks", f"{name}.lock")
        with path.open("a+", encoding="utf-8") as handle:
            flags = (
                fcntl.LOCK_EX
                if wait_mode is LockWaitMode.BLOCKING
                else fcntl.LOCK_EX | fcntl.LOCK_NB
            )
            try:
                fcntl.flock(handle.fileno(), flags)
            except BlockingIOError as exc:
                raise RuntimeFailure(f"lock is already held: {name}") from exc
            try:
                yield
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


class BackupIndex:
    """Persistent index of created backups backed by a state repository."""

    def __init__(self, state: StateRepository) -> None:
        """Bind the backup index to a state repository."""
        self.state = state
        self.path = state.path("backups", "index.json")

    def load(self) -> builtins.list[BackupIndexEntry]:
        """Load typed backup index entries in stored order."""
        if not self.path.exists():
            return []
        value = read_json(self.path)
        if not isinstance(value, list):
            raise RuntimeFailure("backup index is not a list")
        entries: list[BackupIndexEntry] = []
        for item in value:
            if not isinstance(item, Mapping):
                raise ConfigError("backup index entry must be a mapping")
            entries.append(BackupIndexEntry.from_dict(cast("Mapping[str, object]", item)))
        return entries

    def list(self) -> builtins.list[BackupIndexEntry]:
        """Return all backup index entries in stored order."""
        return self.load()

    def add(self, entry: BackupIndexEntry | Mapping[str, object]) -> None:
        """Add or replace a backup index entry."""
        if isinstance(entry, BackupIndexEntry):
            model = entry
        else:
            if not isinstance(entry, Mapping):
                raise ConfigError("backup index entry must be a mapping")
            validate_backup_id(str(entry.get("backup_id", "")))
            model = BackupIndexEntry.from_dict(entry)
        entries = [item for item in self.load() if item.backup_id != model.backup_id]
        entries.append(model)
        atomic_write_json(self.path, [item.to_dict() for item in entries])

    def prune(self, *, retention_count: int) -> builtins.list[str]:
        """Remove old backup directories while retaining the newest entries."""
        entries = self.load()
        complete = [entry for entry in entries if entry.complete]
        if len(complete) <= retention_count:
            return []
        ordered = sorted(complete, key=lambda item: item.created_at)
        remove = ordered[: max(0, len(complete) - retention_count)]
        keep = [entry for entry in entries if entry not in remove]
        removed: list[str] = []
        for entry in remove:
            path = Path(entry.path).expanduser()
            try:
                validate_backup_id(entry.backup_id)
            except ConfigError:
                continue
            archive = path / "backup.tar.gz"
            manifest = path / "manifest.json"
            with contextlib.suppress(FileNotFoundError):
                archive.unlink()
            with contextlib.suppress(FileNotFoundError):
                manifest.unlink()
            with contextlib.suppress(OSError):
                path.rmdir()
            removed.append(entry.backup_id)
        atomic_write_json(self.path, [entry.to_dict() for entry in keep])
        return removed

    def find(self, backup_id: str) -> BackupIndexEntry | None:
        """Return the first entry matching a backup ID, or None."""
        for entry in self.load():
            if entry.backup_id == backup_id:
                return entry
        return None

    def latest(self, project: str) -> BackupIndexEntry | None:
        """Return the newest complete entry for a project, or None."""
        entries = [entry for entry in self.load() if entry.project == project and entry.complete]
        if not entries:
            return None
        return sorted(entries, key=lambda entry: entry.created_at)[-1]
