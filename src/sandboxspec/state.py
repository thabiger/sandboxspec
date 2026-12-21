"""Minimal receipts, locks, atomic state and audit journal.

Native Docker Sandboxes state remains authoritative. This module stores only
declared intent, hashes, ownership evidence and incomplete-operation notes.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import re
import tempfile
from collections.abc import Generator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sandboxspec import config
from sandboxspec.domain.errors import ConfigError, RuntimeFailure

BACKUP_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,63}$")
RECEIPT_SCHEMA = 1


def default_state_root(settings: config.AppSettings | None = None) -> Path:
    """Return the default runtime state root outside the repository."""
    resolved = settings if settings is not None else config.current_settings()
    return resolved.state_root()


@contextlib.contextmanager
def secure_umask() -> Generator[None, None, None]:
    """Temporarily set a private process umask."""
    previous = os.umask(0o077)
    try:
        yield
    finally:
        os.umask(previous)


def utc_now(clock: config.Clock | None = None) -> str:
    """Return the current UTC timestamp in ISO-8601 form from an injected clock.

    Args:
        clock: Optional callable returning a timezone-aware datetime; defaults
            to the active settings snapshot clock.
    """
    resolved = clock if clock is not None else config.current_settings().clock
    return config.format_utc_timestamp(resolved())


def validate_backup_id(value: str) -> str:
    """Validate a backup ID suitable for a state directory."""
    if not BACKUP_ID_RE.fullmatch(value):
        raise ConfigError(f"invalid backup id: {value!r}")
    return value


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


def atomic_write_json(path: str | Path, value: Any, *, mode: int = 0o600) -> None:
    """Atomically write sorted private JSON."""
    atomic_write_text(path, json.dumps(value, indent=2, sort_keys=True) + "\n", mode=mode)


def read_json(path: str | Path) -> Any:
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


class StateStore:
    """Private runtime state directories, receipts, evidence and locks."""

    def __init__(
        self,
        root: str | Path | None = None,
        *,
        repo_root: str | Path | None = None,
        settings: config.AppSettings | None = None,
        clock: config.Clock | None = None,
    ) -> None:
        """Create private state directories, refusing state inside the repository."""
        resolved_settings = settings if settings is not None else config.current_settings()
        self.root = (
            Path(root).expanduser().resolve()
            if root is not None
            else resolved_settings.state_root().resolve()
        )
        self.clock = clock if clock is not None else resolved_settings.clock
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
        return config.format_utc_timestamp(self.clock())

    def path(self, *parts: str) -> Path:
        """Build a validated path under the state root."""
        path = self.root
        for part in parts:
            if not part or "/" in part or part in {".", ".."}:
                raise ConfigError(f"invalid state path component: {part!r}")
            path = path / part
        return path

    def receipt_path(self, project: str) -> Path:
        """Return the receipt path for a project."""
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,46}[a-z0-9]?", project):
            raise ConfigError(f"invalid project name for receipt: {project!r}")
        return self.path("receipts", f"{project}.json")

    def write_receipt(self, project: str, receipt: dict[str, Any]) -> Path:
        """Atomically write a project receipt."""
        payload = dict(receipt)
        payload.setdefault("schema_version", RECEIPT_SCHEMA)
        payload.setdefault("project", project)
        payload.setdefault("updated_at", self.now())
        path = self.receipt_path(project)
        atomic_write_json(path, payload)
        return path

    def read_receipt(self, project: str) -> dict[str, Any] | None:
        """Read a project receipt or return None."""
        path = self.receipt_path(project)
        if not path.exists():
            return None
        value = read_json(path)
        if not isinstance(value, dict):
            raise RuntimeFailure(f"receipt is not a mapping: {path}")
        return value

    def evidence_path(self, name: str) -> Path:
        """Return a validated evidence path."""
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,100}", name):
            raise ConfigError(f"invalid evidence name: {name!r}")
        return self.path("evidence", name)

    def write_evidence(self, name: str, value: Any) -> Path:
        """Atomically write JSON evidence."""
        path = self.evidence_path(name)
        atomic_write_json(path, value)
        return path

    def journal(self, event: str, details: Mapping[str, Any]) -> None:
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
    def lock(self, name: str, *, blocking: bool = True) -> Generator[None, None, None]:
        """Hold an exclusive advisory lock for a named operation."""
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,100}", name):
            raise ConfigError(f"invalid lock name: {name!r}")
        path = self.path("locks", f"{name}.lock")
        with path.open("a+", encoding="utf-8") as handle:
            flags = fcntl.LOCK_EX if blocking else fcntl.LOCK_EX | fcntl.LOCK_NB
            try:
                fcntl.flock(handle.fileno(), flags)
            except BlockingIOError as exc:
                raise RuntimeFailure(f"lock is already held: {name}") from exc
            try:
                yield
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


@dataclass(frozen=True)
class BackupIndexEntry:
    """One complete backup entry in the backup index."""

    backup_id: str
    project: str
    path: str
    created_at: str
    complete: bool


class BackupIndex:
    """Persistent index of created backups."""

    def __init__(self, state: StateStore) -> None:
        """Bind the backup index to a state store."""
        self.state = state
        self.path = state.path("backups", "index.json")

    def load(self) -> list[dict[str, Any]]:
        """Load backup index entries."""
        if not self.path.exists():
            return []
        value = read_json(self.path)
        if not isinstance(value, list):
            raise RuntimeFailure("backup index is not a list")
        return value

    def add(self, entry: Mapping[str, Any]) -> None:
        """Add or replace a backup index entry."""
        backup_id = validate_backup_id(str(entry.get("backup_id", "")))
        entries = self.load()
        entries = [item for item in entries if item.get("backup_id") != backup_id]
        entries.append(dict(entry))
        atomic_write_json(self.path, entries)

    def prune(self, *, retention_count: int) -> list[str]:
        """Remove old backup directories while retaining the newest entries."""
        entries = self.load()
        complete = [entry for entry in entries if entry.get("complete")]
        if len(complete) <= retention_count:
            return []
        ordered = sorted(complete, key=lambda item: item.get("created_at", ""))
        remove = ordered[: max(0, len(complete) - retention_count)]
        keep = [entry for entry in entries if entry not in remove]
        removed: list[str] = []
        for entry in remove:
            path = Path(str(entry.get("path", ""))).expanduser()
            backup_id = str(entry.get("backup_id", ""))
            try:
                validate_backup_id(backup_id)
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
            removed.append(backup_id)
        atomic_write_json(self.path, keep)
        return removed
