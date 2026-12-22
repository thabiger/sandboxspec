"""File-backed backup archive validation, hashing, staging and manifest adapter.

Safety note: archive validation rejects traversal, absolute, empty or duplicate
paths, escaping links, special files and oversized archives before publication;
manifest writes stay private and atomic under the state root.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import tarfile
from collections.abc import Mapping
from pathlib import Path
from typing import cast

from sandboxspec.adapters.state_store import BackupIndex, atomic_write_json
from sandboxspec.domain.backup import (
    validate_host_skipped_manifest,
    validate_manifest_complete,
    validate_manifest_document,
)
from sandboxspec.domain.errors import BackupError
from sandboxspec.domain.project import BackupIndexEntry
from sandboxspec.services.ports import BackupArchiveGateway, StateRepository


def _validate_entry_traversal(name: str) -> None:
    if name.startswith(("/", "..")) or "/../" in name or name == "..":
        raise BackupError(f"archive entry escapes the workspace: {name!r}")


def _validate_entry_parts(name: str, path: Path) -> None:
    if any(part == ".." for part in path.parts):
        raise BackupError(f"archive entry contains ..: {name!r}")
    if any(part == "" for part in path.parts):
        raise BackupError(f"archive entry has an empty component: {name!r}")


def _validate_entry_name(name: str) -> None:
    if name in {".", "./"}:
        return
    path = Path(name)
    _validate_entry_traversal(name)
    _validate_entry_parts(name, path)


def _validate_link(member: tarfile.TarInfo) -> None:
    if not (member.issym() or member.islnk()):
        return
    target = member.linkname
    if target.startswith("/") or ".." in Path(target).parts:
        raise BackupError(f"archive link escapes the workspace: {member.name!r} -> {target!r}")


def _validate_member_name(member: tarfile.TarInfo, seen: set[str]) -> None:
    _validate_entry_name(member.name)
    normalized = str(Path(member.name))
    if normalized in seen:
        raise BackupError(f"archive contains a duplicate path: {member.name!r}")
    seen.add(normalized)


def _validate_member_kind(member: tarfile.TarInfo) -> None:
    if member.isdev() or member.isfifo():
        raise BackupError(f"archive contains a special file: {member.name!r}")


def _validate_member(member: tarfile.TarInfo, seen: set[str]) -> None:
    _validate_member_name(member, seen)
    _validate_member_kind(member)
    _validate_link(member)


def _accumulate_uncompressed_size(
    total: int,
    member: tarfile.TarInfo,
    *,
    max_bytes: int,
) -> int:
    updated = total + max(0, member.size)
    if updated > max_bytes:
        raise BackupError("archive exceeds the uncompressed size limit")
    return updated


def _archive_members(archive: Path, *, max_bytes: int) -> list[tarfile.TarInfo]:
    total = 0
    seen: set[str] = set()
    members: list[tarfile.TarInfo] = []
    try:
        with tarfile.open(archive, "r:gz") as handle:
            for member in handle:
                _validate_member(member, seen)
                total = _accumulate_uncompressed_size(total, member, max_bytes=max_bytes)
                members.append(member)
    except tarfile.TarError as exc:
        raise BackupError(f"invalid tar archive: {exc}") from exc
    return members


def _read_manifest_json(path: Path) -> object:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise BackupError(f"backup manifest is invalid JSON: {exc}") from exc


def _archive_record(manifest: Mapping[str, object]) -> Mapping[str, object]:
    archive_record = manifest.get("archive")
    if not isinstance(archive_record, dict):
        raise BackupError("backup archive metadata is missing")
    return cast("Mapping[str, object]", archive_record)


def _archive_file(directory: Path, archive_record: Mapping[str, object]) -> Path:
    archive = directory / str(archive_record.get("path", "backup.tar.gz"))
    if not archive.is_file():
        raise BackupError("backup archive is missing")
    return archive


class ArchiveStore(BackupArchiveGateway):
    """File-backed archive safety, staging, manifest and backup index adapter."""

    def free_gib(self, path: str | Path) -> float:
        """Return available filesystem space in gibibytes for a path."""
        usage = shutil.disk_usage(path)
        return usage.free / (1024**3)

    def validate_archive(
        self, path: str | Path, *, max_uncompressed_gib: int
    ) -> list[tarfile.TarInfo]:
        """Validate a tar archive and return its inspected members in order."""
        archive = Path(path)
        if not archive.is_file():
            raise BackupError(f"backup archive is missing: {archive}")
        return _archive_members(archive, max_bytes=max_uncompressed_gib * 1024**3)

    def sha256(self, path: str | Path) -> str:
        """Return the SHA-256 digest of a file using streaming reads."""
        digest = hashlib.sha256()
        with Path(path).open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def file_size(self, path: str | Path) -> int:
        """Return the byte size of a file path."""
        return Path(path).stat().st_size

    def path_exists(self, path: str | Path) -> bool:
        """Return whether a filesystem path exists."""
        return Path(path).exists()

    def directory_exists(self, path: str | Path) -> bool:
        """Return whether a filesystem path is an existing directory."""
        return Path(path).is_dir()

    def create_staging(self, staging: Path) -> None:
        """Create a private backup staging directory."""
        staging.mkdir(parents=True, mode=0o700)

    def write_manifest(self, staging: Path, manifest: Mapping[str, object]) -> None:
        """Atomically write sorted manifest JSON with private permissions."""
        atomic_write_json(staging / "manifest.json", manifest)

    def publish_staging(self, staging: Path, final: Path) -> None:
        """Move a completed staging directory into its final backup directory."""
        staging.replace(final)

    def discard_staging(self, staging: Path) -> None:
        """Remove a staging directory after a failed backup."""
        shutil.rmtree(staging, ignore_errors=True)

    def load_manifest(self, backup_dir: str | Path) -> dict[str, object]:
        """Load and schema-check a backup manifest.

        Raises:
            BackupError: The manifest file is missing, not JSON or malformed.
        """
        path = Path(backup_dir) / "manifest.json"
        if not path.is_file():
            raise BackupError(f"backup manifest is missing: {path}")
        return validate_manifest_document(_read_manifest_json(path))

    def _verify_archive_checksum(self, archive: Path, archive_record: Mapping[str, object]) -> None:
        expected = archive_record.get("sha256")
        if not isinstance(expected, str) or self.sha256(archive) != expected:
            raise BackupError("backup archive checksum does not match the manifest")

    def _guest_archive_path(self, directory: Path, manifest: Mapping[str, object]) -> Path:
        archive_record = _archive_record(manifest)
        archive = _archive_file(directory, archive_record)
        self._verify_archive_checksum(archive, archive_record)
        return archive

    def _validate_guest_backup(
        self,
        directory: Path,
        manifest: Mapping[str, object],
        *,
        max_uncompressed_gib: int,
    ) -> None:
        archive = self._guest_archive_path(directory, manifest)
        self.validate_archive(archive, max_uncompressed_gib=max_uncompressed_gib)
        validate_manifest_complete(manifest)

    def validate_backup(
        self, backup_dir: str | Path, *, max_uncompressed_gib: int
    ) -> dict[str, object]:
        """Validate a backup manifest, archive checksum and archive members.

        Args:
            backup_dir: Completed backup directory containing the manifest.
            max_uncompressed_gib: Maximum allowed uncompressed archive size.

        Returns:
            The validated manifest document.

        Raises:
            BackupError: The manifest, archive or completion rules do not hold.
        """
        directory = Path(backup_dir)
        manifest = self.load_manifest(directory)
        workspace_backup = manifest.get("workspace_backup", "guest-archive")
        if workspace_backup == "host-skipped":
            validate_host_skipped_manifest(manifest)
            return manifest
        if workspace_backup != "guest-archive":
            raise BackupError(f"unsupported backup workspace mode: {workspace_backup!r}")
        self._validate_guest_backup(directory, manifest, max_uncompressed_gib=max_uncompressed_gib)
        return manifest

    def latest_backup_for_project(
        self, state: StateRepository, project: str
    ) -> BackupIndexEntry | None:
        """Return the newest complete backup index entry for a project."""
        return BackupIndex(state).latest(project)

    def find_backup_entry(self, state: StateRepository, backup_id: str) -> BackupIndexEntry | None:
        """Return the first backup index entry matching a backup ID, or None."""
        return BackupIndex(state).find(backup_id)

    def record_backup_index(self, state: StateRepository, entry: BackupIndexEntry) -> None:
        """Record a completed backup entry in the private backup index."""
        BackupIndex(state).add(entry)
