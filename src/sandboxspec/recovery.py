"""Compatibility shim for backup plans, safe archive validation and restore helpers.

Backup plan, manifest and category rules live in
:mod:`sandboxspec.domain.backup`; archive validation, hashing, staging and
manifest persistence live in :mod:`sandboxspec.adapters.archive_store`; plan
creation lives in :mod:`sandboxspec.services.backup_project`; plan rendering
lives in :mod:`sandboxspec.entrypoints.presentation`.
"""

from __future__ import annotations

import tarfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from sandboxspec import config
from sandboxspec.adapters.archive_store import ArchiveStore
from sandboxspec.adapters.catalog_repository import CatalogRepository
from sandboxspec.adapters.config_files import ConfigFileHasher
from sandboxspec.adapters.sbx_environment import SbxEnvironmentGateway
from sandboxspec.adapters.sbx_guest import SbxGuestGateway
from sandboxspec.domain.backup import (
    BACKUP_SCHEMA,
    EXCLUDES,
    MIN_STAGING_FREE_GIB,
    BackupPlan,
    BackupResult,
    backup_id_for,
)
from sandboxspec.domain.catalog import PlatformSpec
from sandboxspec.domain.environment import NativeEnvFile
from sandboxspec.domain.errors import SecurityBlock
from sandboxspec.domain.project import BackupIndexEntry, ProjectSpec
from sandboxspec.entrypoints.presentation import format_backup_plan
from sandboxspec.services.backup_project import BackupProjectPorts, BackupProjectService
from sandboxspec.services.ports import Clock, CommandRunner, StateRepository


def new_backup_id(project: str, *, clock: Clock | None = None) -> str:
    """Generate a lowercase timestamped backup ID from an injected UTC clock."""
    resolved = clock if clock is not None else config.current_settings().clock
    return backup_id_for(project, resolved())


def plan_backup(
    runner: CommandRunner,
    *,
    state: StateRepository,
    project: ProjectSpec,
    backup_id: str | None = None,
) -> BackupPlan:
    """Inspect a project and build a read-only backup plan through the service."""
    ports = BackupProjectPorts(
        environment=SbxEnvironmentGateway(runner),
        guest=SbxGuestGateway(runner),
        runner=runner,
        archive=ArchiveStore(),
        state=state,
    )
    return BackupProjectService(ports).plan(project, backup_id=backup_id)


def create_backup(
    runner: CommandRunner,
    *,
    state: StateRepository,
    project: ProjectSpec,
    files: Sequence[NativeEnvFile],
    platform: PlatformSpec,
    repo_root: str | Path,
    confirmed: bool,
    project_root: str | Path | None = None,
) -> BackupResult:
    """Create a backup through the service after explicit confirmation."""
    if not confirmed:
        raise SecurityBlock("explicit confirmation is required before creating a backup")
    ports = BackupProjectPorts(
        environment=SbxEnvironmentGateway(runner),
        guest=SbxGuestGateway(runner),
        runner=runner,
        archive=ArchiveStore(),
        state=state,
        resolver=CatalogRepository(Path(repo_root), settings=config.current_settings()),
        hasher=ConfigFileHasher(),
    )
    return BackupProjectService(ports).create(
        project,
        files,
        platform,
        repo_root=repo_root,
        project_root=project_root,
    )


def validate_archive(path: str | Path, *, max_uncompressed_gib: int) -> list[tarfile.TarInfo]:
    """Validate a tar archive for traversal, links, special files and size."""
    return ArchiveStore().validate_archive(path, max_uncompressed_gib=max_uncompressed_gib)


def load_manifest(backup_dir: str | Path) -> dict[str, Any]:
    """Load and schema-check a backup manifest."""
    return ArchiveStore().load_manifest(backup_dir)


def validate_backup(backup_dir: str | Path, *, max_uncompressed_gib: int) -> dict[str, Any]:
    """Validate a backup manifest, archive hash and archive members."""
    return ArchiveStore().validate_backup(backup_dir, max_uncompressed_gib=max_uncompressed_gib)


def latest_backup_for_project(state: StateRepository, project: str) -> BackupIndexEntry | None:
    """Return the newest complete backup index entry."""
    return ArchiveStore().latest_backup_for_project(state, project)


__all__ = [
    "BACKUP_SCHEMA",
    "EXCLUDES",
    "MIN_STAGING_FREE_GIB",
    "BackupPlan",
    "BackupResult",
    "create_backup",
    "format_backup_plan",
    "latest_backup_for_project",
    "load_manifest",
    "new_backup_id",
    "plan_backup",
    "validate_archive",
    "validate_backup",
]
