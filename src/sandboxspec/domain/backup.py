"""Pure backup plan, manifest and category rules without I/O.

Safety note: archive validation, hashing, staging publication and state access
live in outer adapters; these rules preserve the manifest schema, backup ID
format, exclusion list and category/note text contracts.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import cast

from sandboxspec.domain.environment import SandboxInfo
from sandboxspec.domain.errors import BackupError, ConfigError
from sandboxspec.domain.operations import WorkspaceMountMode
from sandboxspec.domain.project import validate_backup_id

BACKUP_SCHEMA = 1
MIN_STAGING_FREE_GIB = 2
EXCLUDES = (
    ".env",
    ".env.*",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    ".git/hooks",
    "*.pem",
    "*.key",
    ".ssh",
    ".aws",
    ".config/gh",
    ".npmrc",
    ".pypirc",
)


@dataclass
class BackupPlan:
    """Reviewed information for one project backup."""

    backup_id: str
    project: str
    sandbox: SandboxInfo
    workspace: str
    categories: list[str]
    session_count: int
    archive_estimate: str
    warnings: list[str] = field(default_factory=list)
    workspace_mount: str = "none"


@dataclass
class BackupResult:
    """Completed backup directory and manifest metadata."""

    backup_id: str
    directory: Path
    manifest: dict[str, object]
    archive_sha256: str | None
    session_ids: list[str]


def _require_aware_utc(moment: datetime) -> datetime:
    if moment.tzinfo is None or moment.utcoffset() is None:
        raise ConfigError("clock must return a timezone-aware UTC datetime")
    return moment.astimezone(UTC)


def backup_id_for(project: str, moment: datetime) -> str:
    """Return a validated lowercase compact backup ID for an aware UTC moment."""
    stamp = _require_aware_utc(moment).strftime("%Y%m%dT%H%M%SZ").lower()
    value = f"{project}-{stamp}"
    validate_backup_id(value)
    return value


def backup_categories(*, workspace_mount: WorkspaceMountMode) -> list[str]:
    """Return the ordered captured categories for a workspace mount mode."""
    if workspace_mount is WorkspaceMountMode.HOST:
        return ["sessions", "configuration"]
    return ["source", "git", "sessions", "configuration"]


def backup_archive_estimate(*, workspace_mount: WorkspaceMountMode) -> str:
    """Return the reviewed archive size estimate label for a workspace mount mode."""
    if workspace_mount is WorkspaceMountMode.HOST:
        return "source not archived (host-owned workspace; host backup is authoritative)"
    return "bounded by workspace size and backup.max_archive_gib"


def backup_workspace_mount(*, workspace_mount: WorkspaceMountMode) -> str:
    """Return the reviewed workspace mount label for a backup plan."""
    return "host" if workspace_mount is WorkspaceMountMode.HOST else "none"


def manifest_notes(*, workspace_mount: WorkspaceMountMode) -> list[str]:
    """Return the ordered manifest notes for a workspace mount mode."""
    notes = ["Hashes prove integrity of captured bytes, not trustworthiness of guest content."]
    if workspace_mount is WorkspaceMountMode.HOST:
        notes.append(
            "Workspace source is host-owned and was not archived; host backup and VCS "
            "are authoritative."
        )
    else:
        notes.append(
            "Credentials, caches and common secret files are excluded; this is not a "
            "lossless archive."
        )
    return notes


@dataclass(frozen=True)
class BackupManifestData:
    """Captured values recorded in one schema-1 backup manifest."""

    created_at: str
    configuration_hashes: Mapping[str, object]
    git_state: dict[str, object] | None
    archive_sha256: str | None = None
    archive_bytes: int | None = None
    archive_members: int | None = None
    session_ids: Sequence[str] = ()


def _manifest_session_ids(data: BackupManifestData) -> list[str]:
    if isinstance(data.session_ids, list):
        return data.session_ids
    return list(data.session_ids)


def _manifest_archive_record(
    data: BackupManifestData,
    *,
    workspace_mount: WorkspaceMountMode,
) -> dict[str, object] | None:
    if workspace_mount is WorkspaceMountMode.HOST:
        return None
    return {
        "path": "backup.tar.gz",
        "sha256": data.archive_sha256,
        "compressed_bytes": data.archive_bytes,
        "members": data.archive_members,
    }


def _manifest_sessions_record(ids: list[str]) -> dict[str, object]:
    return {
        "count": len(ids),
        "ids": ids,
        "path": "sessions" if ids else None,
    }


def build_backup_manifest(plan: BackupPlan, data: BackupManifestData) -> dict[str, object]:
    """Build the schema-1 backup manifest with the legacy key order and values.

    Args:
        plan: Reviewed backup plan with stable identity and workspace layout.
        data: Captured timestamps, hashes, Git state, archive and session values.

    Returns:
        Manifest mapping preserving legacy key order and values.
    """
    workspace_mount = (
        WorkspaceMountMode.HOST
        if plan.workspace_mount == WorkspaceMountMode.HOST
        else WorkspaceMountMode.NONE
    )
    host_mounted = workspace_mount is WorkspaceMountMode.HOST
    ids = _manifest_session_ids(data)
    return {
        "schema_version": BACKUP_SCHEMA,
        "backup_id": plan.backup_id,
        "project": plan.project,
        "sandbox_name": plan.sandbox.name,
        "sandbox_id": plan.sandbox.id,
        "workspace": plan.workspace,
        "workspace_backup": "host-skipped" if host_mounted else "guest-archive",
        "created_at": data.created_at,
        "tool_versions": {},
        "configuration_hashes": dict(data.configuration_hashes),
        "git": data.git_state,
        "categories_included": plan.categories,
        "categories_excluded": list(EXCLUDES),
        "archive": _manifest_archive_record(data, workspace_mount=workspace_mount),
        "sessions": _manifest_sessions_record(ids),
        "complete": True,
        "restore_test_status": "not-run",
        "verified_at": None,
        "notes": manifest_notes(workspace_mount=workspace_mount),
    }


def validate_manifest_document(value: object) -> dict[str, object]:
    """Validate a parsed manifest object and return the typed schema-1 document.

    Raises:
        BackupError: The value is not a mapping or has an unsupported schema.
    """
    if not isinstance(value, dict) or value.get("schema_version") != BACKUP_SCHEMA:
        raise BackupError("unsupported or malformed backup manifest")
    return cast("dict[str, object]", value)


def validate_manifest_complete(manifest: Mapping[str, object]) -> None:
    """Reject a backup manifest that is not explicitly marked complete.

    Raises:
        BackupError: The manifest is missing the explicit complete marker.
    """
    if manifest.get("complete") is not True:
        raise BackupError("backup is not marked complete")


def _validate_host_skipped_archive(manifest: Mapping[str, object]) -> None:
    if manifest.get("archive") is not None:
        raise BackupError("host-skipped backup manifest must not declare an archive")


def _validate_host_skipped_categories(manifest: Mapping[str, object]) -> None:
    categories = manifest.get("categories_included", [])
    if not isinstance(categories, list) or {"source", "git"} & set(categories):
        raise BackupError("host-skipped backup must not include source or git categories")


def validate_host_skipped_manifest(manifest: Mapping[str, object]) -> None:
    """Validate the host-skipped manifest archive, category and completion rules.

    Raises:
        BackupError: The manifest declares an archive, includes host-owned
            categories or is not marked complete.
    """
    _validate_host_skipped_archive(manifest)
    _validate_host_skipped_categories(manifest)
    validate_manifest_complete(manifest)
