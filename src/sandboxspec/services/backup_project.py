"""Project backup planning and creation use case.

Safety note: planning is read-only; creation archives only reviewed exclusions,
copies through validated argv vectors, requires explicit confirmation at the
shim/entry boundary and cleans staging on failure while preserving index and
journal records.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import cast

from sandboxspec.domain import values
from sandboxspec.domain.backup import (
    EXCLUDES,
    MIN_STAGING_FREE_GIB,
    BackupManifestData,
    BackupPlan,
    BackupResult,
    backup_archive_estimate,
    backup_categories,
    backup_id_for,
    backup_workspace_mount,
    build_backup_manifest,
)
from sandboxspec.domain.catalog import PlatformSpec
from sandboxspec.domain.environment import NativeEnvFile, assert_workspace_contract
from sandboxspec.domain.errors import (
    AppError,
    BackupError,
    CapabilityError,
    ConflictError,
)
from sandboxspec.domain.operations import (
    CommandFailureMode,
    CommandOptions,
    WorkspaceMountMode,
)
from sandboxspec.domain.project import BackupIndexEntry, ProjectSpec
from sandboxspec.domain.secrets import redact_text
from sandboxspec.services.ports import (
    BackupArchiveGateway,
    CatalogReferenceResolver,
    CommandRunner,
    FileHasher,
    GuestGateway,
    NativeEnvironmentGateway,
    StateRepository,
)

logger = logging.getLogger(__name__)

_GUEST_TMP_ROOT = PurePosixPath("/").joinpath("tmp")


@dataclass(frozen=True)
class BackupProjectPorts:
    """Native, guest, archive, catalog and state ports for project backups."""

    environment: NativeEnvironmentGateway
    guest: GuestGateway
    runner: CommandRunner
    archive: BackupArchiveGateway
    state: StateRepository
    resolver: CatalogReferenceResolver | None = None
    hasher: FileHasher | None = None


@dataclass(frozen=True)
class BackupRequest:
    """Reviewed inputs for creating one manifest-backed project backup.

    Args:
        project: Validated project composition and workspace contract.
        files: Ordered project native environment files.
        platform: Effective platform backup limits.
        repo_root: Catalog/repository root for legacy project files.
        project_root: Optional project-owned workspace root.
    """

    project: ProjectSpec
    files: Sequence[NativeEnvFile]
    platform: PlatformSpec
    repo_root: str | Path
    project_root: str | Path | None = None


@dataclass(frozen=True)
class _BackupCapture:
    """Captured archive, session and Git values used to build one manifest."""

    archive_sha256: str | None
    archive_bytes: int | None
    archive_members: int | None
    session_ids: list[str]
    git_state: dict[str, object] | None


def _workspace_mount(project: ProjectSpec) -> WorkspaceMountMode:
    return (
        WorkspaceMountMode.HOST
        if project.workspace.mount == WorkspaceMountMode.HOST
        else WorkspaceMountMode.NONE
    )


class BackupProjectService:
    """Plan and create reviewed project backups through domain and gateway ports."""

    def __init__(self, ports: BackupProjectPorts) -> None:
        """Bind the use case to native environment, guest, archive and state ports."""
        self._ports = ports

    def _list_sessions(self, project: ProjectSpec, warnings: list[str]) -> int:
        if not project.backup.sessions:
            return 0
        try:
            return len(self._ports.guest.list_sessions(project.name, project.workspace.directory))
        except AppError as exc:
            logger.warning(
                "session listing failed: project=%s error=%s",
                project.name,
                redact_text(str(exc)),
            )
            warnings.append(f"session listing failed: {exc}")
            return 0

    def plan(self, project: ProjectSpec, *, backup_id: str | None = None) -> BackupPlan:
        """Inspect a project and build a read-only backup plan."""
        info = self._ports.environment.inspect_sandbox(project.name)
        mode = project.security.mode
        findings = assert_workspace_contract(info, project.workspace, mode=mode)
        workspace_mount = _workspace_mount(project)
        warnings = [finding.display() for finding in findings]
        sessions = self._list_sessions(project, warnings)
        free = self._ports.archive.free_gib(self._ports.state.root)
        if free < MIN_STAGING_FREE_GIB:
            raise BackupError(f"insufficient free space for staging: {free:.1f} GiB")
        return BackupPlan(
            backup_id=backup_id or backup_id_for(project.name, self._ports.state.clock()),
            project=project.name,
            sandbox=info,
            workspace=project.workspace.directory,
            categories=backup_categories(workspace_mount=workspace_mount),
            session_count=sessions,
            archive_estimate=backup_archive_estimate(workspace_mount=workspace_mount),
            warnings=warnings,
            workspace_mount=backup_workspace_mount(workspace_mount=workspace_mount),
        )

    def _archive_workspace(
        self,
        project: ProjectSpec,
        staging: Path,
        backup_id: str,
        platform: PlatformSpec,
        *,
        workspace_mount: WorkspaceMountMode,
    ) -> tuple[str | None, int | None, int | None]:
        if workspace_mount is WorkspaceMountMode.HOST:
            return None, None, None
        guest_archive = str(_GUEST_TMP_ROOT / f"sandboxspec-{backup_id}.tar.gz")
        self._ports.guest.archive_workspace(
            project.name, project.workspace.directory, guest_archive, EXCLUDES
        )
        archive_path = staging / "backup.tar.gz"
        copy = self._ports.runner.run(
            ["sbx", "cp", f"{project.name}:{guest_archive}", str(archive_path)],
            options=CommandOptions(failure_mode=CommandFailureMode.RETURN),
        )
        if copy.returncode != 0:
            raise BackupError(f"native backup copy failed: {redact_text(copy.stderr)}")
        self._ports.guest.run(project.name, ["rm", "-f", guest_archive])
        members = self._ports.archive.validate_archive(
            archive_path, max_uncompressed_gib=int(platform.backup.max_archive_gib)
        )
        archive_sha256 = self._ports.archive.sha256(archive_path)
        archive_bytes = self._ports.archive.file_size(archive_path)
        return archive_sha256, archive_bytes, len(members)

    def _export_sessions(self, project: ProjectSpec, staging: Path) -> list[str]:
        if not project.backup.sessions:
            return []
        session_dir = staging / "sessions"
        return self._ports.guest.export_sessions(
            project.name, project.workspace.directory, session_dir
        )

    def _git_state(
        self,
        project: ProjectSpec,
        *,
        workspace_mount: WorkspaceMountMode,
    ) -> dict[str, object] | None:
        if workspace_mount is WorkspaceMountMode.HOST:
            return None
        return self._ports.guest.git_state(project.name, project.workspace.directory)

    def _capture(
        self,
        project: ProjectSpec,
        staging: Path,
        backup_id: str,
        platform: PlatformSpec,
        *,
        workspace_mount: WorkspaceMountMode,
    ) -> _BackupCapture:
        archive_sha256, archive_bytes, archive_members = self._archive_workspace(
            project,
            staging,
            backup_id,
            platform,
            workspace_mount=workspace_mount,
        )
        return _BackupCapture(
            archive_sha256=archive_sha256,
            archive_bytes=archive_bytes,
            archive_members=archive_members,
            session_ids=self._export_sessions(project, staging),
            git_state=self._git_state(project, workspace_mount=workspace_mount),
        )

    @staticmethod
    def _project_file(
        project: ProjectSpec,
        *,
        repo_root: str | Path,
        project_root: str | Path | None,
    ) -> Path:
        if project_root is not None:
            return values.workspace_manifest_path(project_root)
        return Path(repo_root) / "projects" / f"{project.name}.yaml"

    def _hashing_ports(self) -> tuple[CatalogReferenceResolver, FileHasher]:
        resolver = self._ports.resolver
        hasher = self._ports.hasher
        if resolver is None or hasher is None:
            raise CapabilityError("backup creation requires a catalog resolver and file hasher")
        return resolver, hasher

    def _configuration_hashes(
        self,
        project: ProjectSpec,
        files: Sequence[NativeEnvFile],
        project_file: Path,
        *,
        project_root: str | Path | None,
    ) -> dict[str, object]:
        resolver, hasher = self._hashing_ports()
        opencode_hashes = {
            reference: hasher.file_sha256(
                resolver.resolve_reference(reference, project_root=project_root)
            )
            for reference in project.opencode.files
        }
        return {
            **{env.reference: env.sha256 for env in files},
            "project": hasher.file_sha256(project_file),
            "opencode": opencode_hashes,
        }

    def _prepare_staging(self, backup_id: str, final_dir: Path, staging: Path) -> None:
        if self._ports.archive.path_exists(final_dir) or self._ports.archive.path_exists(staging):
            raise ConflictError(f"backup staging/final directory already exists: {backup_id}")
        self._ports.archive.create_staging(staging)

    def _manifest_from_capture(
        self,
        plan: BackupPlan,
        capture: _BackupCapture,
        configuration_hashes: Mapping[str, object],
    ) -> dict[str, object]:
        return build_backup_manifest(
            plan,
            BackupManifestData(
                created_at=self._ports.state.now(),
                configuration_hashes=configuration_hashes,
                git_state=capture.git_state,
                archive_sha256=capture.archive_sha256,
                archive_bytes=capture.archive_bytes,
                archive_members=capture.archive_members,
                session_ids=capture.session_ids,
            ),
        )

    def _publish_backup(
        self,
        project: ProjectSpec,
        backup_id: str,
        staging: Path,
        final_dir: Path,
        manifest: Mapping[str, object],
    ) -> None:
        self._ports.archive.write_manifest(staging, manifest)
        self._ports.archive.publish_staging(staging, final_dir)
        entry = BackupIndexEntry(
            backup_id=backup_id,
            project=project.name,
            path=str(final_dir),
            created_at=str(manifest["created_at"]),
            complete=True,
            restore_test_status="not-run",
        )
        self._ports.archive.record_backup_index(self._ports.state, entry)
        self._ports.state.journal(
            "backup.created", {"project": project.name, "backup_id": backup_id}
        )
        sessions = cast("Mapping[str, object]", manifest["sessions"])
        session_ids = cast("Sequence[object]", sessions["ids"])
        logger.info(
            "created backup: backup_id=%s project=%s sessions=%d",
            backup_id,
            project.name,
            len(session_ids),
        )

    def create(self, request: BackupRequest) -> BackupResult:
        """Create a manifest-backed backup of source, Git state and sessions.

        Args:
            request: Validated project, ordered files, platform limits and roots.

        Returns:
            Completed backup result with directory, manifest and archive digest.

        Raises:
            BackupError: Staging space or archive validation failed.
            CapabilityError: The native copy failed or hashing ports are missing.
            ConflictError: The staging or final backup directory already exists.

        Side effects:
            Copies and stages archive data, writes the manifest and backup index,
            appends a journal event and discards staging when creation fails.
        """
        project = request.project
        files = request.files
        platform = request.platform
        repo_root = request.repo_root
        project_root = request.project_root
        plan = self.plan(project)
        workspace_mount = _workspace_mount(project)
        backup_id = plan.backup_id
        logger.info(
            "creating backup: backup_id=%s project=%s",
            backup_id,
            project.name,
        )
        final_dir = self._ports.state.path("backups", backup_id)
        staging = self._ports.state.path("backups", f".{backup_id}.tmp")
        self._prepare_staging(backup_id, final_dir, staging)
        try:
            capture = self._capture(
                project,
                staging,
                backup_id,
                platform,
                workspace_mount=workspace_mount,
            )
            project_file = self._project_file(
                project, repo_root=repo_root, project_root=project_root
            )
            configuration_hashes = self._configuration_hashes(
                project,
                files,
                project_file,
                project_root=project_root,
            )
            manifest = self._manifest_from_capture(plan, capture, configuration_hashes)
            self._publish_backup(project, backup_id, staging, final_dir, manifest)
            return BackupResult(
                backup_id=backup_id,
                directory=final_dir,
                manifest=manifest,
                archive_sha256=capture.archive_sha256,
                session_ids=capture.session_ids,
            )
        except Exception as exc:
            logger.info(
                "backup failed: backup_id=%s project=%s error=%s",
                backup_id,
                project.name,
                redact_text(str(exc)),
            )
            self._ports.archive.discard_staging(staging)
            raise
