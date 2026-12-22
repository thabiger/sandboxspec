"""Restore backup planning, target commissioning and archive extraction use case.

Safety note: restore validates the indexed backup on the host, rejects
host-skipped backups and host-mounted targets, requires explicit confirmation
at the command boundary, holds the per-project lock while commissioning and
records an unverified receipt; guest extraction failure return codes remain
ignored for legacy compatibility.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import cast

from sandboxspec.domain.catalog import PlatformSpec
from sandboxspec.domain.environment import (
    GuardrailFinding,
    SandboxInfo,
    assert_project_identity,
)
from sandboxspec.domain.errors import AppError, ConflictError, SecurityBlock
from sandboxspec.domain.operations import Confirmation
from sandboxspec.domain.project import BackupIndexEntry
from sandboxspec.domain.secrets import redact_text
from sandboxspec.services import policy_reconciliation, project_commissioning
from sandboxspec.services import project_context as context_service
from sandboxspec.services.guest_bootstrap import GuestBootstrapService
from sandboxspec.services.ports import (
    BackupArchiveGateway,
    CommandRunner,
    EnvironmentCreateRequest,
    StateRepository,
)
from sandboxspec.services.project_commissioning import ProjectCommissioningPorts
from sandboxspec.services.project_context import ProjectContext
from sandboxspec.services.receipts import ReceiptService, RestoreReceiptRequest

logger = logging.getLogger(__name__)

_GUEST_TMP_ROOT = PurePosixPath("/").joinpath("tmp")


@dataclass(frozen=True)
class RestoreProjectPorts:
    """Platform, state, archive and composition ports for project restore."""

    platform: PlatformSpec
    state: StateRepository
    archive: BackupArchiveGateway
    load_context: Callable[..., ProjectContext]
    runner_factory: Callable[[], CommandRunner]
    commissioning_ports_for: Callable[[ProjectContext], ProjectCommissioningPorts]


@dataclass(frozen=True)
class RestoreBackupSource:
    """Validated backup index entry and manifest selected for restore."""

    backup_id: str
    entry: BackupIndexEntry
    manifest: dict[str, object]


@dataclass(frozen=True)
class RestoreTarget:
    """Resolved target project name and catalog/workspace roots."""

    name: str
    catalog_root: Path
    project_root: Path | None = None


@dataclass(frozen=True)
class RestorePlanData:
    """Reviewed restore plan inputs collected from the backup and target context."""

    backup_id: str
    source_project: str | None
    target_name: str
    target_workspace: str
    entry: BackupIndexEntry
    native_output: str
    archive_sha256: str
    manifest: dict[str, object]
    context: ProjectContext
    commissioning_ports: ProjectCommissioningPorts

    @property
    def entry_path(self) -> str:
        """Return the backup directory path bound into the reviewed plan."""
        return self.entry.path


@dataclass(frozen=True)
class RestoreResult:
    """Result of a completed restore into a newly created sandbox."""

    backup_id: str
    target_name: str
    sandbox_id: str


class RestoreProjectService:
    """Prepare, plan and restore a backup into a new mountless project."""

    def __init__(self, ports: RestoreProjectPorts) -> None:
        """Bind the restore use case to platform, state, archive and composition ports."""
        self._ports = ports

    def prepare_backup(self, backup_id: str) -> RestoreBackupSource:
        """Look up and validate the indexed backup manifest before planning.

        Args:
            backup_id: Backup ID recorded in the local private index.

        Returns:
            Validated index entry and manifest selected for restore.

        Raises:
            ConflictError: The backup ID is not in the local index.
            BackupError: Manifest, archive or completion validation failed.
            SecurityBlock: The backup skipped the host workspace source.
        """
        entry = self._ports.archive.find_backup_entry(self._ports.state, backup_id)
        if entry is None:
            raise ConflictError(f"backup is not in the local index: {backup_id}")
        manifest = self._ports.archive.validate_backup(
            entry.path,
            max_uncompressed_gib=int(self._ports.platform.backup.max_archive_gib),
        )
        if manifest.get("workspace_backup") == "host-skipped":
            raise SecurityBlock(
                "restore is not available for host-skipped backups: no source archive exists; "
                "restore source from the host repository or VCS and restore only mountless backups"
            )
        return RestoreBackupSource(backup_id=backup_id, entry=entry, manifest=manifest)

    def _load_target(self, target: RestoreTarget) -> ProjectContext:
        try:
            runner = self._ports.runner_factory()
            return self._ports.load_context(
                target.name,
                root=target.catalog_root,
                state=self._ports.state,
                runner=runner,
                project_root=target.project_root,
            )
        except AppError as exc:
            logger.info(
                "restore target context unavailable: project=%s error=%s",
                target.name,
                redact_text(str(exc)),
            )
            raise ConflictError(
                f"target project composition does not exist or is invalid: {target.name}; "
                "create projects/<name>.yaml or .sandbox/sandbox.yaml explicitly first"
            ) from exc

    def plan(self, source: RestoreBackupSource, target: RestoreTarget) -> RestorePlanData:
        """Validate the target and collect reviewed restore plan inputs.

        Args:
            source: Validated backup index entry and manifest.
            target: Resolved target project name and configuration roots.

        Returns:
            Reviewed restore plan inputs bound to the backup and target context.

        Raises:
            SecurityBlock: The target reuses the source project name or has a
                host-mounted workspace.
            ConflictError: The target context is invalid or its sandbox exists.
        """
        source_project = cast("str | None", source.manifest.get("project"))
        if target.name == source_project:
            raise SecurityBlock("restore must target a different project name in v1")
        logger.info(
            "restore requested: backup=%s source_project=%s target_project=%s",
            source.backup_id,
            source_project,
            target.name,
        )
        context = self._load_target(target)
        if context.project.workspace.mount == "host":
            raise SecurityBlock(
                "restore target has a host-mounted workspace; restore only writes into a "
                "mountless guest workspace"
            )
        ports = self._ports.commissioning_ports_for(context)
        if ports.environment.find_sandbox(target.name) is not None:
            raise ConflictError(f"target sandbox already exists: {target.name}")
        _native_argv, native_output = ports.environment.plan_environment(context.files, target.name)
        archive = cast("Mapping[str, object]", source.manifest.get("archive", {}))
        return RestorePlanData(
            backup_id=source.backup_id,
            source_project=source_project,
            target_name=target.name,
            target_workspace=context.project.workspace.directory,
            entry=source.entry,
            native_output=native_output,
            archive_sha256=cast("str", archive.get("sha256", "")),
            manifest=source.manifest,
            context=context,
            commissioning_ports=ports,
        )

    @staticmethod
    def _create_environment(
        context: ProjectContext,
        ports: ProjectCommissioningPorts,
        target_name: str,
    ) -> tuple[SandboxInfo, list[GuardrailFinding], list[GuardrailFinding]]:
        creation_warnings = ports.environment.create_environment(
            EnvironmentCreateRequest(
                files=context.files,
                name=target_name,
                confirmation=Confirmation.CONFIRMED,
                mode=context.mode,
                workspace=context.project.workspace,
            )
        )
        info = ports.environment.inspect_sandbox(target_name)
        inspection_warnings = assert_project_identity(info, context.project, mode=context.mode)
        return info, creation_warnings, inspection_warnings

    @staticmethod
    def _apply_policy_and_config(
        context: ProjectContext,
        ports: ProjectCommissioningPorts,
        target_name: str,
    ) -> None:
        native = ports.policy.list_rules()
        planned_policy = context_service.policy_plan(context, native)
        if planned_policy.conflicts:
            raise ConflictError("; ".join(planned_policy.conflicts))
        policy_reconciliation.PolicyReconciliationService(ports.policy).apply_policy(planned_policy)
        GuestBootstrapService(ports.guest).bootstrap_guest(target_name, context.template)
        project_commissioning.deploy_config(context, ports)

    def _extract_restore(self, data: RestorePlanData) -> None:
        context = data.context
        ports = data.commissioning_ports
        sessions = cast("Mapping[str, object]", data.manifest.get("sessions", {}))
        session_dir = Path(data.entry.path) / "sessions" if sessions.get("count") else None
        guest_archive = str(
            _GUEST_TMP_ROOT / f"sandboxspec-restore-{context.state.now().replace(':', '')}.tar.gz"
        )
        ports.guest.extract_archive(
            data.target_name,
            context.project.workspace.directory,
            Path(data.entry.path) / "backup.tar.gz",
            guest_archive,
        )
        if session_dir is not None and self._ports.archive.directory_exists(session_dir):
            ports.guest.import_sessions(data.target_name, session_dir)

    def restore(self, data: RestorePlanData) -> RestoreResult:
        """Create the target sandbox and restore policy, config, archive and receipt.

        Runs preflight, holds the per-project lock while commissioning, creates a
        mountless environment with explicit confirmation, applies reviewed policy
        and OpenCode configuration, extracts the validated archive, imports
        sessions when present and writes an unverified restored receipt.

        Args:
            data: Reviewed restore plan inputs returned by :meth:`plan`.

        Returns:
            Restored target sandbox identity bound to the backup ID.

        Raises:
            SecurityBlock: Preflight or environment/workspace assertions failed.
            ConflictError: Policy conflicts or target creation failed.

        Side effects:
            Holds the project lock, creates and mutates a native sandbox, extracts
            archive data into the guest, writes a receipt and appends a journal
            event.
        """
        context = data.context
        ports = data.commissioning_ports
        target_name = data.target_name
        project_commissioning.preflight(context, ports)
        with context.state.lock(f"project-{target_name}"):
            info, creation_warnings, inspection_warnings = self._create_environment(
                context, ports, target_name
            )
            self._apply_policy_and_config(context, ports, target_name)
            self._extract_restore(data)
            warnings = [*context.warnings, *creation_warnings, *inspection_warnings]
            ReceiptService(context.state, ports.hasher).write_restored(
                context,
                request=RestoreReceiptRequest(
                    sandbox_id=info.id,
                    backup_id=data.backup_id,
                    manifest=data.manifest,
                    warnings=tuple(warnings),
                ),
            )
            context.state.journal(
                "restore.complete",
                {"project": target_name, "backup_id": data.backup_id, "sandbox_id": info.id},
            )
        logger.info(
            "restored backup: backup_id=%s project=%s sandbox_id=%s",
            data.backup_id,
            target_name,
            info.id,
        )
        return RestoreResult(
            backup_id=data.backup_id,
            target_name=target_name,
            sandbox_id=info.id,
        )
