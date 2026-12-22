"""Backup-gated project sandbox removal inspection, planning and execution use case.

Safety note: removal rejects missing sandboxes, reports identity warnings before
the backup safety gate, blocks unacknowledged warnings, requires explicit
confirmation at the command boundary and then stops/removes the native sandbox
before updating the ownership receipt and journal.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

from sandboxspec.domain.environment import SandboxInfo, assert_project_identity
from sandboxspec.domain.errors import BackupError, ConflictError, SecurityBlock
from sandboxspec.domain.guardrails import GuardrailFinding
from sandboxspec.domain.project import BackupIndexEntry
from sandboxspec.domain.secrets import redact_text
from sandboxspec.services.ports import (
    BackupArchiveGateway,
    FileHasher,
    NativeEnvironmentGateway,
)
from sandboxspec.services.project_context import ProjectContext
from sandboxspec.services.receipts import ReceiptService

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class RemoveProjectPorts:
    """Native environment, backup archive and file hashing ports for removal."""

    environment: NativeEnvironmentGateway
    archive: BackupArchiveGateway
    hasher: FileHasher


@dataclass(frozen=True)
class RemovalInspection:
    """Inspected sandbox identity and identity warnings before removal gating."""

    name: str
    sandbox: SandboxInfo
    warnings: list[GuardrailFinding]


@dataclass(frozen=True)
class RemovalPlanData:
    """Reviewed removal plan inputs collected from the project and latest backup."""

    name: str
    sandbox: SandboxInfo
    latest: BackupIndexEntry | None
    warnings: list[str]
    host_workspace: str | None


@dataclass(frozen=True)
class RemovalResult:
    """Result of a completed backup-gated project sandbox removal."""

    project: str
    sandbox_id: str


class RemoveProjectService:
    """Inspect, gate, plan and remove a project sandbox through ports."""

    def __init__(self, ports: RemoveProjectPorts) -> None:
        """Bind the removal use case to native environment, archive and hashing ports."""
        self._ports = ports

    def inspect(self, context: ProjectContext) -> RemovalInspection:
        """Inspect the existing sandbox identity before backup safety gating."""
        name = context.project.name
        if self._ports.environment.find_sandbox(name) is None:
            raise ConflictError(f"sandbox {name!r} does not exist")
        sandbox = self._ports.environment.inspect_sandbox(name)
        warnings = assert_project_identity(sandbox, context.project, mode=context.mode)
        return RemovalInspection(name=name, sandbox=sandbox, warnings=warnings)

    def _collect_warnings(
        self, context: ProjectContext, name: str
    ) -> tuple[BackupIndexEntry | None, list[str]]:
        latest = self._ports.archive.latest_backup_for_project(context.state, name)
        warnings: list[str] = []
        if latest is None:
            warnings.append("no complete backup is registered for this project")
            return latest, warnings
        try:
            self._ports.archive.validate_backup(
                latest.path,
                max_uncompressed_gib=int(context.platform.backup.max_archive_gib),
            )
        except (BackupError, OSError) as exc:
            logger.warning(
                "latest backup validation failed: project=%s error=%s",
                name,
                redact_text(str(exc)),
            )
            warnings.append(f"latest backup failed validation: {exc}")
        if latest.restore_test_status != "passed":
            warnings.append("latest backup has not passed a restore test")
        return latest, warnings

    def plan(
        self,
        context: ProjectContext,
        inspection: RemovalInspection,
        *,
        acknowledge_unverified: bool,
    ) -> RemovalPlanData:
        """Validate the latest backup and apply the removal safety gate."""
        name = context.project.name
        latest, warnings = self._collect_warnings(context, name)
        if warnings and not acknowledge_unverified:
            raise SecurityBlock(
                "removal is blocked by backup safety:\n"
                + "\n".join(f"- {warning}" for warning in warnings)
            )
        host_workspace = (
            context.project.workspace.directory
            if context.project.workspace.mount == "host"
            else None
        )
        return RemovalPlanData(
            name=name,
            sandbox=inspection.sandbox,
            latest=latest,
            warnings=warnings,
            host_workspace=host_workspace,
        )

    def remove(self, context: ProjectContext, data: RemovalPlanData) -> RemovalResult:
        """Stop and remove the reviewed sandbox, then update its receipt and journal."""
        self._ports.environment.remove_environment(context.files, data.name, confirmed=True)
        ReceiptService(context.state, self._ports.hasher).write_removed(
            context, sandbox_id=data.sandbox.id
        )
        context.state.journal(
            "remove.complete", {"project": data.name, "sandbox_id": data.sandbox.id}
        )
        return RemovalResult(project=data.name, sandbox_id=data.sandbox.id)
