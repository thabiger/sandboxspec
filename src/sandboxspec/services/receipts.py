"""Shared ownership receipt construction and persistence use cases.

Safety note: receipts record intent and ownership only; declared kit values
are redacted before persistence and native state remains authoritative.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import cast

from sandboxspec.domain.environment import declared_kits
from sandboxspec.domain.guardrails import GuardrailFinding
from sandboxspec.domain.network import PolicyApplyResult
from sandboxspec.domain.project import (
    Receipt,
    receipt_owned_rule_ids,
    resolve_project_source,
    workspace_contract_record,
)
from sandboxspec.domain.secrets import redact_text
from sandboxspec.domain.templates import BootstrapResult
from sandboxspec.services.ports import FileHasher, StateRepository
from sandboxspec.services.project_context import ProjectContext, config_hashes

_OWNERSHIP_NOTE = (
    "Native state is authoritative; this receipt records declared intent and ownership only.",
)
_RESTORE_NOTE = (
    "Application tests and GUI checks remain required before declaring recovery verified.",
)


def safe_receipt_value(value: object) -> object:
    """Recursively redact credential shapes in JSON-like receipt values."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        return [safe_receipt_value(item) for item in value]
    if isinstance(value, dict):
        return {str(key): safe_receipt_value(child) for key, child in value.items()}
    return value


def receipt_kits(context: ProjectContext) -> list[dict[str, object]]:
    """Return redacted declared kit entries for receipt persistence."""
    declarations = declared_kits(context.files)
    return cast("list[dict[str, object]]", safe_receipt_value(declarations))


def receipt_warnings(warnings: Sequence[GuardrailFinding]) -> list[dict[str, str]]:
    """Return compact accepted warning records for a receipt."""
    return [
        {
            "code": finding.code,
            "field": finding.field,
            "source": finding.source,
        }
        for finding in warnings
    ]


@dataclass(frozen=True)
class _ContextReceiptFields:
    """Shared context-derived receipt fields in builder evaluation order."""

    workspace: Mapping[str, object]
    source: Mapping[str, object]
    kits: tuple[object, ...]
    accepted_warnings: tuple[object, ...]
    config_hashes: Mapping[str, object]


def _context_receipt_fields(
    context: ProjectContext,
    hashes: Mapping[str, object],
    warnings: Sequence[GuardrailFinding],
) -> _ContextReceiptFields:
    return _ContextReceiptFields(
        workspace=workspace_contract_record(context.project.workspace),
        source=resolve_project_source(context.root, context.project_root).to_dict(),
        kits=tuple(cast("list[object]", safe_receipt_value(declared_kits(context.files)))),
        accepted_warnings=tuple(receipt_warnings(warnings)),
        config_hashes=hashes,
    )


def _owned_rule_ids(
    context: ProjectContext,
    policy_result: PolicyApplyResult | None,
    adopted_rule_ids: Sequence[str],
) -> set[str]:
    added = policy_result.added_rule_ids if policy_result else []
    return {*receipt_owned_rule_ids(context.receipt), *added, *adopted_rule_ids}


@dataclass(frozen=True)
class ProvisionReceiptRequest:
    """Outcome fields for a commissioned or provisioned receipt."""

    sandbox_id: str
    policy_result: PolicyApplyResult | None
    bootstrap: BootstrapResult | None
    status: str
    adopted_rule_ids: tuple[str, ...] = ()
    warnings: tuple[GuardrailFinding, ...] | None = None


@dataclass(frozen=True)
class ReconcileReceiptRequest:
    """Outcome fields for a reconciled receipt update."""

    policy_result: PolicyApplyResult | None
    bootstrap: BootstrapResult
    adopted_rule_ids: tuple[str, ...]
    warnings: tuple[GuardrailFinding, ...]


@dataclass(frozen=True)
class RestoreReceiptRequest:
    """Outcome fields for a restored-unverified receipt."""

    sandbox_id: str
    backup_id: str
    manifest: Mapping[str, object]
    warnings: tuple[GuardrailFinding, ...]


@dataclass(frozen=True)
class BackupReceiptUpdate:
    """Metadata recorded in a receipt after a completed backup."""

    backup_id: str
    created_at: object
    directory: str
    workspace_backup: object


def _restore_record(request: RestoreReceiptRequest) -> dict[str, object]:
    archive = cast("Mapping[str, object]", request.manifest.get("archive", {}))
    sessions = cast("Mapping[str, object]", request.manifest.get("sessions", {}))
    return {
        "backup_id": request.backup_id,
        "source_project": request.manifest.get("project"),
        "archive_sha256": archive.get("sha256"),
        "session_count": sessions.get("count"),
    }


class ReceiptBuilder:
    """Build immutable ownership receipts from typed context and command outcomes."""

    def build_provisioned(
        self,
        context: ProjectContext,
        *,
        updated_at: str,
        request: ProvisionReceiptRequest,
        hashes: Mapping[str, object],
    ) -> Receipt:
        """Build a commissioned/provisioned receipt with full project intent."""
        accepted_warnings = context.warnings if request.warnings is None else request.warnings
        checks = request.bootstrap.checks if request.bootstrap else []
        policy_result = request.policy_result
        fields = _context_receipt_fields(context, hashes, accepted_warnings)
        return Receipt(
            schema_version=1,
            project=context.project.name,
            status=request.status,
            updated_at=updated_at,
            security_mode=context.mode,
            workspace=fields.workspace,
            source=fields.source,
            kits=fields.kits,
            accepted_warnings=fields.accepted_warnings,
            config_hashes=fields.config_hashes,
            sandbox={"name": context.project.name, "id": request.sandbox_id},
            policy={
                "owned_rule_ids": sorted(
                    _owned_rule_ids(context, policy_result, request.adopted_rule_ids)
                ),
                "revoked_rule_ids": policy_result.revoked_rule_ids if policy_result else [],
            },
            template={
                "name": context.project.template,
                "order": context.template.order,
                "packages": context.template.packages,
                "checks": checks,
            },
            opencode={
                "files": list(context.project.opencode.files),
                "connection": context.project.opencode.connection,
            },
            connection={
                "strategy": context.project.opencode.connection,
                "host_port": context.project.opencode.host_port,
            },
            inference=context.project.inference.to_dict(),
            notes=_OWNERSHIP_NOTE,
        )

    def build_reconciled(
        self,
        context: ProjectContext,
        *,
        updated_at: str,
        request: ReconcileReceiptRequest,
        hashes: Mapping[str, object],
    ) -> Receipt:
        """Build a reconciled receipt preserving existing receipt fields."""
        base_receipt = context.receipt if context.receipt is not None else Receipt.from_dict({})
        policy_result = request.policy_result
        revoked = set(policy_result.revoked_rule_ids if policy_result else [])
        fields = _context_receipt_fields(context, hashes, request.warnings)
        return base_receipt.with_updates(
            schema_version=1,
            project=context.project.name,
            status="reconciled",
            updated_at=updated_at,
            security_mode=context.mode,
            workspace=fields.workspace,
            source=fields.source,
            kits=fields.kits,
            accepted_warnings=fields.accepted_warnings,
            config_hashes=fields.config_hashes,
            policy={
                "owned_rule_ids": sorted(
                    _owned_rule_ids(context, policy_result, request.adopted_rule_ids) - revoked
                )
            },
            template={
                "name": context.project.template,
                "order": context.template.order,
                "packages": context.template.packages,
                "checks": request.bootstrap.checks,
            },
        )

    def build_restored(
        self,
        context: ProjectContext,
        *,
        updated_at: str,
        request: RestoreReceiptRequest,
        hashes: Mapping[str, object],
    ) -> Receipt:
        """Build the current restored-unverified receipt shape.

        Writes the restored-unverified receipt shape: policy, connection,
        inference and opencode fields are intentionally not written yet.
        """
        restore = _restore_record(request)
        fields = _context_receipt_fields(context, hashes, request.warnings)
        return Receipt(
            schema_version=1,
            project=context.project.name,
            status="restored-unverified",
            updated_at=updated_at,
            security_mode=context.mode,
            workspace=fields.workspace,
            source=fields.source,
            config_hashes=fields.config_hashes,
            kits=fields.kits,
            accepted_warnings=fields.accepted_warnings,
            sandbox={"name": context.project.name, "id": request.sandbox_id},
            restore=restore,
            notes=_RESTORE_NOTE,
        )

    def build_backup_updated(
        self,
        context: ProjectContext,
        update: BackupReceiptUpdate,
    ) -> Receipt:
        """Return the receipt updated with the latest completed backup metadata."""
        base_receipt = context.receipt if context.receipt is not None else Receipt.from_dict({})
        updates: dict[str, object] = {
            "last_backup": {
                "backup_id": update.backup_id,
                "created_at": update.created_at,
                "path": update.directory,
                "complete": True,
                "workspace_backup": update.workspace_backup,
            }
        }
        if "project" not in base_receipt:
            updates["project"] = context.project.name
        return base_receipt.with_updates(**updates)

    def build_removed(
        self,
        context: ProjectContext,
        *,
        removed_at: str,
        sandbox_id: str,
    ) -> Receipt:
        """Return the receipt marked removed with its final sandbox identity."""
        base_receipt = context.receipt if context.receipt is not None else Receipt.from_dict({})
        return base_receipt.with_updates(
            status="removed",
            removed_at=removed_at,
            sandbox={"name": context.project.name, "id": sandbox_id},
        )


class ReceiptService:
    """Persist receipts built by :class:`ReceiptBuilder` through a state port."""

    def __init__(
        self,
        state: StateRepository,
        hasher: FileHasher,
        *,
        builder: ReceiptBuilder | None = None,
    ) -> None:
        """Bind the service to a state repository and project file hasher."""
        self._state = state
        self._hasher = hasher
        self._builder = builder if builder is not None else ReceiptBuilder()

    def _hashes(self, context: ProjectContext) -> Mapping[str, object]:
        return config_hashes(context, self._hasher)

    def write_commissioned(
        self,
        context: ProjectContext,
        *,
        request: ProvisionReceiptRequest,
    ) -> Receipt:
        """Build and persist a commissioned/provisioned receipt."""
        receipt = self._builder.build_provisioned(
            context,
            updated_at=self._state.now(),
            request=request,
            hashes=self._hashes(context),
        )
        self._state.write_receipt(context.project.name, receipt)
        return receipt

    def write_provisioned(
        self,
        context: ProjectContext,
        *,
        request: ProvisionReceiptRequest,
    ) -> Receipt:
        """Alias for :meth:`write_commissioned` kept for compatibility callers."""
        return self.write_commissioned(context, request=request)

    def write_reconciled(
        self,
        context: ProjectContext,
        *,
        request: ReconcileReceiptRequest,
    ) -> Receipt:
        """Build and persist a reconciled receipt preserving existing fields."""
        receipt = self._builder.build_reconciled(
            context,
            updated_at=self._state.now(),
            request=request,
            hashes=self._hashes(context),
        )
        self._state.write_receipt(context.project.name, receipt)
        return receipt

    def write_restored(
        self,
        context: ProjectContext,
        *,
        request: RestoreReceiptRequest,
    ) -> Receipt:
        """Build and persist a restored-unverified receipt."""
        receipt = self._builder.build_restored(
            context,
            updated_at=self._state.now(),
            request=request,
            hashes=self._hashes(context),
        )
        self._state.write_receipt(context.project.name, receipt)
        return receipt

    def record_backup(
        self,
        context: ProjectContext,
        *,
        update: BackupReceiptUpdate,
    ) -> Receipt:
        """Update and persist the receipt's last completed backup metadata."""
        receipt = self._builder.build_backup_updated(context, update)
        self._state.write_receipt(context.project.name, receipt)
        return receipt

    def update_last_backup(
        self,
        context: ProjectContext,
        *,
        update: BackupReceiptUpdate,
    ) -> Receipt:
        """Alias for :meth:`record_backup` kept for compatibility callers."""
        return self.record_backup(context, update=update)

    def write_removed(self, context: ProjectContext, *, sandbox_id: str) -> Receipt:
        """Mark and persist the project receipt as removed."""
        receipt = self._builder.build_removed(
            context,
            removed_at=self._state.now(),
            sandbox_id=sandbox_id,
        )
        self._state.write_receipt(context.project.name, receipt)
        return receipt

    def mark_removed(self, context: ProjectContext, *, sandbox_id: str) -> Receipt:
        """Alias for :meth:`write_removed` kept for compatibility callers."""
        return self.write_removed(context, sandbox_id=sandbox_id)
