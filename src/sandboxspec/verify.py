"""Compatibility shim for read-only project verification.

Verification report models and pure check rules live in
:mod:`sandboxspec.domain.verification`; the composed read-only use case lives in
:mod:`sandboxspec.services.verify_project`; report rendering lives in
:mod:`sandboxspec.entrypoints.presentation`.
"""

from __future__ import annotations

from sandboxspec.adapters.config_files import ConfigFileHasher
from sandboxspec.adapters.sbx_environment import SbxEnvironmentGateway
from sandboxspec.adapters.sbx_guest import SbxGuestGateway
from sandboxspec.adapters.sbx_policy import SbxPolicyGateway
from sandboxspec.adapters.sbx_secrets import SbxSecretGateway
from sandboxspec.adapters.sbx_settings import SbxSettingsGateway
from sandboxspec.domain.verification import Check, CheckStatus, VerifyReport
from sandboxspec.entrypoints import presentation
from sandboxspec.services.project_context import ProjectContext
from sandboxspec.services.verify_project import VerificationPorts, VerifyProjectService


def _ports(context: ProjectContext) -> VerificationPorts:
    runner = context.runner
    return VerificationPorts(
        environment=SbxEnvironmentGateway(runner),
        settings=SbxSettingsGateway(runner),
        policy=SbxPolicyGateway(runner),
        guest=SbxGuestGateway(runner),
        secrets=SbxSecretGateway(runner),
        hasher=ConfigFileHasher(),
        state=context.state,
    )


def verify_project(context: ProjectContext) -> VerifyReport:
    """Run all read-only project verification checks through the service."""
    return VerifyProjectService(_ports(context)).verify(context)


def format_report(report: VerifyReport) -> str:
    """Render a verification report."""
    return presentation.format_report(report)


__all__ = [
    "Check",
    "CheckStatus",
    "VerificationPorts",
    "VerifyProjectService",
    "VerifyReport",
    "format_report",
    "verify_project",
]
