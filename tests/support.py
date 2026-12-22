"""Shared test helpers for typed catalog repository and target-layer access."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from sandboxspec import bootstrap, config
from sandboxspec.adapters.archive_store import ArchiveStore
from sandboxspec.adapters.catalog_repository import CatalogRepository
from sandboxspec.adapters.config_files import ConfigFileHasher
from sandboxspec.adapters.opencode_store import OpenCodeStore
from sandboxspec.adapters.sbx_environment import SbxEnvironmentGateway
from sandboxspec.adapters.sbx_guest import SbxGuestGateway
from sandboxspec.domain.backup import backup_id_for
from sandboxspec.domain.catalog import PlatformSpec, ProfileRuleSpec
from sandboxspec.domain.environment import NativeEnvFile
from sandboxspec.domain.operations import (
    Confirmation,
    NativePlanApproval,
    ProvisionMode,
    WorkspaceMountMode,
)
from sandboxspec.domain.project import ProjectSpec, WorkspaceContract
from sandboxspec.domain.templates import BootstrapResult, TemplateChain, load_template_chain
from sandboxspec.entrypoints import presentation
from sandboxspec.services.backup_project import (
    BackupProjectPorts,
    BackupProjectService,
    BackupRequest,
)
from sandboxspec.services.policy_reconciliation import ProfileCompositionRequest
from sandboxspec.services.policy_reconciliation import compose_profiles as _compose_profiles
from sandboxspec.services.ports import (
    EnvironmentCreateRequest,
    OpenCodeCompositionRequest,
)
from sandboxspec.services.project_context import config_hashes as _config_hashes
from sandboxspec.services.provision_project import ProvisionRequest
from sandboxspec.services.receipts import ProvisionReceiptRequest, ReceiptService
from sandboxspec.services.scaffold_project import ScaffoldProjectRequest


def repository(
    repo_root: str | Path,
    *,
    settings: config.AppSettings | None = None,
) -> CatalogRepository:
    """Return a catalog repository bound to explicit or active settings."""
    resolved = settings if settings is not None else config.current_settings()
    return CatalogRepository(repo_root, settings=resolved)


def compose_profiles(  # noqa: PLR0913  # test helper mirrors composition request fields
    repo_root: str | Path,
    profile_names: Sequence[str],
    project_allow: Sequence[Mapping[str, object] | ProfileRuleSpec],
    project_deny: Sequence[Mapping[str, object] | ProfileRuleSpec],
    *,
    project_root: str | Path | None = None,
    variables: Mapping[str, str] | None = None,
) -> Any:
    """Compose profile rules through the policy reconciliation service."""
    return _compose_profiles(
        ProfileCompositionRequest(
            profile_names=profile_names,
            project_allow=project_allow,
            project_deny=project_deny,
            project_root=project_root,
            variables=variables,
            profiles=repository(repo_root),
        )
    )


def resolve_template(
    repo_root: str | Path,
    name: str,
    *,
    project_root: str | Path | None = None,
) -> TemplateChain:
    """Resolve a template chain through the catalog repository."""
    return load_template_chain(
        repository(repo_root),
        name,
        None if project_root is None else Path(project_root),
    )


def load_native_env(
    repo_root: str | Path,
    reference: str,
    *,
    mode: str = "enforced",
    project_root: str | Path | None = None,
    host_root: str | Path | None = None,
) -> NativeEnvFile:
    """Load one native environment layer through the adapter gateway."""
    gateway = SbxEnvironmentGateway(catalog=repository(repo_root))
    return gateway.load_native_env(
        reference,
        mode=mode,
        project_root=project_root,
        host_root=host_root,
    )


def load_composition(
    repo_root: str | Path,
    project: ProjectSpec,
    *,
    project_root: str | Path | None = None,
) -> list[NativeEnvFile]:
    """Load ordered project environment layers through the adapter gateway."""
    gateway = SbxEnvironmentGateway(catalog=repository(repo_root))
    return gateway.load_composition(project, project_root=project_root)


def plan_environment(
    runner: Any,
    files: Sequence[NativeEnvFile],
    name: str,
) -> tuple[list[str], str]:
    """Run the read-only native environment plan through the adapter gateway."""
    return SbxEnvironmentGateway(runner).plan_environment(files, name)


def create_environment(  # noqa: PLR0913  # test helper forwards gateway keyword options
    runner: Any,
    files: Sequence[NativeEnvFile],
    name: str,
    *,
    confirmed: bool,
    native_plan_approved: bool = False,
    mode: str = "enforced",
    workspace: WorkspaceContract | None = None,
) -> list[Any]:
    """Create a native environment through the adapter gateway."""
    return SbxEnvironmentGateway(runner).create_environment(
        EnvironmentCreateRequest(
            files=files,
            name=name,
            confirmation=Confirmation.CONFIRMED if confirmed else Confirmation.UNCONFIRMED,
            native_plan=(
                NativePlanApproval.APPROVED
                if native_plan_approved
                else NativePlanApproval.UNAPPROVED
            ),
            mode=mode,
            workspace=workspace,
        )
    )


def compose_opencode_config(  # noqa: PLR0913  # test helper forwards store keyword options
    repo_root: str | Path,
    files: Sequence[str],
    *,
    local_endpoint: str | None = None,
    inference_mode: str,
    project_root: str | Path | None = None,
    variables: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """Compose native OpenCode JSON through the adapter store."""
    return OpenCodeStore(repository(repo_root)).compose_config(
        OpenCodeCompositionRequest(
            files=files,
            local_endpoint=local_endpoint,
            inference_mode=inference_mode,
            project_root=project_root,
            variables=variables,
        )
    )


def scaffold_project(
    project_root: str | Path,
    *,
    catalog_root: str | Path,
    **kwargs: object,
) -> Any:
    """Scaffold project-owned config through the composition-root service builder."""
    service = bootstrap.build_scaffold_project_service(catalog_root)
    host_workspace = kwargs.pop("host_workspace", False)
    if not isinstance(host_workspace, bool):
        raise TypeError("host_workspace must be a boolean test helper input")
    request = ScaffoldProjectRequest(
        project_root=project_root,
        workspace_mount=(WorkspaceMountMode.HOST if host_workspace else WorkspaceMountMode.NONE),
        **kwargs,
    )
    return service.scaffold_project(request)


def load_project_context(
    project_name: str | None,
    *,
    root: Path,
    state: Any,
    runner: Any,
    project_root: Path | None = None,
) -> Any:
    """Load a project context through the composition root."""
    return bootstrap.load_project_context(
        project_name,
        root=root,
        state=state,
        runner=runner,
        project_root=project_root,
    )


def project_config_hashes(context: Any) -> dict[str, object]:
    """Return config hashes through the project context service."""
    return _config_hashes(context, ConfigFileHasher())


def provision_plan(context: Any) -> Any:
    """Build the reviewed provisioning plan through presentation and service."""
    service = bootstrap.build_provision_project_service(context)
    return presentation.build_provision_plan(service.plan(context))


def reconcile_plan(context: Any) -> tuple[Any, list[str]]:
    """Build the reviewed reconciliation plan through presentation and service."""
    service = bootstrap.build_reconcile_project_service(context)
    return presentation.build_reconcile_plan(service.plan(context))


def write_receipt(  # noqa: PLR0913  # test helper mirrors receipt request fields
    context: Any,
    *,
    sandbox_id: str,
    policy_result: Any,
    bootstrap: BootstrapResult | None,
    status: str,
    adopted_rule_ids: tuple[str, ...] = (),
    warnings: list[Any] | None = None,
) -> None:
    """Persist a commissioned receipt through the receipt service."""
    request = ProvisionReceiptRequest(
        sandbox_id=sandbox_id,
        policy_result=policy_result,
        bootstrap=bootstrap,
        status=status,
        adopted_rule_ids=adopted_rule_ids,
        warnings=None if warnings is None else tuple(warnings),
    )
    ReceiptService(context.state, ConfigFileHasher()).write_commissioned(context, request=request)


def provision_project(
    context: Any,
    *,
    native_plan_approved: bool = False,
    resume: bool = False,
) -> Any:
    """Provision a project through the composition-root service builder."""
    return bootstrap.build_provision_project_service(context).provision(
        ProvisionRequest(
            context=context,
            mode=ProvisionMode.RESUME if resume else ProvisionMode.CREATE,
            native_plan=(
                NativePlanApproval.APPROVED
                if native_plan_approved
                else NativePlanApproval.UNAPPROVED
            ),
        )
    )


def reconcile_project(context: Any) -> Any:
    """Reconcile a project through the composition-root service builder."""
    return bootstrap.build_reconcile_project_service(context).reconcile(context)


def verify_project(context: Any) -> Any:
    """Verify a project through the composition-root service builder."""
    return bootstrap.build_verify_project_service(context).verify(context)


def new_backup_id(project: str, *, clock: Any = None) -> str:
    """Generate a backup ID from an explicit or active UTC clock."""
    resolved = clock if clock is not None else config.current_settings().clock
    return backup_id_for(project, resolved())


def plan_backup(
    runner: Any,
    *,
    state: Any,
    project: ProjectSpec,
    backup_id: str | None = None,
) -> Any:
    """Build a read-only backup plan through the backup service."""
    ports = BackupProjectPorts(
        environment=SbxEnvironmentGateway(runner),
        guest=SbxGuestGateway(runner),
        runner=runner,
        archive=ArchiveStore(),
        state=state,
    )
    return BackupProjectService(ports).plan(project, backup_id=backup_id)


def create_backup(  # noqa: PLR0913  # test helper forwards backup service inputs
    runner: Any,
    *,
    state: Any,
    project: ProjectSpec,
    files: Sequence[NativeEnvFile],
    platform: PlatformSpec,
    repo_root: str | Path,
    project_root: str | Path | None = None,
) -> Any:
    """Create a backup through the backup service."""
    ports = BackupProjectPorts(
        environment=SbxEnvironmentGateway(runner),
        guest=SbxGuestGateway(runner),
        runner=runner,
        archive=ArchiveStore(),
        state=state,
        resolver=repository(repo_root),
        hasher=ConfigFileHasher(),
    )
    return BackupProjectService(ports).create(
        BackupRequest(
            project=project,
            files=files,
            platform=platform,
            repo_root=repo_root,
            project_root=project_root,
        )
    )
